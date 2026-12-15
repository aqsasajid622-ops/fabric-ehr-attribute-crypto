/*
 * HE Compute tab: Paillier over encrypted readings.
 *
 * Laid out as four steps so the separation is visible: the key holder generates a key
 * pair, readings are encrypted, the aggregation runs on ciphertext, and only then is a
 * single value revealed.
 */

import { $, api, el, fillSelect, keyValues, notify, shorten, timingList, withBusy } from '../api.js';
import { onRefresh, state } from '../app.js';

let lastResultId = null;

export function initCompute() {
    const userSelect = $('#compute-user');
    const datasetSelect = $('#compute-dataset');
    const recordSelect = $('#compute-record');

    $('#compute-keygen').addEventListener('click', async () => {
        const userId = userSelect.value;
        if (!userId) {
            notify('Register a user first', 'error');
            return;
        }
        const bits = Number($('#compute-bits').value);
        const result = await withBusy(`Generating a ${bits}-bit Paillier key pair...`, () =>
            api.post('/api/compute/keys', { userId, bits })
        );

        $('#compute-key-output').replaceChildren(
            keyValues({
                'Key holder': result.userId,
                Modulus: `${result.bits} bit`,
                'Public n': shorten(result.publicKey.n, 24, 10),
                Generated: `${result.timings.keygenMs} ms`,
            })
        );
        notify(`Paillier keys ready for ${userId}`);
    });

    $('#compute-encrypt').addEventListener('click', async () => {
        const userId = userSelect.value;
        const values = $('#compute-values')
            .value.split(',')
            .map((part) => Number(part.trim()))
            .filter((value) => Number.isFinite(value));

        if (values.length === 0) {
            notify('Enter at least one numeric reading', 'error');
            return;
        }

        const result = await withBusy('Encrypting readings...', () =>
            api.post('/api/compute/datasets', {
                userId,
                name: $('#compute-name').value || 'Readings',
                values,
                recordId: recordSelect.value || null,
            })
        );

        $('#compute-dataset-output').replaceChildren(
            keyValues({
                Dataset: result.datasetId,
                Readings: result.count,
                'Ciphertext size': `${result.ciphertextBits} bits each`,
                'Per value': `${result.timings.perValueMs} ms`,
            }),
            el('h3', {}, 'What is stored'),
            el('pre', {}, result.ciphertextPreview.join('\n')),
            el(
                'p',
                { class: 'hint' },
                'Only these ciphertexts are persisted. The readings themselves are not written anywhere.'
            )
        );
        notify(`${result.count} readings encrypted as ${result.datasetId}`);
        // Select what was just created. fillSelect keeps the previous selection by design,
        // which here would silently leave an older dataset chosen and run the computation
        // over that instead of the readings the user just entered.
        await loadDatasets(datasetSelect, userSelect.value, result.datasetId);
    });

    $('#compute-run').addEventListener('click', async () => {
        const datasetId = datasetSelect.value;
        if (!datasetId) {
            notify('Encrypt a dataset first', 'error');
            return;
        }

        const result = await withBusy('Computing over ciphertexts...', () =>
            api.post('/api/compute/run', {
                userId: userSelect.value,
                datasetId,
                operation: $('#compute-operation').value,
            })
        );

        lastResultId = result.resultId;
        $('#compute-reveal').disabled = false;
        $('#compute-reveal-output').replaceChildren();

        $('#compute-run-output').replaceChildren(
            el('div', { class: 'banner ok' }, 'Computed without decrypting anything'),
            keyValues({
                Operation: result.operation,
                'Values combined': result.count,
                'Encrypted result': result.encryptedResult,
                'Result size': `${result.encryptedResultBits} bits`,
                'Plaintext seen by server': String(result.plaintextSeenByServer),
                'Logged on-chain': result.txId ?? 'not bound to a record',
            }),
            timingList(result.timings)
        );
        notify('Aggregate computed on ciphertext');
    });

    $('#compute-reveal').addEventListener('click', async () => {
        if (!lastResultId) {
            return;
        }
        const result = await withBusy('Decrypting the aggregate...', () =>
            api.post('/api/compute/reveal', { resultId: lastResultId })
        );

        $('#compute-reveal-output').replaceChildren(
            el('div', { class: 'banner ok' }, `${result.operation} = ${result.value}`),
            keyValues({
                Operation: result.operation,
                'Values combined': result.count,
                Result: result.value,
                Decrypted: `${result.timings.decryptMs} ms`,
            }),
            el(
                'p',
                { class: 'hint' },
                'One decryption, of one aggregate. The individual readings were never decrypted.'
            )
        );
        notify(`Result: ${result.value}`);
    });

    userSelect.addEventListener('change', () => loadDatasets(datasetSelect, userSelect.value));

    onRefresh(() => {
        fillSelect(userSelect, state.users, {
            getValue: (user) => user.userId,
            getLabel: (user) => `${user.userId} (${user.role})`,
        });
        fillSelect(recordSelect, [{ recordId: '', patientId: 'not bound to a record' }, ...state.records], {
            getValue: (record) => record.recordId,
            getLabel: (record) => (record.recordId ? `${record.recordId} - ${record.patientId}` : record.patientId),
        });
        loadDatasets(datasetSelect, userSelect.value);
    });
}

async function loadDatasets(select, userId, selectId) {
    if (!userId) {
        return;
    }
    try {
        const datasets = await api.get(`/api/compute/datasets?userId=${encodeURIComponent(userId)}`);
        fillSelect(select, datasets, {
            getValue: (dataset) => dataset.datasetId,
            getLabel: (dataset) => `${dataset.name} (${dataset.count} values)`,
        });
        if (selectId && datasets.some((dataset) => dataset.datasetId === selectId)) {
            select.value = selectId;
        }
    } catch {
        // No datasets yet is the normal starting state.
    }
}
