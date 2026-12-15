/*
 * Encryption tab: build a policy, seal the record, publish it to IPFS and the ledger.
 */

import {
    $,
    api,
    chipGroup,
    chipSelection,
    el,
    fillSelect,
    keyValues,
    notify,
    shorten,
    table,
    timingList,
    withBusy,
} from '../api.js';
import { onRefresh, refresh, state, usersByRole } from '../app.js';

const SAMPLE_RECORD = {
    encounter: 'Cardiology outpatient',
    diagnosis: 'Paroxysmal atrial fibrillation',
    vitals: { heartRate: 118, systolic: 145, diastolic: 92, temperatureC: 36.9 },
    medications: ['Apixaban 5mg BD', 'Bisoprolol 2.5mg OD'],
    notes: 'Rate control started. Review in six weeks with repeat ECG.',
};

export function initEncrypt() {
    const form = $('#encrypt-form');
    const chips = $('#encrypt-attributes');
    const policyBox = $('#encrypt-policy');
    const combinator = $('#encrypt-combinator');
    const patientSelect = $('#encrypt-patient');
    const output = $('#encrypt-output');

    $('#encrypt-content').value = JSON.stringify(SAMPLE_RECORD, null, 2);
    chipGroup(chips, state.attributes.catalogue.map((entry) => entry.attribute));

    // The policy box is editable, but stays in sync with the chips until it is edited by
    // hand -- typing a policy directly must not be silently overwritten.
    let policyEdited = false;
    policyBox.addEventListener('input', () => {
        policyEdited = true;
    });

    const rebuildPolicy = () => {
        if (policyEdited) {
            return;
        }
        policyBox.value = buildPolicy(patientSelect.value, chipSelection(chips), combinator.value);
    };

    chips.addEventListener('chipchange', rebuildPolicy);
    combinator.addEventListener('change', rebuildPolicy);
    patientSelect.addEventListener('change', rebuildPolicy);

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const data = new FormData(form);
        const file = $('#encrypt-file').files[0];

        if (!data.get('patientId')) {
            notify('Register a patient first', 'error');
            return;
        }
        if (!file) {
            data.delete('file');
            if (!String(data.get('content')).trim()) {
                notify('Provide record content or choose a file', 'error');
                return;
            }
        } else {
            data.delete('content');
        }
        data.set('policy', policyBox.value.trim());

        const result = await withBusy('Encrypting under the policy and publishing to IPFS...', () =>
            api.post('/api/records', data)
        );

        renderResult(output, result);
        notify(`Record ${result.recordId} published as ${shorten(result.cid, 12, 6)}`);
        policyEdited = false;
        await refresh();
    });

    onRefresh(() => {
        const patients = usersByRole('patient');
        fillSelect(patientSelect, patients, {
            getValue: (user) => user.userId,
            getLabel: (user) => user.userId,
        });
        fillSelect($('#encrypt-uploader'), state.users, {
            getValue: (user) => user.userId,
            getLabel: (user) => `${user.userId} (${user.role})`,
        });
        rebuildPolicy();
        renderList($('#encrypt-list'));
    });
}

/**
 * The patient's ownership attribute is always an alternative to the clinical clause, so a
 * policy can never lock a patient out of their own record.
 */
function buildPolicy(patientId, attributes, combinator) {
    const owner = patientId ? `owner:${patientId}@PAT` : '';
    if (attributes.length === 0) {
        return owner;
    }
    const clause = attributes.join(` ${combinator} `);
    const wrapped = attributes.length > 1 ? `(${clause})` : clause;
    return owner ? `${owner} OR ${wrapped}` : wrapped;
}

function renderResult(output, result) {
    const cidLink = el(
        'a',
        { href: result.gatewayUrl, target: '_blank', rel: 'noreferrer' },
        result.cid
    );

    output.replaceChildren(
        el('h3', {}, 'Result'),
        el('div', { class: 'banner ok' }, 'Encrypted off-chain, referenced on-chain'),
        keyValues({
            'Record ID': result.recordId,
            Patient: result.patientId,
            Policy: result.policy,
            'IPFS CID': cidLink,
            'Envelope SHA-256': shorten(result.envelopeHash, 20, 10),
            Plaintext: `${result.sizes.plaintextBytes} bytes`,
            'ABE header': `${result.sizes.headerBytes} bytes`,
            'Stored envelope': `${result.sizes.envelopeBytes} bytes`,
            Transaction: result.txId,
            Block: result.blockNumber,
        }),
        el('h3', {}, 'Timings'),
        timingList(result.timings),
        el(
            'p',
            { class: 'hint' },
            'The ledger holds only the CID, the policy and the hash. Follow the CID link to ' +
                'confirm the bytes on IPFS are ciphertext.'
        )
    );
}

function renderList(container) {
    container.replaceChildren(
        table(
            ['Record', 'Patient', 'Policy', 'CID', 'Created'],
            state.records,
            (record) => [
                el('td', { class: 'mono' }, record.recordId),
                el('td', {}, record.patientId),
                el('td', { class: 'mono' }, record.policy),
                el(
                    'td',
                    { class: 'mono' },
                    el(
                        'a',
                        { href: record.gatewayUrl, target: '_blank', rel: 'noreferrer' },
                        shorten(record.cid, 12, 6)
                    )
                ),
                el('td', {}, new Date(record.createdAt).toLocaleString()),
            ]
        )
    );
}
