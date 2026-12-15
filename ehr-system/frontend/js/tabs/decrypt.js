/*
 * Decryption tab: challenge, aggregate signature, verification, MA-ABE decryption.
 *
 * The three steps are shown separately because they fail for different reasons and a
 * demonstration should make clear which one refused. A denial is a result, not an error --
 * it is rendered as prominently as a success, with the ledger transaction that recorded it.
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
    timingList,
} from '../api.js';
import { findUser, onRefresh, refresh, state } from '../app.js';

export function initDecrypt() {
    const form = $('#decrypt-form');
    const userSelect = $('#decrypt-user');
    const recordSelect = $('#decrypt-record');
    const chips = $('#decrypt-attributes');
    const output = $('#decrypt-output');

    // Only offer attributes this user actually holds; presenting others would fail at the
    // signing step for a reason that has nothing to do with the policy.
    const syncAttributes = () => {
        const user = findUser(userSelect.value);
        const held = user?.attributes ?? [];
        chipGroup(chips, held, { selected: held });
    };
    userSelect.addEventListener('change', syncAttributes);

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const userId = userSelect.value;
        const recordId = recordSelect.value;
        const attributes = chipSelection(chips);

        if (!userId || !recordId) {
            notify('Choose a user and a record', 'error');
            return;
        }
        if (attributes.length === 0) {
            notify('Present at least one attribute', 'error');
            return;
        }

        resetSteps();
        output.replaceChildren(el('h3', {}, 'Result'), el('p', { class: 'placeholder' }, 'Running...'));

        try {
            // 1. Challenge, bound to this action and this record.
            const challenge = await api.post('/api/auth/challenge', {
                userId,
                action: 'DECRYPT',
                resource: recordId,
            });
            markStep('challenge', true, `nonce ${shorten(challenge.nonce, 8, 4)}`);

            // 2. Sign once per attribute, then aggregate to a single group element.
            const signed = await api.post('/api/auth/sign', {
                userId,
                nonce: challenge.nonce,
                attributes,
            });
            markStep(
                'sign',
                true,
                `${signed.signatureCount} signatures aggregated to ${signed.aggregateBytes} bytes ` +
                    `in ${signed.timings.signMs + signed.timings.aggregateMs} ms`
            );

            // 3. Verify and decrypt.
            const result = await api.post(`/api/records/${encodeURIComponent(recordId)}/decrypt`, {
                userId,
                nonce: challenge.nonce,
                aggregateSignature: signed.aggregateSignature,
                attributes,
            });
            markStep('verify', true, `verified in ${result.timings.absaVerifyMs} ms`);

            renderGranted(output, result, signed);
            notify(`Access granted, logged in block ${result.blockNumber}`);
        } catch (error) {
            // 401 means the aggregate signature did not verify; 403 means it did, and the
            // MA-ABE policy is what refused. Both land on the same step, but the message
            // distinguishes them.
            markStep('verify', false, error.message);
            renderDenied(output, error);
            notify(error.message, 'error');
        } finally {
            await refresh({ users: false, records: false });
        }
    });

    onRefresh(() => {
        fillSelect(userSelect, state.users, {
            getValue: (user) => user.userId,
            getLabel: (user) => `${user.userId} (${user.role})`,
        });
        fillSelect(recordSelect, state.records, {
            getValue: (record) => record.recordId,
            getLabel: (record) => `${record.recordId} - ${record.patientId}`,
        });
        syncAttributes();
    });
}

function resetSteps() {
    for (const step of $('#decrypt-steps').children) {
        step.classList.remove('is-done', 'is-failed');
        step.querySelector('.timing')?.remove();
    }
}

function markStep(name, ok, detail) {
    const step = $(`#decrypt-steps .step[data-step="${name}"]`);
    if (!step) {
        return;
    }
    step.classList.add(ok ? 'is-done' : 'is-failed');
    step.querySelector('.timing')?.remove();
    step.lastElementChild.append(el('p', { class: 'timing' }, detail));
}

function renderGranted(output, result, signed) {
    output.replaceChildren(
        el('h3', {}, 'Result'),
        el('div', { class: 'banner ok' }, 'Access granted - attributes satisfy the policy'),
        keyValues({
            Record: result.recordId,
            Policy: result.policy,
            'Attributes presented': signed.attributes.join(', '),
            'Signatures aggregated': signed.signatureCount,
            'Aggregate signature': `${result.aggregateBytes} bytes`,
            'ABSA verification': `${result.timings.absaVerifyMs} ms`,
            'IPFS CID': shorten(result.cid, 14, 8),
            Transaction: result.txId,
            Block: result.blockNumber,
        }),
        el('h3', {}, 'Decrypted record'),
        renderContent(result.content, result.download, result.metadata),
        el('h3', {}, 'Timings'),
        timingList(result.timings)
    );
}

function renderDenied(output, error) {
    const details = error.details ?? {};
    output.replaceChildren(
        el('h3', {}, 'Result'),
        el('div', { class: 'banner deny' }, error.message),
        keyValues({
            Policy: details.policy,
            'Attributes held': (details.heldAttributes ?? []).join(', '),
            'Logged as': details.txId ? `denied access, tx ${details.txId}` : 'not logged',
            Block: details.blockNumber,
        }),
        details.timings ? el('h3', {}, 'Timings') : null,
        details.timings ? timingList(details.timings) : null,
        el(
            'p',
            { class: 'hint' },
            'The refusal is on the ledger. Open the Audit Log tab to see it alongside the ' +
                'successful accesses.'
        )
    );
}

function renderContent(content, download, metadata) {
    if (!content) {
        return el('p', { class: 'placeholder' }, 'No content returned.');
    }

    const parts = [];

    // Scans and videos are worth seeing, not just saving. The inline variant of the same
    // handle is what the preview loads, so no second decryption is needed.
    const type = download?.contentType ?? metadata?.contentType ?? '';
    if (download && type.startsWith('image/')) {
        parts.push(el('img', { class: 'preview', src: `${download.url}?inline=1`, alt: download.filename }));
    } else if (download && type.startsWith('video/')) {
        parts.push(el('video', { class: 'preview', src: `${download.url}?inline=1`, controls: 'controls' }));
    }

    if (download) {
        parts.push(
            el('div', { class: 'download' }, [
                el(
                    'a',
                    { class: 'button-link', href: download.url, download: download.filename },
                    `Download ${download.filename}`
                ),
                el('span', { class: 'hint' }, `${formatBytes(download.bytes)} · link expires in ${Math.round(download.ttlMs / 60000)} min`),
            ])
        );
    }

    if (content.encoding === 'binary') {
        // The bytes are behind the download; nothing useful to print.
    } else if (content.encoding === 'base64') {
        parts.push(
            el(
                'p',
                { class: 'hint' },
                `Binary payload of ${formatBytes(content.bytes)}, decrypted successfully. Too large to ` +
                    'offer as a download link, so it is returned base64-encoded in the API response.'
            )
        );
    } else {
        const text = content.encoding === 'json' ? JSON.stringify(content.data, null, 2) : String(content.data);
        parts.push(el('pre', {}, text));
    }

    return el('div', {}, parts);
}

function formatBytes(bytes) {
    if (bytes < 1024) {
        return `${bytes} bytes`;
    }
    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(1)} KB`;
    }
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}
