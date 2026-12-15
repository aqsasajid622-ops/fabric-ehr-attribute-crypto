/*
 * Audit tab: the on-chain trail of access attempts and authentication events.
 */

import { $, $$, api, asTime, el, fillSelect, notify, shorten, table } from '../api.js';
import { onRefresh, state } from '../app.js';

let filter = 'all';

export function initAudit() {
    const scope = $('#audit-scope');

    $('#audit-filters').addEventListener('click', (event) => {
        const chip = event.target.closest('.chip');
        if (!chip) {
            return;
        }
        $$('#audit-filters .chip').forEach((other) => other.classList.toggle('is-active', other === chip));
        filter = chip.dataset.filter;
        populateScope(scope);
        load();
    });

    $('#audit-refresh').addEventListener('click', load);
    scope.addEventListener('change', load);

    // Refresh whenever the tab is opened, so a decryption run in another tab shows up.
    document.addEventListener('tabshown', (event) => {
        if (event.detail.name === 'audit') {
            load();
        }
    });

    onRefresh(() => populateScope(scope));
}

function populateScope(scope) {
    if (filter === 'auth') {
        fillSelect(scope, state.users, {
            getValue: (user) => user.userId,
            getLabel: (user) => user.userId,
        });
        return;
    }
    const options = [
        { value: '', label: 'Everything' },
        ...state.records.map((record) => ({ value: `record:${record.recordId}`, label: record.recordId })),
        ...state.users.map((user) => ({ value: `user:${user.userId}`, label: `by ${user.userId}` })),
    ];
    fillSelect(scope, options, { getValue: (o) => o.value, getLabel: (o) => o.label });
}

function urlFor(scopeValue) {
    if (filter === 'denied') {
        return '/api/audit/denied';
    }
    if (filter === 'auth') {
        return `/api/audit/auth/${encodeURIComponent(scopeValue)}`;
    }
    if (scopeValue.startsWith('record:')) {
        return `/api/audit/record/${encodeURIComponent(scopeValue.slice(7))}`;
    }
    if (scopeValue.startsWith('user:')) {
        return `/api/audit/user/${encodeURIComponent(scopeValue.slice(5))}`;
    }
    return '/api/audit/all';
}

async function load() {
    const container = $('#audit-table');
    const scopeValue = $('#audit-scope').value ?? '';

    try {
        const [summary, payload] = await Promise.all([
            api.get('/api/audit/summary').catch(() => null),
            api.get(urlFor(scopeValue)),
        ]);

        renderSummary(summary);
        const entries = payload.entries ?? [];

        container.replaceChildren(
            filter === 'auth' ? renderAuthTable(entries) : renderAccessTable(entries)
        );
    } catch (error) {
        container.replaceChildren(el('p', { class: 'placeholder' }, error.message));
        notify(error.message, 'error');
    }
}

function renderSummary(summary) {
    const container = $('#audit-summary');
    if (!summary) {
        container.replaceChildren();
        return;
    }
    const stat = (value, label, tone = '') =>
        el('div', { class: `stat ${tone}` }, [
            el('div', { class: 'value' }, String(value)),
            el('div', { class: 'label' }, label),
        ]);

    container.replaceChildren(
        stat(summary.users, 'Registered users'),
        stat(summary.records, 'Encrypted records'),
        stat(summary.accessAttempts, 'Access attempts'),
        stat(summary.granted, 'Granted', 'ok'),
        stat(summary.denied, 'Denied', 'deny')
    );
}

function renderAccessTable(entries) {
    return table(
        ['Time', 'Record', 'Requester', 'Action', 'Outcome', 'Reason', 'Verify', 'Transaction'],
        entries,
        (entry) => [
            el('td', {}, asTime(entry.timestamp)),
            el('td', { class: 'mono' }, entry.recordId),
            el('td', { class: 'mono' }, entry.requesterId),
            el('td', {}, entry.action),
            el(
                'td',
                {},
                el('span', { class: `tag ${entry.granted ? 'granted' : 'denied'}` }, entry.granted ? 'granted' : 'denied')
            ),
            el('td', {}, entry.reason || ''),
            el('td', { class: 'mono' }, entry.verifyMs ? `${entry.verifyMs} ms` : ''),
            el('td', { class: 'mono' }, shorten(entry.txId, 10, 6)),
        ]
    );
}

function renderAuthTable(entries) {
    return table(
        ['Time', 'User', 'Event', 'Outcome', 'Signers', 'Verify', 'Transaction'],
        entries,
        (entry) => [
            el('td', {}, asTime(entry.timestamp)),
            el('td', { class: 'mono' }, entry.userId),
            el('td', {}, entry.event),
            el(
                'td',
                {},
                el('span', { class: `tag ${entry.success ? 'granted' : 'denied'}` }, entry.success ? 'success' : 'failed')
            ),
            el('td', {}, String(entry.signerCount ?? 0)),
            el('td', { class: 'mono' }, entry.verifyMs ? `${entry.verifyMs} ms` : ''),
            el('td', { class: 'mono' }, shorten(entry.txId, 10, 6)),
        ]
    );
}
