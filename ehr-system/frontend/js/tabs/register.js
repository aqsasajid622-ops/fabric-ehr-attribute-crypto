/*
 * Registration tab: CA enrolment, key issuance and the on-chain publication of a user's
 * attributes and ABSA public keys.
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
import { onRefresh, refresh, state } from '../app.js';

export function initRegister() {
    const form = $('#register-form');
    const roleSelect = $('#register-role');
    const chips = $('#register-attributes');
    const output = $('#register-output');

    fillSelect(roleSelect, state.attributes.roles, { keep: false });
    chipGroup(chips, state.attributes.catalogue.map((entry) => entry.attribute));

    // Preselect the role's own attribute so the common case is one click.
    roleSelect.addEventListener('change', () => {
        const wanted = defaultAttributeFor(roleSelect.value);
        for (const chip of chips.children) {
            chip.classList.toggle('is-active', chip.dataset.value === wanted);
        }
    });
    roleSelect.dispatchEvent(new Event('change'));

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const data = new FormData(form);
        const userId = String(data.get('userId')).trim();
        const role = String(data.get('role'));
        const attributes = chipSelection(chips);

        if (attributes.length === 0 && role !== 'patient') {
            notify('Select at least one attribute', 'error');
            return;
        }

        const result = await withBusy(`Enrolling ${userId} with the Fabric CA...`, () =>
            api.post('/api/auth/register', {
                userId,
                role,
                orgId: Number(data.get('orgId')),
                attributes,
            })
        );

        renderResult(output, result);
        notify(`${userId} registered in block ${result.blockNumber}`);
        form.reset();
        roleSelect.dispatchEvent(new Event('change'));
        await refresh();
    });

    onRefresh(() => renderList($('#register-list')));
}

function defaultAttributeFor(role) {
    const map = {
        patient: 'role:patient@PAT',
        doctor: 'role:doctor@HOSP',
        nurse: 'role:nurse@HOSP',
        technician: 'role:technician@LAB',
        emergency: 'role:emergency@GOV',
        regulator: 'role:regulator@GOV',
        insurer: 'role:insurer@INS',
    };
    return map[role];
}

function renderResult(output, result) {
    output.replaceChildren(
        el('h3', {}, 'Result'),
        el('div', { class: 'banner ok' }, `${result.userId} enrolled with ${result.mspId}`),
        keyValues({
            'User ID': result.userId,
            Role: result.role,
            Organisation: `Org${result.orgId} (${result.mspId})`,
            Attributes: result.attributes.join(', '),
            'MA-ABE authorities': result.maabeAuthorities.join(', '),
            'MA-ABE keys issued': result.maabeKeyCount,
            'ABSA public keys': Object.keys(result.absaPublicKeys).length,
            'Transaction': result.txId,
            Block: result.blockNumber,
        }),
        el('h3', {}, 'ABSA public keys published on-chain'),
        el(
            'pre',
            {},
            Object.entries(result.absaPublicKeys)
                .map(([attribute, key]) => `${attribute}\n  ${shorten(key, 32, 12)}`)
                .join('\n')
        ),
        el('h3', {}, 'Timings'),
        timingList(result.timings)
    );
}

function renderList(container) {
    container.replaceChildren(
        table(
            ['User', 'Role', 'Org', 'Attributes'],
            state.users,
            (user) => [
                el('td', { class: 'mono' }, user.userId),
                el('td', {}, user.role),
                el('td', {}, `Org${user.orgId}`),
                el('td', { class: 'mono' }, (user.attributes ?? []).join('  ')),
            ]
        )
    );
}
