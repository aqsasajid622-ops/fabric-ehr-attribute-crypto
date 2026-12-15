/*
 * Tab wiring and the small amount of shared state the tabs read.
 *
 * Users, records and the attribute catalogue are fetched once and refreshed whenever a tab
 * changes them, so the encryption tab's patient list and the decryption tab's record list
 * stay in step with what registration just created.
 */

import { $, $$, api, notify } from './api.js';
import { initRegister } from './tabs/register.js';
import { initEncrypt } from './tabs/encrypt.js';
import { initDecrypt } from './tabs/decrypt.js';
import { initCompute } from './tabs/compute.js';
import { initAudit } from './tabs/audit.js';
import { initResults } from './tabs/results.js';

export const state = {
    attributes: { authorities: [], roles: [], catalogue: [] },
    users: [],
    records: [],
};

const listeners = new Set();

/** Subscribe to state refreshes. Returns an unsubscribe function. */
export function onRefresh(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

export async function refresh({ users = true, records = true } = {}) {
    const work = [];
    if (users) {
        work.push(
            api.get('/api/auth/users').then((list) => {
                state.users = list;
            })
        );
    }
    if (records) {
        work.push(
            api
                .get('/api/records')
                .then((payload) => {
                    state.records = payload.records ?? [];
                })
                // No users registered yet is the normal state on a fresh install, not an
                // error worth putting in front of anyone.
                .catch(() => {
                    state.records = [];
                })
        );
    }
    await Promise.all(work);
    for (const listener of listeners) {
        listener(state);
    }
}

export const usersByRole = (role) => state.users.filter((user) => user.role === role);
export const findUser = (userId) => state.users.find((user) => user.userId === userId);

// ---------------------------------------------------------------------------
// tabs
// ---------------------------------------------------------------------------

function showTab(name) {
    $$('.tab').forEach((tab) => tab.classList.toggle('is-active', tab.dataset.tab === name));
    $$('.panel').forEach((panel) => panel.classList.toggle('is-active', panel.id === `panel-${name}`));
    location.hash = name;
    document.dispatchEvent(new CustomEvent('tabshown', { detail: { name } }));
}

$('#tabs').addEventListener('click', (event) => {
    const tab = event.target.closest('.tab');
    if (tab) {
        showTab(tab.dataset.tab);
    }
});

// ---------------------------------------------------------------------------
// health
// ---------------------------------------------------------------------------

async function pollHealth() {
    try {
        const health = await api.get('/api/system/health').catch((error) => error.payload);
        for (const dot of $$('.health .dot')) {
            const component = health?.[dot.dataset.component];
            dot.classList.toggle('is-up', component?.online === true);
            dot.classList.toggle('is-down', component?.online === false);
            dot.title = component?.error ?? component?.detail ?? 'reachable';
        }
    } catch {
        // The header indicator is advisory; a failed poll should not interrupt anything.
    }
}

// ---------------------------------------------------------------------------
// start
// ---------------------------------------------------------------------------

async function main() {
    try {
        state.attributes = await api.get('/api/system/attributes');
    } catch (error) {
        notify(`Could not reach the API: ${error.message}`, 'error');
        return;
    }

    initRegister();
    initEncrypt();
    initDecrypt();
    initCompute();
    initAudit();
    initResults();

    await refresh();
    await pollHealth();
    setInterval(pollHealth, 20000);

    const initial = location.hash.replace('#', '');
    showTab($(`.tab[data-tab="${initial}"]`) ? initial : 'register');
}

main();
