/*
 * Thin fetch wrapper plus the shared DOM helpers every tab uses.
 * Served from the same origin as the API, so there are no CORS concerns here.
 */

const toast = document.getElementById('toast');
let busyDepth = 0;

async function request(method, url, body, { raw = false } = {}) {
    const options = { method, headers: {} };

    if (body instanceof FormData) {
        options.body = body;
    } else if (body !== undefined) {
        options.headers['content-type'] = 'application/json';
        options.body = JSON.stringify(body);
    }

    const response = await fetch(url, options);
    if (raw) {
        return response.text();
    }

    const text = await response.text();
    const payload = text ? JSON.parse(text) : null;

    if (!response.ok) {
        const error = new Error(payload?.error ?? `${response.status} ${response.statusText}`);
        error.status = response.status;
        error.details = payload?.details;
        error.payload = payload;
        throw error;
    }
    return payload;
}

export const api = {
    get: (url) => request('GET', url),
    post: (url, body) => request('POST', url, body),
    text: (url) => request('GET', url, undefined, { raw: true }),
};

/** Show a transient message. `busy` messages stay until cleared. */
export function notify(message, kind = 'info') {
    toast.textContent = message;
    toast.className = `toast${kind === 'error' ? ' is-error' : ''}${kind === 'busy' ? ' is-busy' : ''}`;
    toast.hidden = false;

    if (kind !== 'busy') {
        clearTimeout(notify.timer);
        notify.timer = setTimeout(() => {
            toast.hidden = true;
        }, kind === 'error' ? 7000 : 3500);
    }
}

export function clearNotice() {
    if (busyDepth === 0) {
        toast.hidden = true;
    }
}

/**
 * Run an async action with a busy message, surfacing any failure to the user rather than
 * only to the console -- a silent failure in a demo looks like a hang.
 */
export async function withBusy(message, action) {
    busyDepth++;
    notify(message, 'busy');
    try {
        const result = await action();
        busyDepth--;
        clearNotice();
        return result;
    } catch (error) {
        busyDepth--;
        notify(error.message, 'error');
        throw error;
    }
}

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------

export const $ = (selector, scope = document) => scope.querySelector(selector);
export const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];

export function el(tag, attributes = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attributes)) {
        if (key === 'class') {
            node.className = value;
        } else if (key === 'html') {
            node.innerHTML = value;
        } else if (key.startsWith('on')) {
            node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (value !== undefined && value !== null && value !== false) {
            node.setAttribute(key, value);
        }
    }
    for (const child of [children].flat()) {
        if (child === null || child === undefined || child === false) {
            continue;
        }
        node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
}

/** Definition list of label/value pairs; the standard result readout. */
export function keyValues(entries) {
    const list = el('dl', { class: 'kv' });
    for (const [key, value] of Object.entries(entries)) {
        if (value === undefined || value === null || value === '') {
            continue;
        }
        list.append(el('dt', {}, key), el('dd', {}, value));
    }
    return list;
}

export function table(columns, rows, renderRow) {
    if (rows.length === 0) {
        return el('p', { class: 'placeholder' }, 'Nothing to show yet.');
    }
    const head = el('tr', {}, columns.map((column) => el('th', {}, column)));
    const body = rows.map((row) => el('tr', {}, renderRow(row)));
    return el('table', {}, [el('thead', {}, head), el('tbody', {}, body)]);
}

/*
 * Populate a <select>, keeping the current selection when it still exists.
 *
 * The accessors are named getValue/getLabel rather than valueOf/labelOf on purpose:
 * `valueOf` is inherited from Object.prototype, so destructuring it out of an options
 * object finds the prototype's method instead of falling back to the default, and calling
 * that unbound throws "Cannot convert undefined or null to object".
 */
export function fillSelect(select, values, { getValue = (v) => v, getLabel = (v) => v, keep = true } = {}) {
    const previous = select.value;
    select.replaceChildren(
        ...values.map((value) => el('option', { value: getValue(value) }, getLabel(value)))
    );
    if (keep && values.some((value) => String(getValue(value)) === previous)) {
        select.value = previous;
    }
}

/** A toggle group of attribute chips. */
export function chipGroup(container, values, { selected = [] } = {}) {
    container.replaceChildren(
        ...values.map((value) =>
            el(
                'button',
                {
                    type: 'button',
                    class: `chip${selected.includes(value) ? ' is-active' : ''}`,
                    'data-value': value,
                    onClick: (event) => {
                        event.currentTarget.classList.toggle('is-active');
                        container.dispatchEvent(new CustomEvent('chipchange', { bubbles: true }));
                    },
                },
                value
            )
        )
    );
}

export function chipSelection(container) {
    return $$('.chip.is-active', container).map((chip) => chip.dataset.value);
}

export const shorten = (text, head = 10, tail = 6) =>
    !text || text.length <= head + tail + 3 ? text ?? '' : `${text.slice(0, head)}...${text.slice(-tail)}`;

export const asMs = (value) => (value === undefined || value === null ? '' : `${Number(value).toFixed(2)} ms`);

export const asTime = (iso) => {
    if (!iso) {
        return '';
    }
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
};

/** Render a timings object as a compact definition list. */
export function timingList(timings) {
    const labels = {
        caEnrolMs: 'CA enrolment',
        keyIssueMs: 'Key issuance',
        abeEncapsulateMs: 'MA-ABE encapsulate',
        abeDecapsulateMs: 'MA-ABE decapsulate',
        aesEncryptMs: 'AES-GCM encrypt',
        aesDecryptMs: 'AES-GCM decrypt',
        absaVerifyMs: 'ABSA verify',
        signMs: 'ABSA sign',
        aggregateMs: 'ABSA aggregate',
        ipfsAddMs: 'IPFS add',
        ipfsCatMs: 'IPFS cat',
        fabricSubmitMs: 'Fabric submit',
        fabricEvaluateMs: 'Fabric query',
        keygenMs: 'Paillier keygen',
        encryptMs: 'Paillier encrypt',
        computeMs: 'Homomorphic compute',
        decryptMs: 'Paillier decrypt',
        totalMs: 'Total',
        endToEndMs: 'End to end',
    };
    const entries = {};
    for (const [key, value] of Object.entries(timings ?? {})) {
        entries[labels[key] ?? key] = asMs(value);
    }
    return keyValues(entries);
}
