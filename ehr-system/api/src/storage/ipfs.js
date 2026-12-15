/*
 * IPFS off-chain storage.
 *
 * Encrypted envelopes go here; the ledger keeps only the CID. Because the envelope is
 * already sealed with AES-256-GCM under an MA-ABE-encapsulated key, it is safe for the
 * content to be addressable by anyone -- possession of the bytes is not possession of the
 * record.
 *
 * All IPFS traffic goes through this module on the server. The Kubo daemon sends no CORS
 * headers, so a browser cannot reach it directly, and it should not: exposing the RPC API
 * to page scripts would hand every visitor pin and config control over the node.
 */

import { create } from 'kubo-rpc-client';

import { config } from '../config.js';

let client;

function ipfs() {
    if (!client) {
        client = create({ url: config.ipfs.url, timeout: config.ipfs.timeoutMs });
    }
    return client;
}

/** Store bytes and return the CID plus how long it took. */
export async function add(bytes) {
    const started = performance.now();
    const result = await ipfs().add(bytes, { cidVersion: 1, pin: true });
    return {
        cid: result.cid.toString(),
        size: result.size,
        addMs: performance.now() - started,
    };
}

/** Retrieve the bytes behind a CID. */
export async function cat(cid) {
    const started = performance.now();
    const chunks = [];
    for await (const chunk of ipfs().cat(cid)) {
        chunks.push(Buffer.from(chunk));
    }
    return { bytes: Buffer.concat(chunks), catMs: performance.now() - started };
}

export async function pin(cid) {
    await ipfs().pin.add(cid);
}

/** Public gateway link for the UI, so a CID can be inspected outside the app. */
export function gatewayUrl(cid) {
    return `${config.ipfs.gateway}/${cid}`;
}

/** Daemon health, surfaced on /api/health. */
export async function status() {
    try {
        const [id, version] = await Promise.all([ipfs().id(), ipfs().version()]);
        return {
            online: true,
            peerId: id.id.toString(),
            version: version.version,
            api: config.ipfs.url,
        };
    } catch (error) {
        return { online: false, error: error.message, api: config.ipfs.url };
    }
}
