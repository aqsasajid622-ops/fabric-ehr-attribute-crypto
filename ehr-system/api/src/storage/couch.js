/*
 * Application CouchDB.
 *
 * Distinct from the two CouchDB instances that back the peers' world state. Those belong
 * to Fabric and must not be written to by anything but the peer; this one holds material
 * that has no business on a replicated ledger:
 *
 *   ehr_meta      record index -- CID, policy, owning patient, sizes and timings
 *   ehr_keys      authority public parameters, master secrets and issued user key bundles
 *   ehr_datasets  Paillier-encrypted reading sets for homomorphic computation
 *   ehr_bench     benchmark runs, so the results tab survives a restart
 *
 * Holding user secret keys server-side makes this a custodial deployment. It keeps the
 * demonstration self-contained, and it is the one place where this implementation departs
 * from how the scheme would be fielded -- in production the MA-ABE and ABSA secrets live
 * on the user's own device and only signatures and ciphertexts cross the wire.
 */

import nano from 'nano';

import { config } from '../config.js';

let server;
const ready = new Map();

function couch() {
    if (!server) {
        server = nano(config.couch.url);
    }
    return server;
}

/** Fetch a database handle, creating the database on first use. */
export async function db(name) {
    const dbName = config.couch.databases[name] ?? name;
    if (!ready.has(dbName)) {
        ready.set(
            dbName,
            (async () => {
                try {
                    await couch().db.create(dbName);
                } catch (error) {
                    // 412 is "already exists", which is the normal case after first run.
                    if (error.statusCode !== 412) {
                        throw error;
                    }
                }
                return couch().use(dbName);
            })()
        );
    }
    return ready.get(dbName);
}

export async function put(dbName, id, document) {
    const handle = await db(dbName);
    const existing = await get(dbName, id);
    const payload = { ...document, _id: id, updatedAt: new Date().toISOString() };
    if (existing?._rev) {
        payload._rev = existing._rev;
    }
    const response = await handle.insert(payload);
    return { id: response.id, rev: response.rev };
}

export async function get(dbName, id) {
    const handle = await db(dbName);
    try {
        return await handle.get(id);
    } catch (error) {
        if (error.statusCode === 404) {
            return null;
        }
        throw error;
    }
}

export async function remove(dbName, id) {
    const handle = await db(dbName);
    const existing = await get(dbName, id);
    if (!existing) {
        return false;
    }
    await handle.destroy(id, existing._rev);
    return true;
}

/** Mango query against one of the application databases. */
export async function find(dbName, selector, options = {}) {
    const handle = await db(dbName);
    const response = await handle.find({ selector, limit: options.limit ?? 200, ...options });
    return response.docs;
}

export async function list(dbName, options = {}) {
    const handle = await db(dbName);
    const response = await handle.list({ include_docs: true, limit: options.limit ?? 200 });
    return response.rows.map((row) => row.doc).filter(Boolean);
}

/** CouchDB health, surfaced on /api/health. */
export async function status() {
    try {
        const info = await couch().info();
        return { online: true, version: info.version, url: redact(config.couch.url) };
    } catch (error) {
        return { online: false, error: error.message, url: redact(config.couch.url) };
    }
}

function redact(url) {
    return url.replace(/\/\/[^@]*@/, '//***@');
}
