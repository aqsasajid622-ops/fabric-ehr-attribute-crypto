/*
 * Attribute authorities.
 *
 * Each authority in the catalogue owns one MA-ABE key set (for decryption rights) and one
 * ABSA master key (for authentication). They are generated once, persisted to CouchDB and
 * reloaded on every restart -- regenerating them would silently invalidate every record
 * already on IPFS, since no existing ciphertext could be decrypted again.
 *
 * The public parameters are handed out freely; the master secrets never leave the server.
 */

import { absa, authorityOf, maabe } from '@ehr/crypto';

import { AUTHORITIES, ownerAttribute } from './attributes.js';
import * as couch from '../storage/couch.js';

const DOC_PREFIX = 'authority:';

/** authority name -> { maabe: {publicKey, masterSecret}, absa: {publicKey, masterSecret} } */
const cache = new Map();
let loaded = false;

export async function load({ force = false } = {}) {
    if (loaded && !force) {
        return;
    }
    cache.clear();

    for (const definition of Object.values(AUTHORITIES)) {
        const docId = DOC_PREFIX + definition.name;
        const existing = await couch.get('keys', docId);

        if (existing) {
            cache.set(definition.name, { maabe: existing.maabe, absa: existing.absa });
            continue;
        }

        const maabeKeys = maabe.authoritySetup(definition.name, definition.attributes);
        const absaKeys = absa.authoritySetup(definition.name);
        const entry = { maabe: maabeKeys, absa: absaKeys };

        await couch.put('keys', docId, {
            type: 'authority',
            authority: definition.name,
            label: definition.label,
            createdAt: new Date().toISOString(),
            ...entry,
        });
        cache.set(definition.name, entry);
    }

    loaded = true;
}

function entry(authority) {
    const found = cache.get(authority);
    if (!found) {
        throw new Error(`Unknown attribute authority '${authority}'`);
    }
    return found;
}

/**
 * Register attributes that were not in the static catalogue, such as a patient's
 * ownership attribute, and persist the new key material.
 */
export async function ensureAttributes(attributes) {
    await load();
    const byAuthority = new Map();
    for (const attribute of attributes) {
        const authority = authorityOf(attribute);
        if (!byAuthority.has(authority)) {
            byAuthority.set(authority, []);
        }
        byAuthority.get(authority).push(attribute);
    }

    const added = [];
    for (const [authority, list] of byAuthority) {
        const { maabe: maabeKeys, absa: absaKeys } = entry(authority);
        const fresh = maabe.addAttributes(maabeKeys.publicKey, maabeKeys.masterSecret, list);
        if (fresh.length > 0) {
            added.push(...fresh);
            await couch.put('keys', DOC_PREFIX + authority, {
                type: 'authority',
                authority,
                label: AUTHORITIES[authority]?.label ?? authority,
                maabe: maabeKeys,
                absa: absaKeys,
            });
        }
    }
    return added;
}

/** Public MA-ABE parameters for every authority, as encapsulation needs them. */
export async function maabePublicKeys() {
    await load();
    const out = {};
    for (const [name, value] of cache) {
        out[name] = value.maabe.publicKey;
    }
    return out;
}

export async function absaPublicKey(authority) {
    await load();
    return entry(authority).absa.publicKey;
}

/**
 * Issue every key a new user needs: MA-ABE decryption keys from each owning authority,
 * and ABSA signing keys with the certificates that prove the authority issued them.
 */
export async function issueUserKeys(userId, attributes) {
    await load();
    await ensureAttributes(attributes);

    const byAuthority = new Map();
    for (const attribute of attributes) {
        const authority = authorityOf(attribute);
        if (!byAuthority.has(authority)) {
            byAuthority.set(authority, []);
        }
        byAuthority.get(authority).push(attribute);
    }

    const maabeBundles = [];
    const absaKeys = {};
    const absaPublicKeys = {};
    const absaCertificates = {};

    for (const [authority, list] of byAuthority) {
        const { maabe: maabeKeys, absa: absaAuthority } = entry(authority);

        maabeBundles.push(maabe.issueUserKeys(maabeKeys.masterSecret, userId, list));

        const issued = absa.issueAttributeKeys(absaAuthority.masterSecret, userId, list);
        Object.assign(absaKeys, issued.keys);
        Object.assign(absaPublicKeys, issued.publicKeys);
        Object.assign(absaCertificates, issued.certificates);

        // Refuse to publish anything that does not verify against the authority's own
        // public key -- a mismatch here would make every later authentication fail with a
        // far less obvious error.
        for (const attribute of list) {
            const valid = absa.verifyAttributeCertificate(
                absaAuthority.publicKey,
                userId,
                attribute,
                issued.publicKeys[attribute],
                issued.certificates[attribute]
            );
            if (!valid) {
                throw new Error(`Issued ABSA certificate for '${attribute}' failed verification`);
            }
        }
    }

    return {
        userId,
        maabe: maabeBundles,
        absa: { userId, keys: absaKeys, publicKeys: absaPublicKeys, certificates: absaCertificates },
    };
}

/** Grant a patient the ownership attribute for their own records. */
export async function patientAttributes(patientId, extra = []) {
    return ['role:patient@PAT', ownerAttribute(patientId), ...extra];
}

/** Public view of the authorities, for the UI. */
export async function describe() {
    await load();
    return Object.values(AUTHORITIES).map((definition) => {
        const value = entry(definition.name);
        return {
            authority: definition.name,
            label: definition.label,
            description: definition.description,
            attributes: Object.keys(value.maabe.publicKey.attributes),
            absaPublicKey: value.absa.publicKey.mpk,
        };
    });
}
