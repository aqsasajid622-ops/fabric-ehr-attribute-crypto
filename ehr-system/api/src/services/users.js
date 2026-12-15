/*
 * User key material and org routing.
 *
 * The ledger holds a user's attributes and their ABSA *public* keys. This module holds
 * what the ledger must not: the MA-ABE decryption keys and ABSA signing keys issued to
 * them, plus the organisation whose peer and CA they belong to.
 *
 * Custodial storage is a deliberate simplification for a self-contained demonstration.
 * The key bundle is downloadable, and everything that consumes it does so through
 * `keyBundle()`, so moving signing and decryption to the user's own device later means
 * replacing this module rather than reworking the routes.
 */

import * as couch from '../storage/couch.js';

const KEY_DOC = (userId) => `user:${userId}`;
const PROFILE_DOC = (userId) => `profile:${userId}`;

export async function saveKeyBundle(userId, bundle) {
    await couch.put('keys', KEY_DOC(userId), {
        type: 'userKeys',
        userId,
        maabe: bundle.maabe,
        absa: bundle.absa,
        issuedAt: new Date().toISOString(),
    });
}

export async function keyBundle(userId) {
    const document = await couch.get('keys', KEY_DOC(userId));
    if (!document) {
        throw new Error(`No key material stored for '${userId}'`);
    }
    return { userId, maabe: document.maabe, absa: document.absa };
}

/** Which organisation a user enrolled with; needed to pick the right gateway and CA. */
export async function saveProfile(userId, profile) {
    await couch.put('meta', PROFILE_DOC(userId), {
        type: 'profile',
        userId,
        ...profile,
        registeredAt: new Date().toISOString(),
    });
}

export async function profile(userId) {
    const document = await couch.get('meta', PROFILE_DOC(userId));
    if (!document) {
        throw new Error(`'${userId}' is not registered`);
    }
    return document;
}

export async function orgOf(userId) {
    return (await profile(userId)).orgId;
}

export async function listProfiles() {
    const documents = await couch.find('meta', { type: 'profile' }, { limit: 500 });
    return documents.map(({ _id, _rev, ...rest }) => rest);
}

export async function exists(userId) {
    return (await couch.get('meta', PROFILE_DOC(userId))) !== null;
}

/** Paillier key pair, generated on demand for homomorphic computation. */
export async function savePaillierKeys(userId, keys) {
    await couch.put('keys', `paillier:${userId}`, {
        type: 'paillierKeys',
        userId,
        publicKey: keys.publicKey,
        privateKey: keys.privateKey,
        bits: keys.bits,
        createdAt: new Date().toISOString(),
    });
}

export async function paillierKeys(userId) {
    return couch.get('keys', `paillier:${userId}`);
}
