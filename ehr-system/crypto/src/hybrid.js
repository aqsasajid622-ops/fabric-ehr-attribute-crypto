/*
 * Hybrid encryption envelope: MA-ABE key encapsulation + AES-256-GCM bulk encryption.
 *
 * Pairing arithmetic cannot encrypt a multi-megabyte scan. The standard answer -- and
 * what makes ABE usable for real records -- is KEM/DEM: MA-ABE encapsulates a fresh
 * 256-bit key under the access policy, and AES-256-GCM seals the record itself with it.
 * A user whose attributes satisfy the policy recovers the key and opens the record;
 * everyone else recovers nothing.
 *
 * The whole envelope is what goes to IPFS. Only its hash and its CID go on-chain, so the
 * ledger records that a record exists and who touched it, never the record itself.
 */

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { decapsulate, encapsulate, PolicyNotSatisfiedError } from './maabe.js';

export const ENVELOPE_VERSION = 1;
const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;

/**
 * Encrypt a record under an access policy.
 * Returns the envelope to store off-chain plus the timings the UI and benchmarks report.
 */
export function seal(plaintext, policy, authorityPublicKeys, metadata = {}) {
    const payload = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);

    const abeStart = performance.now();
    const { header, key } = encapsulate(policy, authorityPublicKeys);
    const abeMs = performance.now() - abeStart;

    const aesStart = performance.now();
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(ALGORITHM, key, iv);
    // Binding the header to the ciphertext means a swapped policy fails the GCM tag check.
    const aad = Buffer.from(JSON.stringify(header));
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
    const tag = cipher.getAuthTag();
    const aesMs = performance.now() - aesStart;

    const envelope = {
        version: ENVELOPE_VERSION,
        algorithm: ALGORITHM,
        policy,
        metadata,
        abe: header,
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
    };

    return {
        envelope,
        timings: { abeEncapsulateMs: abeMs, aesEncryptMs: aesMs, totalMs: abeMs + aesMs },
        sizes: { plaintextBytes: payload.length, ciphertextBytes: ciphertext.length, headerBytes: aad.length },
    };
}

/**
 * Decrypt a record. Throws PolicyNotSatisfiedError when the caller's attributes do not
 * satisfy the policy -- an expected outcome the API turns into a logged access denial,
 * not a server error.
 */
export function open(envelope, userKeyBundles) {
    if (envelope.version !== ENVELOPE_VERSION) {
        throw new Error(`Unsupported envelope version ${envelope.version}`);
    }

    const abeStart = performance.now();
    const key = decapsulate(envelope.abe, userKeyBundles);
    const abeMs = performance.now() - abeStart;

    const aesStart = performance.now();
    const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(JSON.stringify(envelope.abe)));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const plaintext = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
        decipher.final(),
    ]);
    const aesMs = performance.now() - aesStart;

    return {
        plaintext,
        timings: { abeDecapsulateMs: abeMs, aesDecryptMs: aesMs, totalMs: abeMs + aesMs },
    };
}

/** Canonical bytes of an envelope, as stored on IPFS. */
export function serialise(envelope) {
    return Buffer.from(JSON.stringify(envelope));
}

export function deserialise(bytes) {
    return JSON.parse(Buffer.from(bytes).toString('utf8'));
}

/** SHA-256 of the stored envelope; this hash is what the ledger commits to. */
export function digest(envelope) {
    return createHash('sha256').update(serialise(envelope)).digest('hex');
}

export { PolicyNotSatisfiedError };
