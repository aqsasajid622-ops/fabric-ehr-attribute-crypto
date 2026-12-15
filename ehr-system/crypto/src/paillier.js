/*
 * Paillier homomorphic encryption.
 *
 * Paillier is additively homomorphic: multiplying two ciphertexts adds their plaintexts,
 * and raising a ciphertext to a plaintext power multiplies it by a constant. That is
 * enough to total or average a patient's readings, or apply a weighting, without ever
 * holding the readings in the clear -- an insurer or research service can compute over
 * encrypted vitals and only ever decrypt the final answer.
 *
 *   D( E(a) * E(b) mod n^2 ) = a + b
 *   D( E(a)^k    mod n^2 )   = a * k
 *
 * Plaintexts are integers mod n, so decimal readings are held as fixed point with two
 * decimal places. Values are signed: anything above n/2 decodes as negative, which lets
 * differences from a baseline be computed homomorphically.
 */

import * as paillierBigint from 'paillier-bigint';

/** Fixed point scale: two decimal places, enough for vitals such as 36.75 degrees. */
export const SCALE = 100n;

export async function generateKeys(bits = 2048) {
    const { publicKey, privateKey } = await paillierBigint.generateRandomKeys(bits);
    return {
        publicKey: exportPublicKey(publicKey),
        privateKey: {
            lambda: privateKey.lambda.toString(16),
            mu: privateKey.mu.toString(16),
        },
        bits,
    };
}

export function exportPublicKey(publicKey) {
    return { n: publicKey.n.toString(16), g: publicKey.g.toString(16) };
}

export function importPublicKey(serialized) {
    return new paillierBigint.PublicKey(BigInt('0x' + serialized.n), BigInt('0x' + serialized.g));
}

export function importPrivateKey(serializedPrivate, serializedPublic) {
    const publicKey = importPublicKey(serializedPublic);
    return new paillierBigint.PrivateKey(
        BigInt('0x' + serializedPrivate.lambda),
        BigInt('0x' + serializedPrivate.mu),
        publicKey
    );
}

// ---------------------------------------------------------------------------
// fixed point encoding
// ---------------------------------------------------------------------------

/** 36.75 -> 3675n. Rounds to the nearest representable value. */
export function encode(value) {
    return BigInt(Math.round(Number(value) * Number(SCALE)));
}

/** 3675n -> 36.75, interpreting the upper half of Z_n as negative. */
export function decode(value, publicKey) {
    const n = typeof publicKey === 'bigint' ? publicKey : BigInt('0x' + publicKey.n);
    const signed = value > n / 2n ? value - n : value;
    return Number(signed) / Number(SCALE);
}

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

/** Encrypt a decimal reading. Returns hex, which is what CouchDB and the API carry. */
export function encrypt(serializedPublicKey, value) {
    const publicKey = importPublicKey(serializedPublicKey);
    const plaintext = normalise(encode(value), publicKey.n);
    return publicKey.encrypt(plaintext).toString(16);
}

export function decrypt(serializedPrivateKey, serializedPublicKey, ciphertextHex) {
    const privateKey = importPrivateKey(serializedPrivateKey, serializedPublicKey);
    const plaintext = privateKey.decrypt(BigInt('0x' + ciphertextHex));
    return decode(plaintext, serializedPublicKey);
}

/** D(add(E(a), E(b))) = a + b */
export function add(serializedPublicKey, ...ciphertextHexes) {
    const publicKey = importPublicKey(serializedPublicKey);
    const ciphertexts = ciphertextHexes.flat().map((hex) => BigInt('0x' + hex));
    if (ciphertexts.length === 0) {
        throw new Error('Nothing to add');
    }
    return publicKey.addition(...ciphertexts).toString(16);
}

/** Add a cleartext constant to an encrypted value. */
export function addConstant(serializedPublicKey, ciphertextHex, value) {
    const publicKey = importPublicKey(serializedPublicKey);
    const encrypted = publicKey.encrypt(normalise(encode(value), publicKey.n));
    return publicKey.addition(BigInt('0x' + ciphertextHex), encrypted).toString(16);
}

/** D(multiply(E(a), k)) = a * k, for an integer k. */
export function multiplyConstant(serializedPublicKey, ciphertextHex, factor) {
    const publicKey = importPublicKey(serializedPublicKey);
    return publicKey.multiply(BigInt('0x' + ciphertextHex), BigInt(factor)).toString(16);
}

/** Homomorphic sum of a column of encrypted readings. */
export function sum(serializedPublicKey, ciphertextHexes) {
    return add(serializedPublicKey, ciphertextHexes);
}

/**
 * Homomorphic mean. Division is not available under Paillier, so the sum is computed
 * encrypted and the division by the (public) count happens after decryption -- the
 * individual readings are never exposed.
 */
export function mean(serializedPublicKey, ciphertextHexes) {
    return { encryptedSum: sum(serializedPublicKey, ciphertextHexes), count: ciphertextHexes.length };
}

export function decryptMean(serializedPrivateKey, serializedPublicKey, { encryptedSum, count }) {
    const total = decrypt(serializedPrivateKey, serializedPublicKey, encryptedSum);
    return count === 0 ? 0 : total / count;
}

/** Weighted sum: sum(w_i * x_i) over encrypted x_i with cleartext weights w_i. */
export function weightedSum(serializedPublicKey, ciphertextHexes, weights) {
    if (ciphertextHexes.length !== weights.length) {
        throw new Error('Ciphertext and weight counts differ');
    }
    const scaled = ciphertextHexes.map((hex, i) => multiplyConstant(serializedPublicKey, hex, weights[i]));
    return add(serializedPublicKey, scaled);
}

function normalise(value, n) {
    // Map negative plaintexts into the upper half of Z_n so decode() can recover the sign.
    return value < 0n ? n + value : value;
}
