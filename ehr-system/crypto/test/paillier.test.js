import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';

import {
    add,
    addConstant,
    decrypt,
    decryptMean,
    encrypt,
    generateKeys,
    mean,
    multiplyConstant,
    sum,
    weightedSum,
} from '../src/paillier.js';

// 1024-bit keys keep the suite fast. The application uses 2048.
const TEST_BITS = 1024;
const close = (actual, expected) => assert.ok(Math.abs(actual - expected) < 0.005, `${actual} != ${expected}`);

describe('Paillier homomorphic encryption', () => {
    let keys;

    before(async () => {
        keys = await generateKeys(TEST_BITS);
    });

    it('round-trips a decimal reading', () => {
        const ciphertext = encrypt(keys.publicKey, 36.75);
        close(decrypt(keys.privateKey, keys.publicKey, ciphertext), 36.75);
    });

    it('round-trips a negative value', () => {
        const ciphertext = encrypt(keys.publicKey, -12.5);
        close(decrypt(keys.privateKey, keys.publicKey, ciphertext), -12.5);
    });

    it('adds two ciphertexts without decrypting them', () => {
        const a = encrypt(keys.publicKey, 120.5);
        const b = encrypt(keys.publicKey, 79.5);
        close(decrypt(keys.privateKey, keys.publicKey, add(keys.publicKey, a, b)), 200);
    });

    it('adds a cleartext constant to a ciphertext', () => {
        const a = encrypt(keys.publicKey, 98.6);
        close(decrypt(keys.privateKey, keys.publicKey, addConstant(keys.publicKey, a, 1.4)), 100);
    });

    it('multiplies a ciphertext by a cleartext integer', () => {
        const a = encrypt(keys.publicKey, 12.25);
        close(decrypt(keys.privateKey, keys.publicKey, multiplyConstant(keys.publicKey, a, 4)), 49);
    });

    it('totals a column of encrypted readings', () => {
        const readings = [72.5, 68.0, 81.25, 77.75, 69.5];
        const ciphertexts = readings.map((value) => encrypt(keys.publicKey, value));
        const expected = readings.reduce((total, value) => total + value, 0);

        close(decrypt(keys.privateKey, keys.publicKey, sum(keys.publicKey, ciphertexts)), expected);
    });

    it('averages encrypted readings, exposing only the result', () => {
        const readings = [120, 130, 118, 124];
        const ciphertexts = readings.map((value) => encrypt(keys.publicKey, value));
        const encryptedMean = mean(keys.publicKey, ciphertexts);

        close(decryptMean(keys.privateKey, keys.publicKey, encryptedMean), 123);
    });

    it('computes a weighted sum', () => {
        const ciphertexts = [10, 20, 30].map((value) => encrypt(keys.publicKey, value));
        const total = weightedSum(keys.publicKey, ciphertexts, [1, 2, 3]);

        close(decrypt(keys.privateKey, keys.publicKey, total), 10 + 40 + 90);
    });

    it('encrypts the same value to different ciphertexts', () => {
        assert.notEqual(encrypt(keys.publicKey, 42), encrypt(keys.publicKey, 42));
    });
});
