/*
 * Cryptographic measurements.
 *
 * Each suite builds its own throwaway authorities in process rather than touching the
 * deployed ones, so a run is repeatable, cannot disturb real key material, and needs
 * nothing running -- not the network, not IPFS, not even CouchDB. Those two live in
 * benchmarks-infra.js precisely so this module stays dependency-free.
 *
 * The headline result to look for is in `absa`: verifyMs should stay essentially flat as
 * signerCount rises, because verification is two pairings regardless. signMs rises
 * linearly -- one signature per attribute -- which is the cost aggregation is trading
 * away from the verifier.
 */

import { absa, hybrid, maabe, paillier } from '@ehr/crypto';

const BENCH_AUTHORITY = 'BENCH';
const benchAttribute = (index) => `bench:a${index}@${BENCH_AUTHORITY}`;

/** Summary of a sample set. Exported so benchmarks-infra.js reports the same shape. */
export const stats = (samples) => {
    const sorted = [...samples].sort((a, b) => a - b);
    const total = sorted.reduce((sum, value) => sum + value, 0);
    return {
        runs: sorted.length,
        meanMs: round(total / sorted.length),
        medianMs: round(sorted[Math.floor(sorted.length / 2)]),
        minMs: round(sorted[0]),
        maxMs: round(sorted[sorted.length - 1]),
    };
};

export const round = (value) => Math.round(Number(value) * 1000) / 1000;

const time = (fn) => {
    const started = performance.now();
    const result = fn();
    return { ms: performance.now() - started, result };
};

/**
 * ABSA: cost of signing, aggregating and verifying as the signer count grows.
 */
export function benchmarkAbsa({ maxSigners = 20, iterations = 5 } = {}) {
    const authority = absa.authoritySetup(BENCH_AUTHORITY);
    const attributes = Array.from({ length: maxSigners }, (_, i) => benchAttribute(i));
    const bundle = absa.issueAttributeKeys(authority.masterSecret, 'bench.user', attributes);

    const rows = [];
    for (let signers = 1; signers <= maxSigners; signers++) {
        const claimed = attributes.slice(0, signers);
        const signMs = [];
        const aggregateMs = [];
        const verifyMs = [];
        let aggregateBytes = 0;

        for (let run = 0; run < iterations; run++) {
            const challenge = absa.buildChallenge({
                userId: 'bench.user',
                action: 'DECRYPT',
                resource: `record-${run}`,
                nonce: absa.newNonce(),
                issuedAt: run,
                expiresAt: run + 1,
            });

            const signed = time(() => absa.sign(challenge, bundle, claimed));
            signMs.push(signed.ms);

            const aggregated = time(() => absa.aggregateSignatures(signed.result));
            aggregateMs.push(aggregated.ms);
            aggregateBytes = aggregated.result.length / 2;

            const publicKey = absa.aggregatePublicKeys(signed.result);
            const verified = time(() => absa.verifyAggregate(challenge, aggregated.result, publicKey));
            verifyMs.push(verified.ms);

            if (!verified.result) {
                throw new Error(`ABSA benchmark produced a signature that does not verify at ${signers} signers`);
            }
        }

        rows.push({
            signerCount: signers,
            aggregateBytes,
            sign: stats(signMs),
            aggregate: stats(aggregateMs),
            verify: stats(verifyMs),
        });
    }

    return { scheme: 'ABSA', curve: 'BLS12-381', iterations, rows };
}

/**
 * MA-ABE: cost of encapsulation and decapsulation as the policy grows.
 * Uses an all-AND policy, the worst case, since every row must be used to reconstruct.
 */
export function benchmarkMaabe({ maxAttributes = 10, iterations = 3 } = {}) {
    const attributes = Array.from({ length: maxAttributes }, (_, i) => benchAttribute(i));
    const authority = maabe.authoritySetup(BENCH_AUTHORITY, attributes);
    const publicKeys = { [BENCH_AUTHORITY]: authority.publicKey };
    const bundle = maabe.issueUserKeys(authority.masterSecret, 'bench.user', attributes);

    const rows = [];
    for (let count = 1; count <= maxAttributes; count++) {
        const policy = attributes.slice(0, count).join(' AND ');
        const encapsulateMs = [];
        const decapsulateMs = [];
        let headerBytes = 0;

        for (let run = 0; run < iterations; run++) {
            const encapsulated = time(() => maabe.encapsulate(policy, publicKeys));
            encapsulateMs.push(encapsulated.ms);
            headerBytes = Buffer.from(JSON.stringify(encapsulated.result.header)).length;

            const decapsulated = time(() => maabe.decapsulate(encapsulated.result.header, [bundle]));
            decapsulateMs.push(decapsulated.ms);

            if (!decapsulated.result.equals(encapsulated.result.key)) {
                throw new Error(`MA-ABE benchmark failed to recover the key at ${count} attributes`);
            }
        }

        rows.push({
            attributeCount: count,
            headerBytes,
            encapsulate: stats(encapsulateMs),
            decapsulate: stats(decapsulateMs),
        });
    }

    return { scheme: 'MA-ABE', curve: 'BLS12-381', iterations, rows };
}

/**
 * The hybrid envelope end to end, against payload size. Shows that MA-ABE cost is fixed
 * per record while AES cost scales with the record -- the reason for the KEM/DEM split.
 */
export function benchmarkEnvelope({ sizesKb = [1, 16, 128, 1024], iterations = 3 } = {}) {
    const attributes = [benchAttribute(0), benchAttribute(1)];
    const authority = maabe.authoritySetup(BENCH_AUTHORITY, attributes);
    const publicKeys = { [BENCH_AUTHORITY]: authority.publicKey };
    const bundle = maabe.issueUserKeys(authority.masterSecret, 'bench.user', attributes);
    const policy = attributes.join(' AND ');

    const rows = [];
    for (const sizeKb of sizesKb) {
        const payload = Buffer.alloc(sizeKb * 1024, 0x5a);
        const sealMs = [];
        const openMs = [];
        let envelopeBytes = 0;

        for (let run = 0; run < iterations; run++) {
            const sealed = time(() => hybrid.seal(payload, policy, publicKeys));
            sealMs.push(sealed.ms);
            envelopeBytes = hybrid.serialise(sealed.result.envelope).length;

            const opened = time(() => hybrid.open(sealed.result.envelope, [bundle]));
            openMs.push(opened.ms);
        }

        rows.push({ payloadKb: sizeKb, envelopeBytes, seal: stats(sealMs), open: stats(openMs) });
    }

    return { scheme: 'Hybrid MA-ABE + AES-256-GCM', iterations, rows };
}

/** Paillier: key generation, encryption, homomorphic addition and decryption. */
export async function benchmarkPaillier({ bits = 2048, values = 20, iterations = 3 } = {}) {
    const keygen = [];
    let keys;
    for (let run = 0; run < iterations; run++) {
        const started = performance.now();
        keys = await paillier.generateKeys(bits);
        keygen.push(performance.now() - started);
    }

    const readings = Array.from({ length: values }, (_, i) => 60 + i * 1.25);
    const encryptMs = [];
    const ciphertexts = [];
    for (const reading of readings) {
        const measured = time(() => paillier.encrypt(keys.publicKey, reading));
        encryptMs.push(measured.ms);
        ciphertexts.push(measured.result);
    }

    const addMs = [];
    let total;
    for (let run = 0; run < iterations; run++) {
        const measured = time(() => paillier.sum(keys.publicKey, ciphertexts));
        addMs.push(measured.ms);
        total = measured.result;
    }

    const decryptMs = [];
    let plaintext;
    for (let run = 0; run < iterations; run++) {
        const measured = time(() => paillier.decrypt(keys.privateKey, keys.publicKey, total));
        decryptMs.push(measured.ms);
        plaintext = measured.result;
    }

    const expected = readings.reduce((sum, value) => sum + value, 0);
    if (Math.abs(plaintext - expected) > 0.01) {
        throw new Error(`Paillier benchmark produced ${plaintext}, expected ${expected}`);
    }

    return {
        scheme: 'Paillier',
        bits,
        values,
        rows: [
            {
                bits,
                valueCount: values,
                keygen: stats(keygen),
                encryptPerValue: stats(encryptMs),
                addAll: stats(addMs),
                decrypt: stats(decryptMs),
                ciphertextBits: total.length * 4,
            },
        ],
    };
}

/** Flatten any suite into CSV rows for the results directory. */
export function toCsv(suite) {
    const flat = suite.rows.map((row) => flatten(row));
    const columns = [...new Set(flat.flatMap((row) => Object.keys(row)))];
    const lines = [columns.join(',')];
    for (const row of flat) {
        lines.push(columns.map((column) => formatCell(row[column])).join(','));
    }
    return lines.join('\n') + '\n';
}

function flatten(value, prefix = '') {
    const out = {};
    for (const [key, entry] of Object.entries(value)) {
        const name = prefix ? `${prefix}_${key}` : key;
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            Object.assign(out, flatten(entry, name));
        } else {
            out[name] = entry;
        }
    }
    return out;
}

function formatCell(value) {
    if (value === undefined || value === null) {
        return '';
    }
    const text = String(value);
    return text.includes(',') ? `"${text}"` : text;
}
