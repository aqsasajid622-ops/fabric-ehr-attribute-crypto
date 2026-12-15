/*
 * Generate the evaluation datasets in data/ as tidy CSV.
 *
 *   node scripts/make-dataset.js
 *   node scripts/make-dataset.js --max-signers 40 --iterations 10
 *
 * "Tidy" here means one row per x value, first column the independent variable, every
 * other column a numeric series. That is the shape the Results tab's CSV analyser expects,
 * and it is what makes a file drop straight into a plotting tool or a thesis appendix.
 *
 * Everything written by this script is measured on the machine that runs it. The one file
 * it does not measure is data/paper-reference-verification.csv, which transcribes the
 * published figures from Guo et al. for comparison and says so in its own header comment
 * and in data/README.md. Keeping measured and cited numbers in separate files matters:
 * they must never end up in the same column of the same table by accident.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { absa, hybrid, maabe, paillier } from '@ehr/crypto';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outputDir = path.join(projectRoot, 'data');

const AUTHORITY = 'BENCH';
const attribute = (i) => `bench:a${i}@${AUTHORITY}`;

const mean = (values) => values.reduce((total, value) => total + value, 0) / values.length;
const round = (value) => Math.round(Number(value) * 1000) / 1000;

function time(fn) {
    const started = performance.now();
    const result = fn();
    return { ms: performance.now() - started, result };
}

/** Median of repeated timings; less sensitive to a stray GC pause than the mean. */
function repeat(iterations, fn) {
    const samples = [];
    for (let run = 0; run < iterations; run++) {
        samples.push(time(fn).ms);
    }
    samples.sort((a, b) => a - b);
    return round(samples[Math.floor(samples.length / 2)]);
}

function toCsv(header, rows, comment) {
    const lines = [];
    if (comment) {
        lines.push(...comment.split('\n').map((line) => `# ${line}`));
    }
    lines.push(header.join(','));
    for (const row of rows) {
        lines.push(row.join(','));
    }
    return lines.join('\n') + '\n';
}

async function write(name, contents) {
    const file = path.join(outputDir, name);
    await writeFile(file, contents, 'utf8');
    console.log(`  ${name}`);
    return file;
}

// ---------------------------------------------------------------------------

/**
 * The headline experiment: does verification stay flat as signatures are aggregated?
 * Signing is measured alongside it, because the linear cost has to go somewhere.
 */
function absaVsSignatures({ maxSigners, iterations }) {
    const authority = absa.authoritySetup(AUTHORITY);
    const attributes = Array.from({ length: maxSigners }, (_, i) => attribute(i));
    const bundle = absa.issueAttributeKeys(authority.masterSecret, 'bench.user', attributes);

    const rows = [];
    for (let signers = 1; signers <= maxSigners; signers++) {
        const claimed = attributes.slice(0, signers);
        const challenge = absa.buildChallenge({
            userId: 'bench.user',
            action: 'DECRYPT',
            resource: 'record-1',
            nonce: absa.newNonce(),
            issuedAt: 1,
            expiresAt: 2,
        });

        const signatures = absa.sign(challenge, bundle, claimed);
        const aggregate = absa.aggregateSignatures(signatures);
        const publicKey = absa.aggregatePublicKeys(signatures);

        if (!absa.verifyAggregate(challenge, aggregate, publicKey)) {
            throw new Error(`Signature does not verify at ${signers} signers`);
        }

        rows.push([
            signers,
            repeat(iterations, () => absa.sign(challenge, bundle, claimed)),
            repeat(iterations, () => absa.aggregateSignatures(signatures)),
            repeat(iterations, () => absa.verifyAggregate(challenge, aggregate, publicKey)),
            aggregate.length / 2,
        ]);
    }

    return toCsv(
        ['signatures', 'sign_ms', 'aggregate_ms', 'verify_ms', 'signature_bytes'],
        rows,
        'ABSA cost against the number of aggregated signatures.\n' +
            'Measured on this machine. verify_ms should stay flat: verification is two\n' +
            'pairings whatever the signer count, while sign_ms grows linearly.'
    );
}

/** MA-ABE against policy size, using an all-AND policy: the worst case for reconstruction. */
function maabeVsPolicySize({ maxAttributes, iterations }) {
    const attributes = Array.from({ length: maxAttributes }, (_, i) => attribute(i));
    const authority = maabe.authoritySetup(AUTHORITY, attributes);
    const publicKeys = { [AUTHORITY]: authority.publicKey };
    const bundle = maabe.issueUserKeys(authority.masterSecret, 'bench.user', attributes);

    const rows = [];
    for (let count = 1; count <= maxAttributes; count++) {
        const policy = attributes.slice(0, count).join(' AND ');
        const { header } = maabe.encapsulate(policy, publicKeys);

        rows.push([
            count,
            repeat(iterations, () => maabe.encapsulate(policy, publicKeys)),
            repeat(iterations, () => maabe.decapsulate(header, [bundle])),
            Buffer.from(JSON.stringify(header)).length,
        ]);
    }

    return toCsv(
        ['attributes', 'encrypt_ms', 'decrypt_ms', 'header_bytes'],
        rows,
        'MA-ABE cost against the number of attributes in an all-AND access policy.\n' +
            'Measured on this machine. Both curves are expected to grow linearly, because\n' +
            'every row of the LSSS matrix contributes a pairing.'
    );
}

/** The hybrid envelope against payload size: the case for KEM/DEM in one table. */
function envelopeVsPayload({ iterations }) {
    const attributes = [attribute(0), attribute(1)];
    const authority = maabe.authoritySetup(AUTHORITY, attributes);
    const publicKeys = { [AUTHORITY]: authority.publicKey };
    const bundle = maabe.issueUserKeys(authority.masterSecret, 'bench.user', attributes);
    const policy = attributes.join(' AND ');

    const rows = [];
    for (const sizeKb of [1, 4, 16, 64, 256, 1024, 4096]) {
        const payload = Buffer.alloc(sizeKb * 1024, 0x5a);
        const sealed = hybrid.seal(payload, policy, publicKeys);

        rows.push([
            sizeKb,
            repeat(iterations, () => hybrid.seal(payload, policy, publicKeys)),
            repeat(iterations, () => hybrid.open(sealed.envelope, [bundle])),
            hybrid.serialise(sealed.envelope).length,
        ]);
    }

    return toCsv(
        ['payload_kb', 'seal_ms', 'open_ms', 'envelope_bytes'],
        rows,
        'Hybrid MA-ABE + AES-256-GCM envelope against record size.\n' +
            'Measured on this machine. The times should be near flat while envelope_bytes\n' +
            'grows with the payload: MA-ABE cost is per record, AES cost is negligible.'
    );
}

/** Paillier key generation against modulus size. */
async function paillierVsBits() {
    const rows = [];
    for (const bits of [256, 512, 1024, 2048, 3072]) {
        const samples = [];
        // Key generation searches for primes, so timings vary widely; take the median of
        // several runs rather than one sample.
        for (let run = 0; run < 5; run++) {
            const started = performance.now();
            await paillier.generateKeys(bits);
            samples.push(performance.now() - started);
        }
        samples.sort((a, b) => a - b);
        rows.push([bits, round(samples[Math.floor(samples.length / 2)])]);
    }

    return toCsv(
        ['modulus_bits', 'keygen_ms'],
        rows,
        'Paillier key generation against modulus size.\n' +
            'Measured on this machine. Median of five runs: prime search makes single\n' +
            'samples very noisy. Expect steep growth with the modulus.'
    );
}

/** Paillier operation cost against the number of encrypted readings. */
async function paillierVsReadings({ iterations }) {
    const keys = await paillier.generateKeys(2048);
    const rows = [];

    for (const count of [1, 2, 4, 8, 16, 32, 64, 128]) {
        const readings = Array.from({ length: count }, (_, i) => 60 + i * 0.25);
        const ciphertexts = readings.map((value) => paillier.encrypt(keys.publicKey, value));
        const total = paillier.sum(keys.publicKey, ciphertexts);

        rows.push([
            count,
            repeat(iterations, () => paillier.encrypt(keys.publicKey, readings[0])),
            repeat(iterations, () => paillier.sum(keys.publicKey, ciphertexts)),
            repeat(iterations, () => paillier.decrypt(keys.privateKey, keys.publicKey, total)),
        ]);
    }

    return toCsv(
        ['readings', 'encrypt_one_ms', 'sum_all_ms', 'decrypt_result_ms'],
        rows,
        'Paillier operations against the number of encrypted readings, 2048-bit modulus.\n' +
            'Measured on this machine. encrypt_one_ms and decrypt_result_ms are per\n' +
            'operation and should stay flat; sum_all_ms grows with the number of terms but\n' +
            'stays far cheaper than a single encryption.'
    );
}

/**
 * Published figures from the source paper, for comparison only.
 * Nothing here is measured by this system, which is why it lives in its own file.
 */
function paperReference() {
    // Guo et al., "A Hybrid Blockchain-Edge Architecture for EHR Management", Fig. 20:
    // ABSA verification stays at 508 ms while the two non-aggregating schemes grow.
    const rows = [
        [10, 508, 7, 14],
        [100, 508, 36, 72],
        [1000, 508, 700, 800],
        [10000, 508, 2400, 6500],
    ];

    return toCsv(
        ['signatures', 'absa_ms', 'abms_ms', 'shdpcpc_abe_ms'],
        rows,
        'NOT MEASURED ON THIS SYSTEM. Figures read from Guo et al., "A Hybrid\n' +
            'Blockchain-Edge Architecture for Electronic Health Record Management with\n' +
            'Attribute-based Cryptographic Mechanisms", Fig. 20 (values in seconds there\n' +
            'are converted to ms; the non-ABSA series are read off a log-scale plot and are\n' +
            'therefore approximate). Included so the flat-versus-linear shape can be\n' +
            'compared against absa-verification.csv, which IS measured here.'
    );
}

// ---------------------------------------------------------------------------

function parseArgs(argv) {
    const options = { maxSigners: 20, maxAttributes: 10, iterations: 5 };
    for (let i = 0; i < argv.length; i++) {
        if (!argv[i].startsWith('--')) {
            continue;
        }
        const name = argv[i].slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
        const value = Number(argv[i + 1]);
        if (Number.isFinite(value)) {
            options[name] = value;
            i++;
        }
    }
    return options;
}

async function main() {
    const options = parseArgs(process.argv.slice(2));
    await mkdir(outputDir, { recursive: true });

    console.log(`Writing datasets to ${path.relative(projectRoot, outputDir)}/\n`);

    await write('absa-verification.csv', absaVsSignatures(options));
    await write('maabe-policy-cost.csv', maabeVsPolicySize(options));
    await write('envelope-payload-cost.csv', envelopeVsPayload(options));
    await write('paillier-keygen.csv', await paillierVsBits());
    await write('paillier-operations.csv', await paillierVsReadings(options));
    await write('paper-reference-verification.csv', paperReference());

    console.log('\nUpload any of these in the Results tab to see the metrics and the chart.');
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
