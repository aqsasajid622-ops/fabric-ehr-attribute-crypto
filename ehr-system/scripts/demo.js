/*
 * End-to-end walkthrough against a running API.
 *
 *   node scripts/demo.js
 *   BASE_URL=http://localhost:3000 node scripts/demo.js
 *
 * Registers a patient and two clinicians, publishes an encrypted record under a policy
 * only one of them satisfies, exercises both the granted and the denied path, runs a
 * homomorphic computation, and prints the resulting audit trail.
 *
 * The denial is the interesting half: it must be refused *and* recorded. A run that ends
 * with the denial missing from the audit table is a failure even though nothing threw.
 */

const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
const stamp = Date.now().toString(36);

const PATIENT = `patient.${stamp}`;
const CARDIOLOGIST = `alice.${stamp}`;
const NURSE = `bob.${stamp}`;
const RECORD = `record-${stamp}`;

const POLICY_CLAUSE = 'role:cardiologist@HOSP AND dept:cardiology@HOSP';

const RECORD_BODY = {
    encounter: 'Cardiology outpatient',
    diagnosis: 'Paroxysmal atrial fibrillation',
    vitals: { heartRate: 118, systolic: 145, diastolic: 92 },
    notes: 'Rate control started. Review in six weeks.',
};

let failures = 0;

async function call(method, path, body) {
    const options = { method, headers: {} };
    if (body !== undefined) {
        options.headers['content-type'] = 'application/json';
        options.body = JSON.stringify(body);
    }
    const response = await fetch(`${BASE}${path}`, options);
    const text = await response.text();
    const payload = text ? JSON.parse(text) : null;
    if (!response.ok) {
        const error = new Error(payload?.error ?? `${response.status} ${response.statusText}`);
        error.status = response.status;
        error.details = payload?.details;
        throw error;
    }
    return payload;
}

const step = (title) => console.log(`\n── ${title} ${'─'.repeat(Math.max(0, 62 - title.length))}`);
const ok = (message) => console.log(`  ✓ ${message}`);
const bad = (message) => {
    failures++;
    console.log(`  ✗ ${message}`);
};

/** Challenge, sign, aggregate -- the client half of an ABSA access request. */
async function absaToken(userId, action, resource, attributes) {
    const challenge = await call('POST', '/api/auth/challenge', { userId, action, resource });
    const signed = await call('POST', '/api/auth/sign', {
        userId,
        nonce: challenge.nonce,
        attributes,
    });
    return { nonce: challenge.nonce, ...signed };
}

async function main() {
    step('Health');
    const health = await call('GET', '/api/system/health').catch((error) => {
        throw new Error(`API not reachable at ${BASE}: ${error.message}`);
    });
    console.log(`  Fabric   ${JSON.stringify(health.fabric)}`);
    console.log(`  IPFS     ${health.ipfs.online ? health.ipfs.version : health.ipfs.error}`);
    console.log(`  CouchDB  ${health.couchdb.online ? health.couchdb.version : health.couchdb.error}`);

    step('Registration');
    const patient = await call('POST', '/api/auth/register', {
        userId: PATIENT,
        role: 'patient',
        orgId: 1,
        attributes: [],
    });
    ok(`${PATIENT} registered, ${patient.attributes.length} attributes, tx ${patient.txId.slice(0, 12)}`);

    const cardiologist = await call('POST', '/api/auth/register', {
        userId: CARDIOLOGIST,
        role: 'doctor',
        orgId: 1,
        attributes: ['role:cardiologist@HOSP', 'dept:cardiology@HOSP', 'staff:senior@HOSP'],
    });
    ok(`${CARDIOLOGIST} registered with ${cardiologist.attributes.join(', ')}`);

    const nurse = await call('POST', '/api/auth/register', {
        userId: NURSE,
        role: 'nurse',
        orgId: 2,
        attributes: ['role:nurse@HOSP', 'dept:cardiology@HOSP'],
    });
    ok(`${NURSE} registered with ${nurse.attributes.join(', ')}`);

    step('Authentication');
    const login = await absaToken(CARDIOLOGIST, 'LOGIN', '-', cardiologist.attributes);
    const verified = await call('POST', '/api/auth/verify', {
        userId: CARDIOLOGIST,
        nonce: login.nonce,
        aggregateSignature: login.aggregateSignature,
        attributes: cardiologist.attributes,
    });
    if (verified.authenticated) {
        ok(
            `${login.signatureCount} signatures aggregated to ${login.aggregateBytes} bytes, ` +
                `verified in ${verified.timings.absaVerifyMs} ms`
        );
    } else {
        bad(`authentication failed: ${verified.reason}`);
    }

    step('Encryption and publication');
    const policy = `owner:${PATIENT}@PAT OR (${POLICY_CLAUSE})`;
    const published = await call('POST', '/api/records', {
        recordId: RECORD,
        patientId: PATIENT,
        uploadedBy: CARDIOLOGIST,
        title: 'Cardiology consultation',
        recordType: 'clinical-note',
        content: JSON.stringify(RECORD_BODY),
        policy,
    });
    ok(`policy: ${published.policy}`);
    ok(`IPFS CID ${published.cid}`);
    ok(`envelope ${published.sizes.envelopeBytes} bytes for a ${published.sizes.plaintextBytes} byte record`);
    ok(`on-chain in block ${published.blockNumber}, tx ${published.txId.slice(0, 12)}`);

    step('Decryption - attributes satisfy the policy');
    const grantToken = await absaToken(CARDIOLOGIST, 'DECRYPT', RECORD, cardiologist.attributes);
    const granted = await call('POST', `/api/records/${RECORD}/decrypt`, {
        userId: CARDIOLOGIST,
        nonce: grantToken.nonce,
        aggregateSignature: grantToken.aggregateSignature,
        attributes: cardiologist.attributes,
    });
    if (granted.granted && granted.content?.data?.diagnosis === RECORD_BODY.diagnosis) {
        ok(`decrypted: "${granted.content.data.diagnosis}"`);
        ok(`ABSA verify ${granted.timings.absaVerifyMs} ms, MA-ABE decapsulate ${granted.timings.abeDecapsulateMs} ms`);
    } else {
        bad('the cardiologist should have been able to decrypt this record');
    }

    step('Decryption - attributes do not satisfy the policy');
    const denyToken = await absaToken(NURSE, 'DECRYPT', RECORD, nurse.attributes);
    let denialTx = null;
    try {
        await call('POST', `/api/records/${RECORD}/decrypt`, {
            userId: NURSE,
            nonce: denyToken.nonce,
            aggregateSignature: denyToken.aggregateSignature,
            attributes: nurse.attributes,
        });
        bad('the nurse should NOT have been able to decrypt this record');
    } catch (error) {
        if (error.status === 403) {
            ok(`refused: ${error.message}`);
            denialTx = error.details?.txId;
            ok(denialTx ? `denial recorded on-chain, tx ${denialTx.slice(0, 12)}` : 'denial NOT recorded');
            if (!denialTx) {
                failures++;
            }
        } else {
            bad(`expected a 403 policy refusal, got ${error.status}: ${error.message}`);
        }
    }

    step('Replay protection');
    try {
        await call('POST', `/api/records/${RECORD}/decrypt`, {
            userId: CARDIOLOGIST,
            nonce: grantToken.nonce,
            aggregateSignature: grantToken.aggregateSignature,
            attributes: cardiologist.attributes,
        });
        bad('a used challenge was accepted a second time');
    } catch (error) {
        ok(`replayed challenge refused: ${error.message}`);
    }

    step('Homomorphic computation');
    await call('POST', '/api/compute/keys', { userId: PATIENT, bits: 1024 });
    ok('Paillier key pair generated (1024 bit for speed)');

    const readings = [72.5, 68, 81.25, 77.75, 69.5];
    const dataset = await call('POST', '/api/compute/datasets', {
        userId: PATIENT,
        name: 'Resting heart rate',
        values: readings,
        recordId: RECORD,
    });
    ok(`${dataset.count} readings encrypted, ${dataset.ciphertextBits} bits each`);

    const run = await call('POST', '/api/compute/run', {
        userId: PATIENT,
        datasetId: dataset.datasetId,
        operation: 'mean',
    });
    ok(`mean computed on ciphertext in ${run.timings.computeMs} ms, plaintext seen by server: ${run.plaintextSeenByServer}`);

    const revealed = await call('POST', '/api/compute/reveal', { resultId: run.resultId });
    const expected = readings.reduce((sum, value) => sum + value, 0) / readings.length;
    if (Math.abs(revealed.value - expected) < 0.01) {
        ok(`revealed ${revealed.value}, expected ${expected}`);
    } else {
        bad(`revealed ${revealed.value}, expected ${expected}`);
    }

    step('Audit trail');
    const audit = await call('GET', `/api/audit/record/${RECORD}`);
    for (const entry of audit.entries) {
        console.log(
            `  ${entry.timestamp}  ${entry.action.padEnd(8)} ${entry.requesterId.padEnd(22)} ` +
                `${entry.granted ? 'GRANTED' : 'DENIED '}  ${entry.reason}`
        );
    }
    const denied = audit.entries.filter((entry) => !entry.granted).length;
    const grantedCount = audit.entries.filter((entry) => entry.granted).length;
    if (grantedCount >= 1 && denied >= 1) {
        ok(`${grantedCount} granted and ${denied} denied attempts are both on the ledger`);
    } else {
        bad(`expected both granted and denied entries, got ${grantedCount} and ${denied}`);
    }

    const summary = await call('GET', '/api/audit/summary');
    console.log(`\n  ledger totals: ${JSON.stringify(summary)}`);

    step(failures === 0 ? 'PASSED' : `FAILED (${failures} check${failures === 1 ? '' : 's'})`);
    process.exit(failures === 0 ? 0 : 1);
}

main().catch((error) => {
    console.error(`\n  ${error.message}`);
    if (error.details) {
        console.error(`  ${JSON.stringify(error.details)}`);
    }
    process.exit(1);
});
