import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';

import { authoritySetup, issueUserKeys } from '../src/maabe.js';
import { deserialise, digest, open, PolicyNotSatisfiedError, seal, serialise } from '../src/hybrid.js';

const POLICY = '(role:cardiologist@HOSP AND dept:cardiology@HOSP) OR role:emergency@GOV';

const RECORD = JSON.stringify({
    patientId: 'patient-001',
    diagnosis: 'Atrial fibrillation',
    vitals: { heartRate: 118, systolic: 145, diastolic: 92 },
});

describe('hybrid MA-ABE + AES-256-GCM envelope', () => {
    let publicKeys;
    let hosp;
    let gov;

    before(() => {
        hosp = authoritySetup('HOSP', ['role:cardiologist@HOSP', 'dept:cardiology@HOSP', 'role:nurse@HOSP']);
        gov = authoritySetup('GOV', ['role:emergency@GOV']);
        publicKeys = { HOSP: hosp.publicKey, GOV: gov.publicKey };
    });

    it('opens for a user whose attributes satisfy the policy', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const doctor = issueUserKeys(hosp.masterSecret, 'doctor.alice', [
            'role:cardiologist@HOSP',
            'dept:cardiology@HOSP',
        ]);

        assert.equal(open(envelope, [doctor]).plaintext.toString(), RECORD);
    });

    it('denies a user whose attributes do not', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const nurse = issueUserKeys(hosp.masterSecret, 'nurse.bob', ['role:nurse@HOSP']);

        assert.throws(() => open(envelope, [nurse]), PolicyNotSatisfiedError);
    });

    it('keeps the plaintext out of the stored envelope', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const stored = serialise(envelope).toString();

        assert.ok(!stored.includes('Atrial fibrillation'));
        assert.ok(!stored.includes('patient-001'));
    });

    it('survives a serialise/deserialise round trip through IPFS', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const restored = deserialise(serialise(envelope));
        const medic = issueUserKeys(gov.masterSecret, 'medic.carol', ['role:emergency@GOV']);

        assert.equal(open(restored, [medic]).plaintext.toString(), RECORD);
    });

    it('detects a swapped policy header through the GCM tag', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const weaker = seal('decoy', 'role:nurse@HOSP', publicKeys).envelope;

        // Splice a policy the attacker can satisfy onto someone else's ciphertext.
        const tampered = { ...envelope, abe: weaker.abe, policy: weaker.policy };
        const nurse = issueUserKeys(hosp.masterSecret, 'nurse.bob', ['role:nurse@HOSP']);

        assert.throws(() => open(tampered, [nurse]));
    });

    it('detects a modified ciphertext', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        const bytes = Buffer.from(envelope.ciphertext, 'base64');
        bytes[0] ^= 0xff;
        const tampered = { ...envelope, ciphertext: bytes.toString('base64') };

        const medic = issueUserKeys(gov.masterSecret, 'medic.carol', ['role:emergency@GOV']);
        assert.throws(() => open(tampered, [medic]));
    });

    it('handles binary payloads such as scans', () => {
        const scan = Buffer.alloc(64 * 1024, 0xab);
        const { envelope, sizes } = seal(scan, 'role:nurse@HOSP', publicKeys);
        const nurse = issueUserKeys(hosp.masterSecret, 'nurse.bob', ['role:nurse@HOSP']);

        assert.equal(sizes.plaintextBytes, scan.length);
        assert.ok(open(envelope, [nurse]).plaintext.equals(scan));
    });

    it('reports a stable digest for the ledger to commit to', () => {
        const { envelope } = seal(RECORD, POLICY, publicKeys);
        assert.equal(digest(envelope), digest(deserialise(serialise(envelope))));
        assert.match(digest(envelope), /^[0-9a-f]{64}$/);
    });
});
