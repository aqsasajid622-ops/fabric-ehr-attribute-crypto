import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';

import {
    aggregatePublicKeys,
    aggregateSignatures,
    authoritySetup,
    buildChallenge,
    issueAttributeKeys,
    newNonce,
    sign,
    verifyAggregate,
    verifyAttributeCertificate,
    verifyRequest,
} from '../src/absa.js';

const ATTRS = ['role:cardiologist@HOSP', 'dept:cardiology@HOSP', 'staff:senior@HOSP'];

describe('ABSA aggregate signatures', () => {
    let hosp;
    let alice;
    let challenge;

    before(() => {
        hosp = authoritySetup('HOSP');
        alice = issueAttributeKeys(hosp.masterSecret, 'doctor.alice', ATTRS);
        challenge = buildChallenge({
            userId: 'doctor.alice',
            action: 'DECRYPT',
            resource: 'record-1',
            nonce: newNonce(),
            issuedAt: 1,
            expiresAt: 2,
        });
    });

    it('verifies an aggregate of every attribute signature', () => {
        const signatures = sign(challenge, alice);
        const aggregate = aggregateSignatures(signatures);
        const publicKey = aggregatePublicKeys(signatures);

        assert.ok(verifyAggregate(challenge, aggregate, publicKey));
    });

    it('collapses to a constant 48-byte signature however many are aggregated', () => {
        const sizes = new Set();
        for (let count = 1; count <= ATTRS.length; count++) {
            const signatures = sign(challenge, alice, ATTRS.slice(0, count));
            sizes.add(aggregateSignatures(signatures).length);
        }
        // 48 bytes compressed = 96 hex characters, regardless of the signer count.
        assert.deepEqual([...sizes], [96]);
    });

    it('rejects a tampered message', () => {
        const signatures = sign(challenge, alice);
        const aggregate = aggregateSignatures(signatures);
        const publicKey = aggregatePublicKeys(signatures);

        assert.ok(!verifyAggregate(challenge + 'x', aggregate, publicKey));
    });

    it('rejects a forged signature', () => {
        const signatures = sign(challenge, alice);
        const publicKey = aggregatePublicKeys(signatures);
        const mallory = issueAttributeKeys(hosp.masterSecret, 'mallory', ATTRS);
        const forged = aggregateSignatures(sign(challenge, mallory));

        assert.ok(!verifyAggregate(challenge, forged, publicKey));
    });

    it('rejects an aggregate missing one of the claimed attributes', () => {
        const partial = aggregateSignatures(sign(challenge, alice, ATTRS.slice(0, 2)));
        const claimedPublicKey = aggregatePublicKeys(ATTRS.map((a) => alice.publicKeys[a]));

        assert.ok(!verifyAggregate(challenge, partial, claimedPublicKey));
    });

    it('verifies against the public keys the ledger holds', () => {
        const signatures = sign(challenge, alice);
        const aggregate = aggregateSignatures(signatures);

        const result = verifyRequest(challenge, aggregate, ATTRS, alice.publicKeys);
        assert.equal(result.valid, true);
        assert.equal(result.signerCount, ATTRS.length);
    });

    it('refuses an attribute with no registered public key', () => {
        const signatures = sign(challenge, alice);
        const aggregate = aggregateSignatures(signatures);

        const result = verifyRequest(challenge, aggregate, [...ATTRS, 'role:admin@HOSP'], alice.publicKeys);
        assert.equal(result.valid, false);
        assert.match(result.reason, /No registered public key/);
    });

    it('certifies that the authority issued each attribute key', () => {
        for (const attribute of ATTRS) {
            assert.ok(
                verifyAttributeCertificate(
                    hosp.publicKey,
                    'doctor.alice',
                    attribute,
                    alice.publicKeys[attribute],
                    alice.certificates[attribute]
                )
            );
        }
    });

    it('rejects a certificate reused for a different user', () => {
        const attribute = ATTRS[0];
        assert.ok(
            !verifyAttributeCertificate(
                hosp.publicKey,
                'mallory',
                attribute,
                alice.publicKeys[attribute],
                alice.certificates[attribute]
            )
        );
    });

    it('gives different users different keys for the same attribute', () => {
        const bob = issueAttributeKeys(hosp.masterSecret, 'doctor.bob', ATTRS);
        assert.notEqual(alice.publicKeys[ATTRS[0]], bob.publicKeys[ATTRS[0]]);
    });

    it('aggregates across several signers on one request', () => {
        // Two clinicians co-signing the same access request: one signature, one check.
        const bob = issueAttributeKeys(hosp.masterSecret, 'doctor.bob', ATTRS);
        const signatures = [...sign(challenge, alice), ...sign(challenge, bob)];

        assert.ok(
            verifyAggregate(challenge, aggregateSignatures(signatures), aggregatePublicKeys(signatures))
        );
    });

    it('reissues the same key deterministically', () => {
        const again = issueAttributeKeys(hosp.masterSecret, 'doctor.alice', ATTRS);
        assert.deepEqual(again.keys, alice.keys);
    });
});
