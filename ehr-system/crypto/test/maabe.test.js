import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';

import {
    authoritySetup,
    decapsulate,
    encapsulate,
    issueUserKeys,
    PolicyNotSatisfiedError,
    satisfies,
} from '../src/maabe.js';

const HOSP_ATTRS = ['role:cardiologist@HOSP', 'dept:cardiology@HOSP', 'role:nurse@HOSP'];
const GOV_ATTRS = ['role:emergency@GOV'];

describe('MA-ABE key encapsulation', () => {
    let hosp;
    let gov;
    let publicKeys;

    before(() => {
        hosp = authoritySetup('HOSP', HOSP_ATTRS);
        gov = authoritySetup('GOV', GOV_ATTRS);
        publicKeys = { HOSP: hosp.publicKey, GOV: gov.publicKey };
    });

    it('recovers the same key for a satisfying attribute set', () => {
        const policy = 'role:cardiologist@HOSP AND dept:cardiology@HOSP';
        const { header, key } = encapsulate(policy, publicKeys);

        const bundle = issueUserKeys(hosp.masterSecret, 'doctor.alice', [
            'role:cardiologist@HOSP',
            'dept:cardiology@HOSP',
        ]);

        assert.deepEqual(decapsulate(header, [bundle]), key);
    });

    it('refuses a set that does not satisfy the policy', () => {
        const policy = 'role:cardiologist@HOSP AND dept:cardiology@HOSP';
        const { header } = encapsulate(policy, publicKeys);

        const bundle = issueUserKeys(hosp.masterSecret, 'nurse.bob', ['role:nurse@HOSP']);

        assert.throws(() => decapsulate(header, [bundle]), PolicyNotSatisfiedError);
    });

    it('spans attributes from independent authorities', () => {
        const policy = '(role:cardiologist@HOSP AND dept:cardiology@HOSP) OR role:emergency@GOV';
        const { header, key } = encapsulate(policy, publicKeys);

        const paramedic = issueUserKeys(gov.masterSecret, 'medic.carol', ['role:emergency@GOV']);
        assert.deepEqual(decapsulate(header, [paramedic]), key);

        const doctor = issueUserKeys(hosp.masterSecret, 'doctor.alice', [
            'role:cardiologist@HOSP',
            'dept:cardiology@HOSP',
        ]);
        assert.deepEqual(decapsulate(header, [doctor]), key);
    });

    it('combines key bundles from several authorities for one identity', () => {
        const policy = 'role:nurse@HOSP AND role:emergency@GOV';
        const { header, key } = encapsulate(policy, publicKeys);

        const fromHosp = issueUserKeys(hosp.masterSecret, 'medic.dan', ['role:nurse@HOSP']);
        const fromGov = issueUserKeys(gov.masterSecret, 'medic.dan', ['role:emergency@GOV']);

        assert.deepEqual(decapsulate(header, [fromHosp, fromGov]), key);
    });

    it('resists collusion between two users', () => {
        // Neither user satisfies "nurse AND emergency" alone. Because every attribute key
        // is bound to H(GID), pooling them must not work either.
        const policy = 'role:nurse@HOSP AND role:emergency@GOV';
        const { header } = encapsulate(policy, publicKeys);

        const nurse = issueUserKeys(hosp.masterSecret, 'nurse.bob', ['role:nurse@HOSP']);
        const medic = issueUserKeys(gov.masterSecret, 'medic.carol', ['role:emergency@GOV']);

        assert.throws(() => decapsulate(header, [nurse, medic]), /different identities/);
    });

    it('produces a fresh key for every encapsulation', () => {
        const policy = 'role:nurse@HOSP';
        const first = encapsulate(policy, publicKeys);
        const second = encapsulate(policy, publicKeys);
        assert.notDeepEqual(first.key, second.key);
    });

    it('checks satisfaction without any pairing work', () => {
        const policy = 'role:cardiologist@HOSP AND dept:cardiology@HOSP';
        assert.ok(satisfies(policy, ['role:cardiologist@HOSP', 'dept:cardiology@HOSP']));
        assert.ok(!satisfies(policy, ['role:cardiologist@HOSP']));
    });

    it('rejects an attribute the authority does not own', () => {
        assert.throws(() => issueUserKeys(hosp.masterSecret, 'x', ['role:emergency@GOV']));
        assert.throws(() => authoritySetup('HOSP', ['role:emergency@GOV']));
    });
});
