import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { fr } from '../src/bls.js';
import { authorityOf, parsePolicy, policyAttributes, satisfy, toLSSS } from '../src/policy.js';

const holds = (policy, attributes) => satisfy(toLSSS(policy), attributes) !== null;

describe('policy parsing', () => {
    it('reads a single attribute', () => {
        assert.deepEqual(parsePolicy('role:doctor@HOSP'), {
            type: 'leaf',
            attribute: 'role:doctor@HOSP',
        });
    });

    it('binds AND tighter than OR', () => {
        const tree = parsePolicy('a@X OR b@X AND c@X');
        assert.equal(tree.type, 'or');
        assert.equal(tree.right.type, 'and');
    });

    it('honours parentheses', () => {
        const tree = parsePolicy('(a@X OR b@X) AND c@X');
        assert.equal(tree.type, 'and');
        assert.equal(tree.left.type, 'or');
    });

    it('accepts && and || spellings', () => {
        assert.deepEqual(parsePolicy('a@X && b@X'), parsePolicy('a@X AND b@X'));
        assert.deepEqual(parsePolicy('a@X || b@X'), parsePolicy('a@X OR b@X'));
    });

    it('rejects malformed input', () => {
        assert.throws(() => parsePolicy('a@X AND'));
        assert.throws(() => parsePolicy('(a@X'));
        assert.throws(() => parsePolicy('a@X b@X'));
    });

    it('extracts the attribute set and the owning authority', () => {
        assert.deepEqual(policyAttributes('a@X AND (b@Y OR a@X)').sort(), ['a@X', 'b@Y']);
        assert.equal(authorityOf('role:doctor@HOSP'), 'HOSP');
        assert.equal(authorityOf('plain'), 'DEFAULT');
    });
});

describe('LSSS reconstruction', () => {
    it('requires both operands of an AND', () => {
        const policy = 'a@X AND b@X';
        assert.ok(holds(policy, ['a@X', 'b@X']));
        assert.ok(!holds(policy, ['a@X']));
        assert.ok(!holds(policy, ['b@X']));
        assert.ok(!holds(policy, []));
    });

    it('accepts either operand of an OR', () => {
        const policy = 'a@X OR b@X';
        assert.ok(holds(policy, ['a@X']));
        assert.ok(holds(policy, ['b@X']));
        assert.ok(!holds(policy, ['c@X']));
    });

    it('handles a nested clinical policy', () => {
        const policy = '(role:cardiologist@HOSP AND dept:cardiology@HOSP) OR role:emergency@GOV';
        assert.ok(holds(policy, ['role:cardiologist@HOSP', 'dept:cardiology@HOSP']));
        assert.ok(holds(policy, ['role:emergency@GOV']));
        assert.ok(!holds(policy, ['role:cardiologist@HOSP']));
        assert.ok(!holds(policy, ['dept:cardiology@HOSP', 'role:nurse@HOSP']));
    });

    it('handles a three-way AND', () => {
        const policy = 'a@X AND b@X AND c@X';
        assert.ok(holds(policy, ['a@X', 'b@X', 'c@X']));
        assert.ok(!holds(policy, ['a@X', 'b@X']));
    });

    it('produces coefficients that rebuild the secret vector', () => {
        const policy = '(a@X AND b@X) OR (c@X AND d@X)';
        const lsss = toLSSS(policy);
        const used = satisfy(lsss, ['c@X', 'd@X']);
        assert.ok(used);

        // sum(c_x * M_x) must equal (1, 0, ..., 0) -- this identity is what makes
        // MA-ABE decryption recover exactly egg^s and nothing else.
        const combined = new Array(lsss.cols).fill(0n);
        for (const { row, coefficient } of used) {
            for (let col = 0; col < lsss.cols; col++) {
                combined[col] = fr.add(combined[col], fr.mul(coefficient, lsss.matrix[row][col]));
            }
        }
        assert.deepEqual(combined, [1n, ...new Array(lsss.cols - 1).fill(0n)]);
    });

    it('names each row with the attribute that owns it', () => {
        const lsss = toLSSS('a@X AND b@Y');
        assert.equal(lsss.rows, 2);
        assert.deepEqual([...lsss.rho].sort(), ['a@X', 'b@Y']);
    });
});
