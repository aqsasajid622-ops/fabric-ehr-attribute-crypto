/*
 * BLS12-381 adapter.
 *
 * @noble/curves moved some export names between releases (ProjectivePoint -> Point,
 * toRawBytes -> toBytes). Everything else in this package talks to the curve through
 * this module, so an upgrade only ever needs fixing here. The package.json pins an
 * exact version; the feature detection below is what makes a bump survivable.
 */

import { bls12_381 } from '@noble/curves/bls12-381';
import { randomBytes } from 'node:crypto';

function pick(obj, ...names) {
    for (const name of names) {
        if (obj && obj[name]) {
            return obj[name];
        }
    }
    return undefined;
}

export const G1 = pick(bls12_381.G1, 'ProjectivePoint', 'Point');
export const G2 = pick(bls12_381.G2, 'ProjectivePoint', 'Point');
export const Fr = bls12_381.fields?.Fr;
export const Fp12 = bls12_381.fields?.Fp12;

if (!G1 || !G2 || !Fr || !Fp12) {
    throw new Error(
        'Unsupported @noble/curves build: could not locate G1/G2 point classes or the Fr/Fp12 fields. ' +
            'Reinstall with the pinned version from crypto/package.json.'
    );
}

/** Order of the pairing groups. */
export const ORDER = Fr.ORDER;

/** Domain separation tags. Distinct tags keep the two schemes cryptographically independent. */
export const DST = {
    ABSA_MESSAGE: 'EHR-ABSA-SIG-BLS12381G1_XMD:SHA-256_SSWU_RO_',
    ABSA_CREDENTIAL: 'EHR-ABSA-CRED-BLS12381G1_XMD:SHA-256_SSWU_RO_',
    MAABE_GID: 'EHR-MAABE-GID-BLS12381G1_XMD:SHA-256_SSWU_RO_',
};

/** Hash arbitrary bytes onto G1 using the given domain separation tag. */
export function hashToG1(message, dst) {
    const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    const point = bls12_381.G1.hashToCurve(bytes, { DST: dst });
    return point instanceof G1 ? point : G1.fromAffine(point.toAffine());
}

/** Serialise a curve point to compressed hex (G1 = 48 bytes, G2 = 96 bytes). */
export function pointToHex(point) {
    return Buffer.from(pointToBytes(point)).toString('hex');
}

export function pointToBytes(point) {
    if (typeof point.toBytes === 'function') {
        return point.toBytes(true);
    }
    return point.toRawBytes(true);
}

export function g1FromHex(hex) {
    return G1.fromHex(hex);
}

export function g2FromHex(hex) {
    return G2.fromHex(hex);
}

/**
 * Scalar multiplication that tolerates a zero scalar.
 * noble rejects multiply(0n) because it is meaningless for private keys, but the
 * LSSS shares in MA-ABE can legitimately be zero.
 */
export function mul(point, scalar) {
    const k = Fr.create(scalar);
    if (k === 0n) {
        return point.constructor === G1 ? G1.ZERO : G2.ZERO;
    }
    return point.multiply(k);
}

export function mulG1(scalar) {
    const k = Fr.create(scalar);
    return k === 0n ? G1.ZERO : G1.BASE.multiply(k);
}

export function mulG2(scalar) {
    const k = Fr.create(scalar);
    return k === 0n ? G2.ZERO : G2.BASE.multiply(k);
}

/** e(P, Q) with the final exponentiation applied, so results live in the order-r subgroup of GT. */
export function pairing(p1, p2) {
    return bls12_381.pairing(p1, p2, true);
}

/** The generator pairing e(g1, g2), used as the base of every GT exponentiation. */
export function gtBase() {
    return pairing(G1.BASE, G2.BASE);
}

export const gt = {
    mul: (a, b) => Fp12.mul(a, b),
    div: (a, b) => Fp12.mul(a, Fp12.inv(b)),
    pow: (a, n) => Fp12.pow(a, Fr.create(n)),
    inv: (a) => Fp12.inv(a),
    eql: (a, b) => Fp12.eql(a, b),
    ONE: Fp12.ONE,
};

/**
 * Deterministically serialise a GT element to 576 bytes (12 Fp coordinates of 48 bytes).
 * Used as HKDF input when a GT element becomes an AES key.
 */
export function gtToBytes(element) {
    const out = [];
    const walk = (node) => {
        if (typeof node === 'bigint') {
            const hex = node.toString(16).padStart(96, '0');
            out.push(Buffer.from(hex, 'hex'));
            return;
        }
        for (const key of ['c0', 'c1', 'c2']) {
            if (node[key] !== undefined) {
                walk(node[key]);
            }
        }
    };
    walk(element);
    return Buffer.concat(out);
}

/** Rebuild a GT element from the 576 bytes produced by gtToBytes. */
export function gtFromBytes(bytes) {
    const buffer = Buffer.from(bytes);
    if (buffer.length !== 576) {
        throw new Error(`Expected 576 bytes for a GT element, got ${buffer.length}`);
    }
    const coordinates = [];
    for (let i = 0; i < 12; i++) {
        coordinates.push(BigInt('0x' + buffer.subarray(i * 48, (i + 1) * 48).toString('hex')));
    }
    let next = 0;
    const fp2 = () => ({ c0: coordinates[next++], c1: coordinates[next++] });
    const fp6 = () => ({ c0: fp2(), c1: fp2(), c2: fp2() });
    return { c0: fp6(), c1: fp6() };
}

export function gtToHex(element) {
    return gtToBytes(element).toString('hex');
}

export function gtFromHex(hex) {
    return gtFromBytes(Buffer.from(hex, 'hex'));
}

/** Uniform scalar in [1, r-1]. 48 random bytes make the modulo bias negligible. */
export function randomScalar() {
    const value = BigInt('0x' + randomBytes(48).toString('hex')) % (ORDER - 1n);
    return value + 1n;
}

/** Field arithmetic in Z_r, re-exported so callers never import noble directly. */
export const fr = {
    create: (n) => Fr.create(n),
    add: (a, b) => Fr.add(Fr.create(a), Fr.create(b)),
    sub: (a, b) => Fr.sub(Fr.create(a), Fr.create(b)),
    mul: (a, b) => Fr.mul(Fr.create(a), Fr.create(b)),
    neg: (a) => Fr.neg(Fr.create(a)),
    inv: (a) => Fr.inv(Fr.create(a)),
    ORDER,
};
