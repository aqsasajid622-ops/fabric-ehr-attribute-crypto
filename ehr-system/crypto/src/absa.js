/*
 * ABSA: attribute-based signatures with aggregation.
 *
 * Authentication in this system is not "prove you are user X" but "prove you hold these
 * authority-issued attributes", and the proof for many attributes must cost no more to
 * verify than the proof for one. That is the property the source work reports as a
 * verification time that stays flat as signatures are added, and it is what this module
 * delivers.
 *
 * Construction (BLS multi-signature over BLS12-381, G1 signatures / G2 public keys):
 *
 *   Authority j:              msk_j in Z_r,  mpk_j = g2^msk_j
 *   Attribute signing key:    sk_u,a = H_r(msk_j || u || a)        (only authority j can derive it)
 *   Attribute public key:     pk_u,a = g2^sk_u,a                    (registered on-chain)
 *   Issuance certificate:     cert   = H1(u || a || pk)^msk_j       (proves the authority issued it)
 *   Signature on request m:   sig_a  = H1(m)^sk_u,a
 *   Aggregate:                SIG = sum of sig_a          (48 bytes, any number of signers)
 *                             PK  = sum of pk_u,a         (96 bytes)
 *   Verify:                   e(SIG, g2) == e(H1(m), PK)
 *
 * Because every signer signs the *same* request message, aggregation collapses to a
 * single pairing equation: verification is exactly two pairings whether one attribute
 * was aggregated or fifty. Only the public-key summation grows with the signer count,
 * and elliptic curve addition is some three orders of magnitude cheaper than a pairing.
 *
 * The usual rogue-key caveat on same-message aggregation does not apply here: attribute
 * public keys are not supplied by the verifier's counterparty at verification time. They
 * are issued by an authority, certified with `cert`, and written to the ledger during
 * registration, so the verifier reads them from the chain rather than from the request.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
    DST,
    G1,
    G2,
    fr,
    g1FromHex,
    g2FromHex,
    hashToG1,
    mulG2,
    pairing,
    pointToHex,
    randomScalar,
    gt,
} from './bls.js';
import { authorityOf } from './policy.js';

/** Create an attribute authority. The master secret never leaves the authority. */
export function authoritySetup(authorityName) {
    const msk = randomScalar();
    return {
        publicKey: { authority: authorityName, mpk: pointToHex(mulG2(msk)) },
        masterSecret: { authority: authorityName, msk: msk.toString(16) },
    };
}

/**
 * Derive and certify the signing keys for a user's attributes.
 *
 * Signing keys are derived deterministically from the master secret, so an authority can
 * always reissue a user's key without storing per-user state, and no two users ever share
 * a key for the same attribute.
 */
export function issueAttributeKeys(masterSecret, userId, attributes) {
    const msk = BigInt('0x' + masterSecret.msk);
    const keys = {};
    const publicKeys = {};
    const certificates = {};

    for (const attribute of attributes) {
        if (authorityOf(attribute) !== masterSecret.authority) {
            throw new Error(
                `Attribute '${attribute}' is not issued by authority '${masterSecret.authority}'`
            );
        }
        const sk = deriveAttributeKey(msk, userId, attribute);
        const pk = pointToHex(mulG2(sk));
        keys[attribute] = sk.toString(16);
        publicKeys[attribute] = pk;
        certificates[attribute] = pointToHex(
            hashToG1(bindingMessage(userId, attribute, pk), DST.ABSA_CREDENTIAL).multiply(msk)
        );
    }

    return { userId, authority: masterSecret.authority, keys, publicKeys, certificates };
}

/**
 * Check that an authority really issued this attribute public key to this user.
 * Run once per attribute at registration, never on the access path.
 */
export function verifyAttributeCertificate(authorityPublicKey, userId, attribute, publicKey, certificate) {
    try {
        const left = pairing(g1FromHex(certificate), G2.BASE);
        const right = pairing(
            hashToG1(bindingMessage(userId, attribute, publicKey), DST.ABSA_CREDENTIAL),
            g2FromHex(authorityPublicKey.mpk)
        );
        return gt.eql(left, right);
    } catch {
        return false;
    }
}

/**
 * Sign a request with one attribute key. Callers normally sign with every attribute the
 * policy needs and then aggregate the results.
 */
export function signWithAttribute(message, attributeSecretKey) {
    const sk = BigInt('0x' + attributeSecretKey);
    return pointToHex(hashToG1(message, DST.ABSA_MESSAGE).multiply(sk));
}

/** Sign a request with a set of the user's attributes. */
export function sign(message, keyBundle, attributes) {
    const chosen = attributes ?? Object.keys(keyBundle.keys);
    return chosen.map((attribute) => {
        const secret = keyBundle.keys[attribute];
        if (!secret) {
            throw new Error(`User '${keyBundle.userId}' holds no key for attribute '${attribute}'`);
        }
        return {
            attribute,
            signature: signWithAttribute(message, secret),
            publicKey: keyBundle.publicKeys[attribute],
        };
    });
}

/** Collapse any number of signatures into one 48-byte group element. */
export function aggregateSignatures(signatures) {
    const points = signatures.map((entry) =>
        g1FromHex(typeof entry === 'string' ? entry : entry.signature)
    );
    if (points.length === 0) {
        throw new Error('Cannot aggregate an empty signature set');
    }
    return pointToHex(points.reduce((sum, point) => sum.add(point), G1.ZERO));
}

/** Collapse the matching public keys into one 96-byte group element. */
export function aggregatePublicKeys(publicKeys) {
    const points = publicKeys.map((entry) =>
        g2FromHex(typeof entry === 'string' ? entry : entry.publicKey)
    );
    if (points.length === 0) {
        throw new Error('Cannot aggregate an empty public key set');
    }
    return pointToHex(points.reduce((sum, point) => sum.add(point), G2.ZERO));
}

/**
 * The whole verification: two pairings, independent of how many signatures were aggregated.
 */
export function verifyAggregate(message, aggregateSignature, aggregatePublicKey) {
    try {
        const left = pairing(g1FromHex(aggregateSignature), G2.BASE);
        const right = pairing(hashToG1(message, DST.ABSA_MESSAGE), g2FromHex(aggregatePublicKey));
        return gt.eql(left, right);
    } catch {
        return false;
    }
}

/**
 * Verify a request against the attribute public keys the ledger holds for the signer.
 * `registeredPublicKeys` maps attribute -> public key hex, as read from the chaincode.
 */
export function verifyRequest(message, aggregateSignature, claimedAttributes, registeredPublicKeys) {
    const publicKeys = [];
    for (const attribute of claimedAttributes) {
        const publicKey = registeredPublicKeys[attribute];
        if (!publicKey) {
            return { valid: false, reason: `No registered public key for attribute '${attribute}'` };
        }
        publicKeys.push(publicKey);
    }
    if (publicKeys.length === 0) {
        return { valid: false, reason: 'No attributes claimed' };
    }
    const aggregatePk = aggregatePublicKeys(publicKeys);
    const valid = verifyAggregate(message, aggregateSignature, aggregatePk);
    return {
        valid,
        reason: valid ? 'ok' : 'Aggregate signature does not verify',
        aggregatePublicKey: aggregatePk,
        signerCount: publicKeys.length,
    };
}

/**
 * Build the message a client signs. Binding the nonce, action, resource and expiry into
 * the signed bytes is what stops a captured token being replayed against another record.
 */
export function buildChallenge({ userId, action, resource, nonce, issuedAt, expiresAt }) {
    return JSON.stringify({ userId, action, resource, nonce, issuedAt, expiresAt });
}

export function newNonce() {
    return randomBytes(16).toString('hex');
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/** sk_u,a = H_r(msk || userId || attribute), reduced into Z_r. */
function deriveAttributeKey(msk, userId, attribute) {
    const digest = createHash('sha512')
        .update(msk.toString(16).padStart(64, '0'))
        .update('\x00')
        .update(userId)
        .update('\x00')
        .update(attribute)
        .digest('hex');
    const scalar = fr.create(BigInt('0x' + digest));
    return scalar === 0n ? 1n : scalar;
}

function bindingMessage(userId, attribute, publicKey) {
    return `${userId} ${attribute} ${publicKey}`;
}
