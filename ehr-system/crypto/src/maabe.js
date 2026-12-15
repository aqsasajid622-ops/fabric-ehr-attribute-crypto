/*
 * MA-ABE: multi-authority ciphertext-policy attribute-based encryption.
 *
 * Implementation of the Lewko-Waters decentralised CP-ABE scheme over BLS12-381 in the
 * asymmetric setting. Several independent attribute authorities issue keys without ever
 * talking to each other or to a central trusted party; a ciphertext is bound to a policy
 * spanning attributes from any of them.
 *
 * Notation, with g1 in G1, g2 in G2 and egg = e(g1, g2):
 *
 *   Authority key pair for attribute a:  alpha_a, y_a in Z_r
 *                                        PK_a = ( egg^alpha_a , g2^y_a )
 *   User key, global identity GID:       K_a,GID = g1^alpha_a * H(GID)^y_a
 *   Encryption under LSSS (M, rho):      C1_x = egg^lambda_x * (egg^alpha_rho(x))^t_x
 *                                        C2_x = g2^t_x
 *                                        C3_x = (g2^y_rho(x))^t_x * g2^mu_x
 *   Decryption:                          prod_x [ C1_x * e(H(GID), C3_x) / e(K, C2_x) ]^c_x
 *                                        = egg^s
 *
 * Binding user keys to H(GID) is what stops two users from pooling their attributes to
 * satisfy a policy neither satisfies alone -- the collusion resistance of the scheme.
 *
 * This is a key encapsulation mechanism: the recovered egg^s is fed through HKDF to give
 * an AES-256 key, and hybrid.js seals the actual EHR payload with it. Encrypting a
 * multi-megabyte record directly under pairing arithmetic would be hopeless; this is the
 * standard KEM/DEM construction.
 */

import { hkdfSync } from 'node:crypto';
import {
    DST,
    G1,
    fr,
    g1FromHex,
    g2FromHex,
    gtBase,
    gt,
    gtFromHex,
    gtToBytes,
    gtToHex,
    hashToG1,
    mul,
    mulG2,
    pairing,
    pointToHex,
    randomScalar,
} from './bls.js';
import { authorityOf, satisfy, toLSSS } from './policy.js';

const KEY_INFO = Buffer.from('ehr-maabe-kem-aes256');

/**
 * Create an attribute authority holding the listed attributes.
 * Returns the public parameters (safe to publish) and the master secret (never leaves
 * the authority).
 */
export function authoritySetup(authorityName, attributes) {
    const egg = gtBase();
    const publicKeys = {};
    const masterSecrets = {};

    for (const attribute of attributes) {
        if (authorityOf(attribute) !== authorityName) {
            throw new Error(`Attribute '${attribute}' does not belong to authority '${authorityName}'`);
        }
        const alpha = randomScalar();
        const y = randomScalar();
        masterSecrets[attribute] = { alpha: alpha.toString(16), y: y.toString(16) };
        publicKeys[attribute] = {
            eggAlpha: gtToHex(gt.pow(egg, alpha)),
            gY: pointToHex(mulG2(y)),
        };
    }

    return {
        publicKey: { authority: authorityName, attributes: publicKeys },
        masterSecret: { authority: authorityName, attributes: masterSecrets },
    };
}

/**
 * Extend an existing authority with attributes it did not have at setup.
 *
 * Real deployments need this: `owner:patient-0042@PAT` cannot be enumerated in advance,
 * and neither can a new ward or specialism. Each attribute is an independent key pair, so
 * adding one leaves every existing key and ciphertext untouched. Mutates the two objects
 * in place and returns the attributes that were actually new.
 */
export function addAttributes(publicKey, masterSecret, attributes) {
    if (publicKey.authority !== masterSecret.authority) {
        throw new Error('Public key and master secret belong to different authorities');
    }
    const egg = gtBase();
    const added = [];

    for (const attribute of attributes) {
        if (publicKey.attributes[attribute]) {
            continue;
        }
        if (authorityOf(attribute) !== publicKey.authority) {
            throw new Error(`Attribute '${attribute}' does not belong to authority '${publicKey.authority}'`);
        }
        const alpha = randomScalar();
        const y = randomScalar();
        masterSecret.attributes[attribute] = { alpha: alpha.toString(16), y: y.toString(16) };
        publicKey.attributes[attribute] = {
            eggAlpha: gtToHex(gt.pow(egg, alpha)),
            gY: pointToHex(mulG2(y)),
        };
        added.push(attribute);
    }

    return added;
}

/**
 * Issue attribute keys to a user. Only the authority that owns an attribute can issue
 * its key, and the key is tied to the user's global identity.
 */
export function issueUserKeys(masterSecret, gid, attributes) {
    const hGid = hashToG1(gid, DST.MAABE_GID);
    const keys = {};

    for (const attribute of attributes) {
        const secret = masterSecret.attributes[attribute];
        if (!secret) {
            throw new Error(`Authority '${masterSecret.authority}' does not own attribute '${attribute}'`);
        }
        const alpha = BigInt('0x' + secret.alpha);
        const y = BigInt('0x' + secret.y);
        // K = g1^alpha * H(GID)^y
        const key = G1.BASE.multiply(alpha).add(mul(hGid, y));
        keys[attribute] = pointToHex(key);
    }

    return { gid, authority: masterSecret.authority, keys };
}

/**
 * Encapsulate a fresh AES-256 key under an access policy.
 * `authorityPublicKeys` maps authority name -> the public key object from authoritySetup.
 */
export function encapsulate(policy, authorityPublicKeys) {
    const lsss = toLSSS(policy);
    const egg = gtBase();
    const secret = randomScalar();

    // v has the secret in its first slot, w has zero, so the shares of w cancel out
    // during reconstruction and only the secret survives.
    const v = [secret, ...randomVector(lsss.cols - 1)];
    const w = [0n, ...randomVector(lsss.cols - 1)];

    const components = [];
    for (let x = 0; x < lsss.rows; x++) {
        const attribute = lsss.rho[x];
        const attributeKey = lookupAttribute(authorityPublicKeys, attribute);
        const lambda = dot(lsss.matrix[x], v);
        const mu = dot(lsss.matrix[x], w);
        const t = randomScalar();

        const eggAlpha = gtFromHex(attributeKey.eggAlpha);
        const gY = g2FromHex(attributeKey.gY);

        components.push({
            attribute,
            c1: gtToHex(gt.mul(gt.pow(egg, lambda), gt.pow(eggAlpha, t))),
            c2: pointToHex(mulG2(t)),
            c3: pointToHex(mul(gY, t).add(mulG2(mu))),
        });
    }

    return {
        header: { policy, components },
        key: deriveKey(gt.pow(egg, secret)),
    };
}

/**
 * Recover the AES-256 key from a header, given the user's attribute keys.
 * Throws when the user's attributes do not satisfy the policy -- the whole point of the
 * scheme, so the caller should surface this as an access denial rather than an error.
 */
export function decapsulate(header, userKeyBundles) {
    const lsss = toLSSS(header.policy);
    const owned = collectUserKeys(userKeyBundles);
    const used = satisfy(lsss, [...owned.keys()]);

    if (!used) {
        throw new PolicyNotSatisfiedError(header.policy, [...owned.keys()]);
    }

    const gid = firstGid(userKeyBundles);
    const hGid = hashToG1(gid, DST.MAABE_GID);

    let accumulator = gt.ONE;
    for (const { row, attribute, coefficient } of used) {
        const component = header.components[row];
        if (!component || component.attribute !== attribute) {
            throw new Error(`Ciphertext header does not match the policy at row ${row}`);
        }
        const c1 = gtFromHex(component.c1);
        const c2 = g2FromHex(component.c2);
        const c3 = g2FromHex(component.c3);
        const userKey = g1FromHex(owned.get(attribute));

        // C1 * e(H(GID), C3) / e(K, C2) = egg^lambda * e(H(GID), g2)^mu
        const numerator = gt.mul(c1, pairing(hGid, c3));
        const factor = gt.div(numerator, pairing(userKey, c2));
        accumulator = gt.mul(accumulator, gt.pow(factor, coefficient));
    }

    return deriveKey(accumulator);
}

/** Whether an attribute set satisfies a policy, without doing any pairing work. */
export function satisfies(policy, attributes) {
    return satisfy(toLSSS(policy), attributes) !== null;
}

export class PolicyNotSatisfiedError extends Error {
    constructor(policy, attributes) {
        super(`Attributes [${attributes.join(', ')}] do not satisfy policy: ${policy}`);
        this.name = 'PolicyNotSatisfiedError';
        this.policy = policy;
        this.attributes = attributes;
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function deriveKey(gtElement) {
    // HKDF-SHA256 over the canonical 576-byte GT encoding. An empty salt is fine here:
    // the input already has full entropy because s is uniform in Z_r.
    return Buffer.from(hkdfSync('sha256', gtToBytes(gtElement), Buffer.alloc(0), KEY_INFO, 32));
}

function randomVector(length) {
    return Array.from({ length: Math.max(0, length) }, () => randomScalar());
}

function dot(row, vector) {
    let sum = 0n;
    for (let i = 0; i < vector.length; i++) {
        sum = fr.add(sum, fr.mul(row[i] ?? 0n, vector[i]));
    }
    return sum;
}

function lookupAttribute(authorityPublicKeys, attribute) {
    const authority = authorityOf(attribute);
    const publicKey = authorityPublicKeys[authority];
    if (!publicKey) {
        throw new Error(`No public key loaded for authority '${authority}' (attribute '${attribute}')`);
    }
    const attributeKey = publicKey.attributes[attribute];
    if (!attributeKey) {
        throw new Error(`Authority '${authority}' has not published attribute '${attribute}'`);
    }
    return attributeKey;
}

function collectUserKeys(bundles) {
    const list = Array.isArray(bundles) ? bundles : [bundles];
    const owned = new Map();
    for (const bundle of list) {
        for (const [attribute, key] of Object.entries(bundle.keys)) {
            owned.set(attribute, key);
        }
    }
    return owned;
}

function firstGid(bundles) {
    const list = Array.isArray(bundles) ? bundles : [bundles];
    const gids = new Set(list.map((bundle) => bundle.gid));
    if (gids.size !== 1) {
        // Keys from different identities cannot be combined; this is the collusion attack
        // the GID binding is designed to defeat, so refuse it explicitly.
        throw new Error(`Key bundles belong to different identities: ${[...gids].join(', ')}`);
    }
    return list[0].gid;
}
