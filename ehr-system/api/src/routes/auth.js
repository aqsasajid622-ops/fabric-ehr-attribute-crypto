/*
 * Registration and ABSA authentication.
 *
 * Registration does four things that have to succeed together: enrol an X.509 identity
 * with the organisation's Fabric CA, issue MA-ABE decryption keys, issue ABSA signing keys
 * with their issuance certificates, and publish the attributes and ABSA public keys on the
 * ledger. Only the last of those is on-chain; it is what every later verification reads.
 *
 * Authentication is three explicit steps -- challenge, sign, verify -- rather than one
 * call, because in a non-custodial deployment the middle step happens on the user's own
 * device and never touches this server. Keeping it separate here keeps that boundary
 * visible, and the UI walks through it a step at a time.
 */

import express from 'express';

import { absa } from '@ehr/crypto';

import { registerAndEnrollUser } from '../fabric/ca.js';
import * as gateway from '../fabric/gateway.js';
import * as authorities from '../services/authorities.js';
import * as sessions from '../services/sessions.js';
import * as users from '../services/users.js';
import { ROLES, ownerAttribute } from '../services/attributes.js';
import { badRequest, handler, notFound, required, timings, unauthorized } from '../util/http.js';

export const router = express.Router();

/**
 * POST /api/auth/register
 * { userId, role, orgId, attributes[] }
 */
router.post(
    '/register',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId')).trim();
        const role = String(required(req.body, 'role')).trim();
        const orgId = Number(req.body.orgId ?? 1);

        if (!/^[A-Za-z0-9._-]{3,64}$/.test(userId)) {
            throw badRequest('userId must be 3-64 characters of letters, digits, dot, dash or underscore');
        }
        if (await users.exists(userId)) {
            throw badRequest(`'${userId}' is already registered`);
        }

        const requested = Array.isArray(req.body.attributes) ? req.body.attributes : [];
        const attributes = [...new Set([...(ROLES[role]?.defaultAttributes ?? []), ...requested])];

        // A patient must be able to open their own record whatever clinical policy also
        // applies, so they always get an ownership attribute minted for them.
        if (role === 'patient') {
            attributes.push(ownerAttribute(userId));
        }
        if (attributes.length === 0) {
            throw badRequest('At least one attribute is required');
        }

        const started = performance.now();

        const enrolment = await registerAndEnrollUser(orgId, userId, { role: 'client' });
        const caMs = performance.now() - started;

        const keyStart = performance.now();
        const bundle = await authorities.issueUserKeys(userId, attributes);
        const keyIssueMs = performance.now() - keyStart;

        await users.saveKeyBundle(userId, bundle);
        await users.saveProfile(userId, { userId, role, orgId, attributes });

        const tx = await gateway.submit(
            orgId,
            userId,
            'RegisterUser',
            userId,
            role,
            enrolment.identity.mspId,
            JSON.stringify(attributes),
            JSON.stringify(bundle.absa.publicKeys),
            userId
        );

        res.status(201).json({
            userId,
            role,
            orgId,
            mspId: enrolment.identity.mspId,
            attributes,
            absaPublicKeys: bundle.absa.publicKeys,
            maabeAuthorities: bundle.maabe.map((entry) => entry.authority),
            maabeKeyCount: bundle.maabe.reduce((total, entry) => total + Object.keys(entry.keys).length, 0),
            txId: tx.txId,
            blockNumber: tx.blockNumber,
            timings: timings({
                caEnrolMs: caMs,
                keyIssueMs,
                fabricSubmitMs: tx.latencyMs,
                totalMs: performance.now() - started,
            }),
        });
    })
);

/** GET /api/auth/users - everyone registered, from the application index. */
router.get(
    '/users',
    handler(async (_req, res) => {
        res.json(await users.listProfiles());
    })
);

/** GET /api/auth/users/:userId - the on-chain view, which is the authoritative one. */
router.get(
    '/users/:userId',
    handler(async (req, res) => {
        const { userId } = req.params;
        const orgId = await users.orgOf(userId);
        const { result, latencyMs } = await gateway.evaluate(orgId, userId, 'GetUser', userId);
        res.json({ ...result, timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/**
 * GET /api/auth/users/:userId/keys
 * The user's own key material. In a non-custodial deployment this is what the user would
 * already hold and this endpoint would not exist.
 */
router.get(
    '/users/:userId/keys',
    handler(async (req, res) => {
        res.json(await users.keyBundle(req.params.userId));
    })
);

/**
 * POST /api/auth/challenge
 * { userId, action, resource }
 */
router.post(
    '/challenge',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const action = String(req.body.action ?? 'LOGIN');
        const resource = String(req.body.resource ?? '-');

        if (!(await users.exists(userId))) {
            throw notFound(`'${userId}' is not registered`);
        }

        res.json(sessions.issueChallenge({ userId, action, resource }));
    })
);

/**
 * POST /api/auth/sign
 * { userId, nonce, attributes[] }
 *
 * Stands in for the user's wallet. It signs the challenge with one key per claimed
 * attribute and aggregates them into a single group element -- the operation whose cost
 * the benchmark tracks against signer count.
 */
router.post(
    '/sign',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const nonce = String(required(req.body, 'nonce'));

        const pending = sessions.peekChallenge(nonce);
        if (!pending || pending.userId !== userId) {
            throw badRequest('Unknown or expired challenge');
        }

        const bundle = await users.keyBundle(userId);
        const available = Object.keys(bundle.absa.keys);
        const claimed = Array.isArray(req.body.attributes) && req.body.attributes.length > 0
            ? req.body.attributes
            : available;

        const unknown = claimed.filter((attribute) => !available.includes(attribute));
        if (unknown.length > 0) {
            throw badRequest(`'${userId}' holds no key for: ${unknown.join(', ')}`);
        }

        const signStart = performance.now();
        const signatures = absa.sign(pending.challenge, bundle.absa, claimed);
        const signMs = performance.now() - signStart;

        const aggregateStart = performance.now();
        const aggregateSignature = absa.aggregateSignatures(signatures);
        const aggregateMs = performance.now() - aggregateStart;

        res.json({
            userId,
            nonce,
            attributes: claimed,
            signatureCount: signatures.length,
            aggregateSignature,
            aggregateBytes: aggregateSignature.length / 2,
            timings: timings({ signMs, aggregateMs, totalMs: signMs + aggregateMs }),
        });
    })
);

/**
 * POST /api/auth/verify
 * { userId, nonce, aggregateSignature, attributes[] }
 *
 * Verifies the aggregate against the public keys held on the ledger, records the outcome
 * on-chain either way, and issues a session on success.
 */
router.post(
    '/verify',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const nonce = String(required(req.body, 'nonce'));
        const aggregateSignature = String(required(req.body, 'aggregateSignature'));
        const attributes = req.body.attributes ?? [];

        const orgId = await users.orgOf(userId);
        const outcome = await verifyAggregate({
            userId,
            orgId,
            nonce,
            aggregateSignature,
            attributes,
            action: 'LOGIN',
            resource: '-',
        });

        const tx = await gateway.submit(
            orgId,
            userId,
            'RecordAuthEvent',
            userId,
            'LOGIN',
            String(outcome.valid),
            String(outcome.signerCount),
            aggregateSignature,
            String(Math.round(outcome.verifyMs * 1000) / 1000)
        );

        if (!outcome.valid) {
            res.status(401).json({
                authenticated: false,
                reason: outcome.reason,
                txId: tx.txId,
                timings: timings({ absaVerifyMs: outcome.verifyMs, fabricSubmitMs: tx.latencyMs }),
            });
            return;
        }

        const { token, expiresAt } = sessions.createSession(userId, orgId, outcome.attributes);
        res.json({
            authenticated: true,
            token,
            expiresAt,
            userId,
            orgId,
            attributes: outcome.attributes,
            signerCount: outcome.signerCount,
            aggregateBytes: aggregateSignature.length / 2,
            txId: tx.txId,
            blockNumber: tx.blockNumber,
            timings: timings({ absaVerifyMs: outcome.verifyMs, fabricSubmitMs: tx.latencyMs }),
        });
    })
);

router.post(
    '/logout',
    handler(async (req, res) => {
        res.json({ ended: sessions.endSession(String(req.body.token ?? '')) });
    })
);

/**
 * Shared verification path for login and for record decryption.
 *
 * The public keys come from the ledger, never from the request. Verification itself is two
 * pairings whatever the signer count, so `verifyMs` is the figure the evaluation reports
 * as flat.
 */
export async function verifyAggregate({
    userId,
    orgId,
    nonce,
    aggregateSignature,
    attributes,
    action,
    resource,
}) {
    const redeemed = sessions.consumeChallenge(nonce, { userId, action, resource });
    if (!redeemed.ok) {
        return { valid: false, reason: redeemed.reason, signerCount: 0, verifyMs: 0, attributes: [] };
    }

    let onChain;
    try {
        const { result } = await gateway.evaluate(orgId, userId, 'GetUser', userId);
        onChain = result;
    } catch (error) {
        return {
            valid: false,
            reason: `Could not read registration from the ledger: ${error.message}`,
            signerCount: 0,
            verifyMs: 0,
            attributes: [],
        };
    }

    if (onChain.active === false) {
        return { valid: false, reason: 'User is suspended', signerCount: 0, verifyMs: 0, attributes: [] };
    }

    const claimed = attributes.length > 0 ? attributes : onChain.attributes;

    const started = performance.now();
    const outcome = absa.verifyRequest(redeemed.challenge, aggregateSignature, claimed, onChain.absaPublicKeys);
    const verifyMs = performance.now() - started;

    return {
        valid: outcome.valid,
        reason: outcome.reason,
        signerCount: outcome.signerCount ?? claimed.length,
        verifyMs,
        attributes: claimed,
        challenge: redeemed.challenge,
    };
}

/** Express middleware: require a valid session token. */
export function requireSession(req, _res, next) {
    const header = req.get('authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : req.body?.token;
    const entry = token ? sessions.session(token) : null;
    if (!entry) {
        next(unauthorized('A valid session token is required; authenticate first'));
        return;
    }
    req.session = entry;
    next();
}
