/*
 * Challenges and sessions.
 *
 * Authentication is challenge-response over ABSA. The server mints a nonce bound to the
 * exact action and resource being requested; the client signs that challenge with the
 * attribute keys the policy calls for; the server verifies one aggregate signature.
 *
 * Binding the action and resource into the signed bytes is what stops a token captured
 * from a READ of one record being replayed as a DECRYPT of another, and the single-use
 * nonce stops it being replayed at all. Both are held in memory: a restart invalidates
 * every outstanding challenge and session, which is the correct behaviour for state that
 * should never outlive the process.
 */

import { randomBytes } from 'node:crypto';

import { absa } from '@ehr/crypto';

import { config } from '../config.js';

const challenges = new Map();
const sessions = new Map();

/** Mint a challenge for one specific action on one specific resource. */
export function issueChallenge({ userId, action, resource }) {
    sweep();
    const nonce = absa.newNonce();
    const issuedAt = Date.now();
    const expiresAt = issuedAt + config.auth.challengeTtlMs;
    const challenge = absa.buildChallenge({ userId, action, resource, nonce, issuedAt, expiresAt });

    challenges.set(nonce, { nonce, userId, action, resource, challenge, expiresAt, used: false });
    return { nonce, challenge, expiresAt, ttlMs: config.auth.challengeTtlMs };
}

/**
 * Redeem a challenge. Single use: a nonce that has already been presented is refused even
 * if it has not expired.
 */
export function consumeChallenge(nonce, { userId, action, resource }) {
    const entry = challenges.get(nonce);
    if (!entry) {
        return { ok: false, reason: 'Unknown or expired challenge' };
    }
    if (entry.used) {
        return { ok: false, reason: 'Challenge has already been used' };
    }
    if (Date.now() > entry.expiresAt) {
        challenges.delete(nonce);
        return { ok: false, reason: 'Challenge has expired' };
    }
    if (entry.userId !== userId) {
        return { ok: false, reason: 'Challenge was issued to a different user' };
    }
    if (action && entry.action !== action) {
        return { ok: false, reason: `Challenge was issued for action ${entry.action}, not ${action}` };
    }
    if (resource && entry.resource !== resource) {
        return { ok: false, reason: `Challenge was issued for resource ${entry.resource}` };
    }

    entry.used = true;
    challenges.delete(nonce);
    return { ok: true, challenge: entry.challenge };
}

export function peekChallenge(nonce) {
    return challenges.get(nonce) ?? null;
}

export function createSession(userId, orgId, attributes) {
    sweep();
    const token = randomBytes(24).toString('hex');
    const expiresAt = Date.now() + config.auth.sessionTtlMs;
    sessions.set(token, { token, userId, orgId, attributes, expiresAt });
    return { token, expiresAt };
}

export function session(token) {
    const entry = sessions.get(token);
    if (!entry) {
        return null;
    }
    if (Date.now() > entry.expiresAt) {
        sessions.delete(token);
        return null;
    }
    return entry;
}

export function endSession(token) {
    return sessions.delete(token);
}

function sweep() {
    const now = Date.now();
    for (const [nonce, entry] of challenges) {
        if (now > entry.expiresAt) {
            challenges.delete(nonce);
        }
    }
    for (const [token, entry] of sessions) {
        if (now > entry.expiresAt) {
            sessions.delete(token);
        }
    }
}
