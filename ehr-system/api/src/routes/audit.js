/*
 * The audit trail.
 *
 * Everything here is read straight from the ledger through CouchDB rich queries in the
 * chaincode -- nothing is served from the application's own index. That matters: the
 * point of putting access activity on a replicated chain is that the audit view cannot be
 * quietly edited by whoever runs the application server.
 */

import express from 'express';

import * as gateway from '../fabric/gateway.js';
import * as users from '../services/users.js';
import { badRequest, handler, timings } from '../util/http.js';

export const router = express.Router();

/** GET /api/audit/record/:recordId */
router.get(
    '/record/:recordId',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'QueryAccessByRecord',
            req.params.recordId
        );
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/audit/user/:userId - what this user has done. */
router.get(
    '/user/:userId',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'QueryAccessByRequester',
            req.params.userId
        );
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/audit/auth/:userId - authentication events for one user. */
router.get(
    '/auth/:userId',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'QueryAuthEvents',
            req.params.userId
        );
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/audit/denied - every refused access, the view an auditor starts from. */
router.get(
    '/denied',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(orgId, reader, 'QueryDeniedAccess');
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/audit/all */
router.get(
    '/all',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(orgId, reader, 'GetAllAccessLogs');
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/**
 * POST /api/audit/query  { selector }
 * Any CouchDB selector, for the ad-hoc queries an evaluation chapter tends to need.
 */
router.post(
    '/query',
    handler(async (req, res) => {
        const selector = req.body?.selector;
        if (!selector || typeof selector !== 'object') {
            throw badRequest('A CouchDB selector object is required');
        }
        const { orgId, reader } = await readerFor(req);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'QueryBySelector',
            JSON.stringify({ selector })
        );
        res.json({ entries: sortByTime(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/audit/summary - counts for the dashboard header. */
router.get(
    '/summary',
    handler(async (req, res) => {
        const { orgId, reader } = await readerFor(req);
        const [access, records, registered] = await Promise.all([
            gateway.evaluate(orgId, reader, 'GetAllAccessLogs'),
            gateway.evaluate(orgId, reader, 'GetAllRecords'),
            gateway.evaluate(orgId, reader, 'GetAllUsers'),
        ]);

        const entries = access.result ?? [];
        res.json({
            users: (registered.result ?? []).length,
            records: (records.result ?? []).length,
            accessAttempts: entries.length,
            granted: entries.filter((entry) => entry.granted).length,
            denied: entries.filter((entry) => !entry.granted).length,
            byAction: countBy(entries, 'action'),
        });
    })
);

async function readerFor(req) {
    const requested = req.query.as ?? req.body?.as;
    if (requested) {
        return { reader: String(requested), orgId: await users.orgOf(String(requested)) };
    }
    const profiles = await users.listProfiles();
    if (profiles.length === 0) {
        throw badRequest('No users are registered yet');
    }
    return { reader: profiles[0].userId, orgId: profiles[0].orgId };
}

/** Newest first. The ledger does not order rich-query results, so the caller must. */
function sortByTime(entries) {
    return [...(entries ?? [])].sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));
}

function countBy(entries, field) {
    return entries.reduce((counts, entry) => {
        const key = entry[field] ?? 'unknown';
        counts[key] = (counts[key] ?? 0) + 1;
        return counts;
    }, {});
}
