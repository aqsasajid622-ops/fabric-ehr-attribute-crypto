/*
 * System information: health, the attribute catalogue, and the authority directory.
 *
 * /health is the first thing to check when something is not working -- it reports each of
 * the four moving parts separately, so a failure points at the component rather than at
 * the request that happened to hit it.
 */

import express from 'express';

import { config } from '../config.js';
import * as gateway from '../fabric/gateway.js';
import * as ipfs from '../storage/ipfs.js';
import * as couch from '../storage/couch.js';
import * as authorities from '../services/authorities.js';
import * as users from '../services/users.js';
import { AUTHORITIES, ROLES, catalogue } from '../services/attributes.js';
import { handler } from '../util/http.js';

export const router = express.Router();

router.get(
    '/health',
    handler(async (_req, res) => {
        const [ipfsStatus, couchStatus, fabricStatus] = await Promise.all([
            ipfs.status(),
            couch.status(),
            fabricHealth(),
        ]);

        // Fabric reports null until someone registers, which is not a failure on a fresh
        // install -- only an explicit false means the ledger is unreachable.
        const healthy = ipfsStatus.online && couchStatus.online && fabricStatus.online !== false;
        res.status(healthy ? 200 : 503).json({
            healthy,
            ipfs: ipfsStatus,
            couchdb: couchStatus,
            fabric: fabricStatus,
            channel: config.fabric.channelName,
            chaincode: config.fabric.chaincodeName,
        });
    })
);

/** GET /api/system/attributes - what the registration form offers. */
router.get('/attributes', (_req, res) => {
    res.json({
        authorities: Object.values(AUTHORITIES).map(({ name, label, description, attributes }) => ({
            name,
            label,
            description,
            attributes,
        })),
        roles: Object.keys(ROLES),
        catalogue: catalogue(),
    });
});

/** GET /api/system/authorities - the live authorities, with their published parameters. */
router.get(
    '/authorities',
    handler(async (_req, res) => {
        res.json(await authorities.describe());
    })
);

async function fabricHealth() {
    try {
        const profiles = await users.listProfiles();
        if (profiles.length === 0) {
            return {
                online: null,
                detail: 'No users registered yet, so the ledger has not been contacted',
            };
        }
        const { latencyMs } = await gateway.evaluate(
            profiles[0].orgId,
            profiles[0].userId,
            'GetAllUsers'
        );
        return { online: true, latencyMs: Math.round(latencyMs), users: profiles.length };
    } catch (error) {
        return { online: false, error: error.message };
    }
}
