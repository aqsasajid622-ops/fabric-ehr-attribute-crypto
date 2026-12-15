/*
 * The EHR API server.
 *
 * Everything the browser touches goes through here: Fabric, IPFS, CouchDB and the crypto
 * library are all server-side. That is a security decision, not a convenience -- the IPFS
 * RPC has no CORS headers and no authentication, so a page allowed to call it directly
 * would have pin and configuration control over the node.
 *
 * The frontend is served from the same origin as the API, so there is no CORS
 * configuration to get wrong and no cross-origin credential handling.
 */

import path from 'node:path';

import express from 'express';

import { config, projectRoot } from './config.js';
import { closeAll } from './fabric/gateway.js';
import * as authorities from './services/authorities.js';
import { router as auth } from './routes/auth.js';
import { router as records } from './routes/records.js';
import { router as compute } from './routes/compute.js';
import { router as audit } from './routes/audit.js';
import { router as bench } from './routes/bench.js';
import { router as system } from './routes/system.js';

const app = express();

app.use(express.json({ limit: '32mb' }));
app.use(express.urlencoded({ extended: true, limit: '32mb' }));

app.use((req, _res, next) => {
    console.log(`${new Date().toISOString()} ${req.method} ${req.originalUrl}`);
    next();
});

app.use('/api/auth', auth);
app.use('/api/records', records);
app.use('/api/compute', compute);
app.use('/api/audit', audit);
app.use('/api/bench', bench);
app.use('/api/system', system);

app.use(express.static(path.join(projectRoot, 'frontend')));

// The generated evaluation datasets, so the Results tab can load one without a round trip
// through the user's filesystem. Read-only and non-sensitive: they are timing measurements.
app.use('/data', express.static(path.join(projectRoot, 'data'), { extensions: ['csv'] }));

app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'No such endpoint' });
});

// Error middleware. HttpError carries a status and structured details; anything else is a
// bug and is reported as a 500 with its message rather than swallowed.
app.use((error, _req, res, _next) => {
    const status = error.status ?? 500;
    if (status >= 500) {
        console.error(error);
    }
    res.status(status).json({
        error: error.message ?? 'Unexpected error',
        ...(error.details ? { details: error.details } : {}),
    });
});

async function main() {
    // Load or create the attribute authorities before accepting traffic. Doing it lazily
    // would let two concurrent registrations each generate a different key set.
    console.log('Loading attribute authorities...');
    await authorities.load();
    const loaded = await authorities.describe();
    for (const authority of loaded) {
        console.log(`  ${authority.authority.padEnd(6)} ${authority.attributes.length} attributes  (${authority.label})`);
    }

    const server = app.listen(config.port, () => {
        console.log('');
        console.log(`  EHR system listening on http://localhost:${config.port}`);
        console.log(`  channel '${config.fabric.channelName}', chaincode '${config.fabric.chaincodeName}'`);
        console.log(`  IPFS ${config.ipfs.url}`);
        console.log(`  CouchDB ${config.couch.url.replace(/\/\/[^@]*@/, '//***@')}`);
        console.log('');
    });

    const shutdown = (signal) => {
        console.log(`\n${signal} received, closing connections...`);
        server.close(() => {
            closeAll();
            process.exit(0);
        });
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((error) => {
    console.error('Failed to start:', error.message);
    console.error(
        'Check that CouchDB is reachable (docker compose -f docker/compose.yaml up -d) ' +
            'and that the IPFS daemon is running.'
    );
    process.exit(1);
});
