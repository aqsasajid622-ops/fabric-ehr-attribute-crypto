/*
 * Benchmarks over HTTP, so the Results tab can run them and show them.
 *
 * Runs are persisted to CouchDB, which means a result stays available after a restart and
 * two runs can be compared. The same suites are available from the command line through
 * scripts/benchmark.js, which additionally writes CSVs.
 */

import express from 'express';

import * as benchmarks from '../services/benchmarks.js';
import * as infra from '../services/benchmarks-infra.js';
import * as couch from '../storage/couch.js';
import { badRequest, handler, notFound } from '../util/http.js';

export const router = express.Router();

const SUITES = {
    absa: (options) => benchmarks.benchmarkAbsa(options),
    maabe: (options) => benchmarks.benchmarkMaabe(options),
    envelope: (options) => benchmarks.benchmarkEnvelope(options),
    paillier: (options) => benchmarks.benchmarkPaillier(options),
    fabric: (options) => infra.benchmarkFabric(options),
    ipfs: (options) => infra.benchmarkIpfs(options),
};

/** GET /api/bench - which suites exist. */
router.get('/', (_req, res) => {
    res.json({
        suites: Object.keys(SUITES),
        note: 'fabric and ipfs need the network and daemon running; the rest are self-contained',
    });
});

/** POST /api/bench/:suite  { ...options } */
router.post(
    '/:suite',
    handler(async (req, res) => {
        const { suite } = req.params;
        const run = SUITES[suite];
        if (!run) {
            throw badRequest(`Unknown suite '${suite}'; expected one of ${Object.keys(SUITES).join(', ')}`);
        }

        const started = Date.now();
        const result = await run(req.body ?? {});
        const runId = `bench:${suite}:${started}`;

        await couch.put('bench', runId, {
            type: 'benchmark',
            runId,
            suite,
            options: req.body ?? {},
            result,
            ranAt: new Date(started).toISOString(),
            durationMs: Date.now() - started,
        });

        res.json({ runId, suite, durationMs: Date.now() - started, ...result });
    })
);

/** GET /api/bench/runs - previous runs, newest first. */
router.get(
    '/runs',
    handler(async (_req, res) => {
        const documents = await couch.find('bench', { type: 'benchmark' }, { limit: 100 });
        res.json(
            documents
                .map(({ _id, _rev, ...rest }) => rest)
                .sort((a, b) => String(b.ranAt).localeCompare(String(a.ranAt)))
        );
    })
);

/** GET /api/bench/runs/:runId */
router.get(
    '/runs/:runId',
    handler(async (req, res) => {
        const document = await couch.get('bench', req.params.runId);
        if (!document) {
            throw notFound(`No benchmark run '${req.params.runId}'`);
        }
        const { _id, _rev, ...rest } = document;
        res.json(rest);
    })
);

/** GET /api/bench/runs/:runId.csv - the same run, as CSV. */
router.get(
    '/runs/:runId/csv',
    handler(async (req, res) => {
        const document = await couch.get('bench', req.params.runId);
        if (!document) {
            throw notFound(`No benchmark run '${req.params.runId}'`);
        }
        res.type('text/csv').send(benchmarks.toCsv(document.result));
    })
);
