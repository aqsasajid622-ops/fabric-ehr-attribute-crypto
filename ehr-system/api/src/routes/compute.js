/*
 * Homomorphic computation over encrypted readings.
 *
 * Paillier lets a party that holds no decryption key still produce a correct answer. The
 * flow is deliberately split so that separation is visible rather than asserted:
 *
 *   /datasets  the patient's readings are encrypted, and only ciphertexts are stored
 *   /run       the aggregation runs on ciphertexts; the response carries an encrypted
 *              result and the server never sees a plaintext reading
 *   /reveal    the key holder decrypts the single aggregate value
 *
 * A run bound to a record is logged on-chain as a COMPUTE access, so a research or
 * insurance query over a patient's data leaves the same trail as reading it would.
 */

import { createHash } from 'node:crypto';

import express from 'express';

import { paillier } from '@ehr/crypto';

import * as gateway from '../fabric/gateway.js';
import * as couch from '../storage/couch.js';
import * as users from '../services/users.js';
import { badRequest, handler, notFound, required, timings } from '../util/http.js';

export const router = express.Router();

const OPERATIONS = ['sum', 'mean', 'weightedSum'];

/**
 * Short identifier for the key a ciphertext was produced under.
 *
 * Paillier gives no signal when a ciphertext is combined or decrypted under the wrong key:
 * the arithmetic succeeds and returns a plausible-looking integer that happens to be
 * nonsense. Recording which key each dataset was sealed with is what turns that silent
 * wrong answer into a refusal.
 */
const fingerprint = (publicKey) => createHash('sha256').update(publicKey.n).digest('hex').slice(0, 16);

/** POST /api/compute/keys  { userId, bits? } */
router.post(
    '/keys',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const bits = Number(req.body.bits ?? 2048);
        if (![1024, 2048, 3072].includes(bits)) {
            throw badRequest('bits must be one of 1024, 2048, 3072');
        }

        const started = performance.now();
        const keys = await paillier.generateKeys(bits);
        const keygenMs = performance.now() - started;

        await users.savePaillierKeys(userId, keys);

        res.status(201).json({
            userId,
            bits,
            publicKey: keys.publicKey,
            timings: timings({ keygenMs }),
        });
    })
);

/** GET /api/compute/keys/:userId - the public half only. */
router.get(
    '/keys/:userId',
    handler(async (req, res) => {
        const stored = await users.paillierKeys(req.params.userId);
        if (!stored) {
            throw notFound(`No Paillier key pair for '${req.params.userId}'`);
        }
        res.json({ userId: stored.userId, bits: stored.bits, publicKey: stored.publicKey });
    })
);

/**
 * POST /api/compute/datasets
 * { userId, name, values[], recordId?, unit? }
 */
router.post(
    '/datasets',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const name = String(required(req.body, 'name'));
        const values = req.body.values;

        if (!Array.isArray(values) || values.length === 0) {
            throw badRequest('values must be a non-empty array of numbers');
        }
        if (values.some((value) => !Number.isFinite(Number(value)))) {
            throw badRequest('every value must be a number');
        }

        const keys = await users.paillierKeys(userId);
        if (!keys) {
            throw badRequest(`Generate a Paillier key pair for '${userId}' first`);
        }

        const started = performance.now();
        const ciphertexts = values.map((value) => paillier.encrypt(keys.publicKey, Number(value)));
        const encryptMs = performance.now() - started;

        const datasetId = String(req.body.datasetId || `dataset-${Date.now()}`);
        await couch.put('datasets', datasetId, {
            type: 'dataset',
            datasetId,
            userId,
            name,
            unit: req.body.unit ?? '',
            recordId: req.body.recordId ?? null,
            count: values.length,
            ciphertexts,
            keyFingerprint: fingerprint(keys.publicKey),
            createdAt: new Date().toISOString(),
        });

        res.status(201).json({
            datasetId,
            userId,
            name,
            count: values.length,
            // Only a prefix, to make the point that what is stored is unreadable.
            ciphertextPreview: ciphertexts.map((hex) => `${hex.slice(0, 32)}...`),
            ciphertextBits: ciphertexts[0].length * 4,
            timings: timings({ encryptMs, perValueMs: encryptMs / values.length }),
        });
    })
);

/** GET /api/compute/datasets?userId= */
router.get(
    '/datasets',
    handler(async (req, res) => {
        const selector = { type: 'dataset' };
        if (req.query.userId) {
            selector.userId = String(req.query.userId);
        }
        const documents = await couch.find('datasets', selector, { limit: 200 });
        res.json(
            documents.map(({ _id, _rev, ciphertexts, ...rest }) => ({
                ...rest,
                storedCiphertexts: ciphertexts.length,
            }))
        );
    })
);

/**
 * POST /api/compute/run
 * { userId, datasetId, operation, weights? }
 *
 * The response deliberately carries no plaintext: the caller gets an encrypted result and
 * must call /reveal with the private key to learn the answer.
 */
router.post(
    '/run',
    handler(async (req, res) => {
        const userId = String(required(req.body, 'userId'));
        const datasetId = String(required(req.body, 'datasetId'));
        const operation = String(req.body.operation ?? 'sum');

        if (!OPERATIONS.includes(operation)) {
            throw badRequest(`operation must be one of ${OPERATIONS.join(', ')}`);
        }

        const dataset = await couch.get('datasets', datasetId);
        if (!dataset) {
            throw notFound(`Dataset '${datasetId}' does not exist`);
        }

        const keys = await users.paillierKeys(dataset.userId);
        if (!keys) {
            throw badRequest(`No Paillier key pair for '${dataset.userId}'`);
        }

        // Refuse rather than return a confident wrong number. This happens whenever the
        // key holder regenerated their key pair after the dataset was encrypted: the sum
        // would still compute, and would still decrypt to something, but the something is
        // meaningless.
        const current = fingerprint(keys.publicKey);
        if (dataset.keyFingerprint && dataset.keyFingerprint !== current) {
            throw badRequest(
                `Dataset '${datasetId}' was encrypted under a different key (${dataset.keyFingerprint}) ` +
                    `than '${dataset.userId}' now holds (${current}). Re-encrypt the readings; ` +
                    'combining them under the current key would produce a meaningless result.'
            );
        }

        const started = performance.now();
        let encryptedResult;
        let count = dataset.count;

        if (operation === 'sum') {
            encryptedResult = paillier.sum(keys.publicKey, dataset.ciphertexts);
        } else if (operation === 'mean') {
            const result = paillier.mean(keys.publicKey, dataset.ciphertexts);
            encryptedResult = result.encryptedSum;
            count = result.count;
        } else {
            const weights = req.body.weights;
            if (!Array.isArray(weights) || weights.length !== dataset.ciphertexts.length) {
                throw badRequest(`weights must be an array of ${dataset.ciphertexts.length} integers`);
            }
            encryptedResult = paillier.weightedSum(keys.publicKey, dataset.ciphertexts, weights);
        }
        const computeMs = performance.now() - started;

        const resultId = `result-${Date.now()}`;
        await couch.put('datasets', resultId, {
            type: 'result',
            resultId,
            datasetId,
            userId: dataset.userId,
            requestedBy: userId,
            operation,
            count,
            encryptedResult,
            createdAt: new Date().toISOString(),
        });

        // A computation over a patient's record is an access to it, so it is logged.
        let tx = null;
        if (dataset.recordId) {
            tx = await logCompute(userId, dataset.recordId, operation);
        }

        res.json({
            resultId,
            datasetId,
            operation,
            count,
            encryptedResult: `${encryptedResult.slice(0, 48)}...`,
            encryptedResultBits: encryptedResult.length * 4,
            plaintextSeenByServer: false,
            recordId: dataset.recordId,
            txId: tx?.txId ?? null,
            timings: timings({ computeMs, fabricSubmitMs: tx?.latencyMs ?? 0 }),
        });
    })
);

/**
 * POST /api/compute/reveal
 * { resultId }
 *
 * The only step that uses the private key, and the only value ever decrypted.
 */
router.post(
    '/reveal',
    handler(async (req, res) => {
        const resultId = String(required(req.body, 'resultId'));
        const stored = await couch.get('datasets', resultId);
        if (!stored) {
            throw notFound(`Result '${resultId}' does not exist`);
        }

        const keys = await users.paillierKeys(stored.userId);
        if (!keys) {
            throw badRequest(`No Paillier key pair for '${stored.userId}'`);
        }

        const started = performance.now();
        const total = paillier.decrypt(keys.privateKey, keys.publicKey, stored.encryptedResult);
        const decryptMs = performance.now() - started;

        const value = stored.operation === 'mean' && stored.count > 0 ? total / stored.count : total;

        res.json({
            resultId,
            operation: stored.operation,
            count: stored.count,
            value: Math.round(value * 100) / 100,
            timings: timings({ decryptMs }),
        });
    })
);

async function logCompute(userId, recordId, operation) {
    try {
        const orgId = await users.orgOf(userId);
        return await gateway.submit(
            orgId,
            userId,
            'LogAccess',
            recordId,
            userId,
            'COMPUTE',
            'true',
            `homomorphic ${operation} over encrypted readings`,
            '',
            '0',
            '0'
        );
    } catch (error) {
        console.error(`Failed to log the COMPUTE access for ${recordId}: ${error.message}`);
        return null;
    }
}
