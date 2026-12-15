/*
 * Records: encrypt and publish, then decrypt under attribute policy.
 *
 * The upload path is MA-ABE encapsulation, AES-256-GCM sealing, an IPFS add, and one
 * Fabric transaction carrying the CID, the policy and the envelope hash. The plaintext
 * never reaches the ledger and the key never reaches IPFS.
 *
 * The decryption path is deliberately unforgiving and deliberately noisy: ABSA
 * authentication first, envelope integrity second, MA-ABE policy third, and every outcome
 * -- including both kinds of refusal -- written to the ledger before the response is sent.
 * A denial that left no trace would defeat the point of the audit trail.
 */

import express from 'express';
import multer from 'multer';

import { hybrid, PolicyNotSatisfiedError, policyAttributes } from '@ehr/crypto';

import { config } from '../config.js';
import * as gateway from '../fabric/gateway.js';
import * as ipfs from '../storage/ipfs.js';
import * as couch from '../storage/couch.js';
import * as authorities from '../services/authorities.js';
import * as downloads from '../services/downloads.js';
import * as users from '../services/users.js';
import { defaultPolicy } from '../services/attributes.js';
import { verifyAggregate } from './auth.js';
import { badRequest, forbidden, handler, notFound, required, timings, unauthorized } from '../util/http.js';

export const router = express.Router();

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.upload.maxBytes },
});

/**
 * POST /api/records
 * multipart: file + fields, or JSON: { patientId, content, policy | clinicalClause, ... }
 */
router.post(
    '/',
    upload.single('file'),
    handler(async (req, res) => {
        const body = req.body ?? {};
        const patientId = String(required(body, 'patientId'));
        const uploadedBy = String(required(body, 'uploadedBy'));
        const recordId = String(body.recordId || `record-${Date.now()}`);

        const payload = req.file
            ? req.file.buffer
            : Buffer.from(String(required(body, 'content')), 'utf8');

        const policy = String(body.policy || defaultPolicy(patientId, body.clinicalClause)).trim();
        if (!policy) {
            throw badRequest('An access policy is required');
        }

        const orgId = await users.orgOf(uploadedBy);
        const started = performance.now();

        // Mint any attribute the policy names that no authority has published yet --
        // typically the patient's own ownership attribute.
        await authorities.ensureAttributes(policyAttributes(policy));
        const publicKeys = await authorities.maabePublicKeys();

        const metadata = {
            title: body.title || req.file?.originalname || recordId,
            recordType: body.recordType || 'clinical-note',
            contentType: req.file?.mimetype || 'application/json',
            uploadedBy,
        };

        const sealed = hybrid.seal(payload, policy, publicKeys, metadata);
        const envelopeBytes = hybrid.serialise(sealed.envelope);
        const envelopeHash = hybrid.digest(sealed.envelope);

        const stored = await ipfs.add(envelopeBytes);

        const tx = await gateway.submit(
            orgId,
            uploadedBy,
            'CreateRecord',
            recordId,
            patientId,
            stored.cid,
            policy,
            envelopeHash,
            JSON.stringify({ ...metadata, sizes: sealed.sizes })
        );

        await couch.put('meta', `record:${recordId}`, {
            type: 'record',
            recordId,
            patientId,
            cid: stored.cid,
            policy,
            envelopeHash,
            metadata,
            sizes: sealed.sizes,
            gatewayUrl: ipfs.gatewayUrl(stored.cid),
            txId: tx.txId,
        });

        res.status(201).json({
            recordId,
            patientId,
            policy,
            cid: stored.cid,
            gatewayUrl: ipfs.gatewayUrl(stored.cid),
            envelopeHash,
            metadata,
            sizes: { ...sealed.sizes, envelopeBytes: envelopeBytes.length, ipfsBytes: stored.size },
            txId: tx.txId,
            blockNumber: tx.blockNumber,
            timings: timings({
                ...sealed.timings,
                ipfsAddMs: stored.addMs,
                fabricSubmitMs: tx.latencyMs,
                endToEndMs: performance.now() - started,
            }),
        });
    })
);

/** GET /api/records?patientId=&as= */
router.get(
    '/',
    handler(async (req, res) => {
        const reader = String(req.query.as || (await anyUser()));
        const orgId = await users.orgOf(reader);

        const { result, latencyMs } = req.query.patientId
            ? await gateway.evaluate(orgId, reader, 'QueryRecordsByPatient', String(req.query.patientId))
            : await gateway.evaluate(orgId, reader, 'GetAllRecords');

        res.json({
            records: (result ?? []).map(withGatewayUrl),
            timings: timings({ fabricEvaluateMs: latencyMs }),
        });
    })
);

/** GET /api/records/:recordId?as= */
router.get(
    '/:recordId',
    handler(async (req, res) => {
        const reader = String(req.query.as || (await anyUser()));
        const orgId = await users.orgOf(reader);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'GetRecord',
            req.params.recordId
        );
        res.json({ ...withGatewayUrl(result), timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/** GET /api/records/:recordId/history - every ledger version of the record entry. */
router.get(
    '/:recordId/history',
    handler(async (req, res) => {
        const reader = String(req.query.as || (await anyUser()));
        const orgId = await users.orgOf(reader);
        const { result, latencyMs } = await gateway.evaluate(
            orgId,
            reader,
            'GetRecordHistory',
            req.params.recordId
        );
        res.json({ history: result ?? [], timings: timings({ fabricEvaluateMs: latencyMs }) });
    })
);

/**
 * POST /api/records/:recordId/decrypt
 * { userId, nonce, aggregateSignature, attributes[] }
 */
router.post(
    '/:recordId/decrypt',
    handler(async (req, res) => {
        const { recordId } = req.params;
        const userId = String(required(req.body, 'userId'));
        const nonce = String(required(req.body, 'nonce'));
        const aggregateSignature = String(required(req.body, 'aggregateSignature'));
        const attributes = req.body.attributes ?? [];

        const orgId = await users.orgOf(userId);
        const started = performance.now();

        // 1. Authenticate the request itself.
        const auth = await verifyAggregate({
            userId,
            orgId,
            nonce,
            aggregateSignature,
            attributes,
            action: 'DECRYPT',
            resource: recordId,
        });

        if (!auth.valid) {
            const tx = await logAccess(orgId, userId, recordId, 'DECRYPT', false, auth, aggregateSignature);
            throw unauthorized(`ABSA verification failed: ${auth.reason}`, {
                txId: tx?.txId,
                timings: timings({ absaVerifyMs: auth.verifyMs }),
            });
        }

        // 2. Fetch the envelope and check it is the one the ledger committed to.
        const { result: record } = await gateway.evaluate(orgId, userId, 'GetRecord', recordId);
        const fetched = await ipfs.cat(record.cid);
        const envelope = hybrid.deserialise(fetched.bytes);
        const actualHash = hybrid.digest(envelope);

        if (actualHash !== record.envelopeHash) {
            const auditTx = await logAccess(
                orgId,
                userId,
                recordId,
                'DECRYPT',
                false,
                { ...auth, reason: 'envelope hash mismatch' },
                aggregateSignature
            );
            throw forbidden('Stored envelope does not match the hash committed on-chain', {
                expected: record.envelopeHash,
                actual: actualHash,
                txId: auditTx?.txId,
            });
        }

        // 3. Attempt MA-ABE decryption. Failure here is an access denial, not a fault.
        const bundle = await users.keyBundle(userId);
        let opened;
        try {
            opened = hybrid.open(envelope, bundle.maabe);
        } catch (error) {
            const denied = error instanceof PolicyNotSatisfiedError;
            const reason = denied
                ? `Attributes do not satisfy the policy: ${record.policy}`
                : `Decryption failed: ${error.message}`;
            const tx = await logAccess(
                orgId,
                userId,
                recordId,
                'DECRYPT',
                false,
                { ...auth, reason },
                aggregateSignature
            );
            throw forbidden(reason, {
                policy: record.policy,
                heldAttributes: auth.attributes,
                txId: tx?.txId,
                blockNumber: tx?.blockNumber,
                timings: timings({ absaVerifyMs: auth.verifyMs, ipfsCatMs: fetched.catMs }),
            });
        }

        // 4. Record the successful access before returning the plaintext.
        const tx = await logAccess(
            orgId,
            userId,
            recordId,
            'DECRYPT',
            true,
            { ...auth, reason: 'policy satisfied' },
            aggregateSignature
        );

        // Park the plaintext so the page can fetch it as a real file rather than receiving
        // a base64 copy of a scan inside this JSON body.
        const offer = downloads.offer({
            bytes: opened.plaintext,
            filename: downloadName(record, recordId),
            contentType: record.metadata?.contentType || 'application/octet-stream',
            recordId,
            userId,
        });

        res.json({
            recordId,
            granted: true,
            policy: record.policy,
            cid: record.cid,
            metadata: record.metadata,
            content: decodeForDisplay(opened.plaintext, Boolean(offer)),
            download: offer,
            signerCount: auth.signerCount,
            aggregateBytes: aggregateSignature.length / 2,
            txId: tx?.txId ?? null,
            blockNumber: tx?.blockNumber ?? null,
            timings: timings({
                absaVerifyMs: auth.verifyMs,
                ipfsCatMs: fetched.catMs,
                ...opened.timings,
                fabricSubmitMs: tx?.latencyMs ?? 0,
                endToEndMs: performance.now() - started,
            }),
        });
    })
);

/**
 * GET /api/records/:recordId/download/:token[?inline=1]
 *
 * Hand back the decrypted bytes behind a handle issued by a successful decryption. No
 * separate authorisation check: the token is only ever produced after ABSA verification
 * and MA-ABE decryption both passed, and it is bound to this record and expires on its own.
 *
 * The access is already on the ledger from the decryption that minted the token, so this
 * does not write a second entry -- one clinical action should read as one audit event.
 */
router.get(
    '/:recordId/download/:token',
    handler(async (req, res) => {
        const entry = downloads.claim(req.params.recordId, req.params.token);
        if (!entry) {
            throw notFound('That download link has expired or does not exist. Decrypt the record again.');
        }

        const disposition = req.query.inline ? 'inline' : 'attachment';
        res.setHeader('content-type', entry.contentType);
        res.setHeader('content-length', entry.bytes.length);
        res.setHeader(
            'content-disposition',
            `${disposition}; filename="${entry.filename.replace(/"/g, '')}"; filename*=UTF-8''${encodeURIComponent(entry.filename)}`
        );
        // Decrypted patient data: never let a proxy or the browser keep a copy.
        res.setHeader('cache-control', 'no-store, private');
        res.send(entry.bytes);
    })
);

/** POST /api/records/:recordId/grant  { patientId, granteeId } */
router.post(
    '/:recordId/grant',
    handler(async (req, res) => {
        const granteeId = String(required(req.body, 'granteeId'));
        const actor = String(required(req.body, 'patientId'));
        const orgId = await users.orgOf(actor);
        const tx = await gateway.submit(orgId, actor, 'GrantAccess', req.params.recordId, granteeId);
        res.json({ ...tx.result, txId: tx.txId, timings: timings({ fabricSubmitMs: tx.latencyMs }) });
    })
);

/** POST /api/records/:recordId/revoke  { patientId, granteeId } */
router.post(
    '/:recordId/revoke',
    handler(async (req, res) => {
        const granteeId = String(required(req.body, 'granteeId'));
        const actor = String(required(req.body, 'patientId'));
        const orgId = await users.orgOf(actor);
        const tx = await gateway.submit(orgId, actor, 'RevokeAccess', req.params.recordId, granteeId);
        res.json({ ...tx.result, txId: tx.txId, timings: timings({ fabricSubmitMs: tx.latencyMs }) });
    })
);

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/**
 * Write the access attempt to the ledger. Never allowed to mask the original outcome:
 * if the audit write itself fails the reason is logged and the caller still gets the
 * verdict that was actually reached.
 */
async function logAccess(orgId, userId, recordId, action, granted, auth, aggregateSignature) {
    try {
        return await gateway.submit(
            orgId,
            userId,
            'LogAccess',
            recordId,
            userId,
            action,
            String(granted),
            auth.reason ?? '',
            aggregateSignature ?? '',
            String(auth.signerCount ?? 0),
            String(Math.round((auth.verifyMs ?? 0) * 1000) / 1000)
        );
    } catch (error) {
        console.error(`Failed to write the access log for ${recordId}/${userId}: ${error.message}`);
        return null;
    }
}

function withGatewayUrl(record) {
    return record?.cid ? { ...record, gatewayUrl: ipfs.gatewayUrl(record.cid) } : record;
}

/**
 * Render the plaintext for the UI. A NUL or stray control byte means this is a scan, a
 * video or a PDF; the bytes decide, not the content type the uploader declared.
 *
 * Binary payloads are described rather than embedded. Base64 in the JSON body would inflate
 * a 5 MB scan to nearly 7 MB and hold it twice in memory for no benefit, so the page gets
 * a download handle instead. The one case that still inlines base64 is a binary payload
 * too large for the download cache, where a handle could not be issued and returning
 * nothing at all would be worse.
 */
function decodeForDisplay(plaintext, hasDownload) {
    const sample = plaintext.subarray(0, Math.min(512, plaintext.length));
    const binary = sample.some((byte) => byte < 0x09 || (byte > 0x0d && byte < 0x20));

    if (binary) {
        return hasDownload
            ? { encoding: 'binary', bytes: plaintext.length }
            : { encoding: 'base64', bytes: plaintext.length, data: plaintext.toString('base64') };
    }

    const text = plaintext.toString('utf8');
    try {
        return { encoding: 'json', bytes: plaintext.length, data: JSON.parse(text) };
    } catch {
        return { encoding: 'utf8', bytes: plaintext.length, data: text };
    }
}

/** A sensible file name: what was uploaded if we know it, otherwise the record id. */
function downloadName(record, recordId) {
    const title = record.metadata?.title;
    const extension = EXTENSIONS[record.metadata?.contentType] ?? '';
    if (typeof title === 'string' && title.trim() !== '') {
        const clean = title.replace(/[\\/:*?"<>|]/g, '_').trim();
        return /\.[A-Za-z0-9]{1,5}$/.test(clean) ? clean : `${clean}${extension}`;
    }
    return `${recordId}${extension || '.bin'}`;
}

const EXTENSIONS = {
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/gif': '.gif',
    'image/webp': '.webp',
    'video/mp4': '.mp4',
    'video/quicktime': '.mov',
    'video/x-matroska': '.mkv',
    'application/pdf': '.pdf',
    'application/dicom': '.dcm',
    'application/json': '.json',
    'text/plain': '.txt',
};

/** Any registered identity, for read-only queries that do not name one. */
async function anyUser() {
    const profiles = await users.listProfiles();
    if (profiles.length === 0) {
        throw badRequest('No users are registered yet; register one before querying records');
    }
    return profiles[0].userId;
}
