/*
 * EHR contract.
 *
 * What lives here is deliberately narrow. Patient records themselves are encrypted with
 * MA-ABE and stored on IPFS; the ledger holds only the pointer to them (the CID), the
 * hash that proves the stored bytes were not altered, and the tamper-evident trail of who
 * authenticated and who tried to read what. Nothing on this chain is confidential, which
 * is what makes it safe to replicate across organisations.
 *
 * Every document carries a `docType` so CouchDB rich queries can select by kind. The
 * channel must therefore be running with CouchDB as the state database.
 *
 * Determinism matters: every peer executes this code independently and the results must
 * match byte for byte, so timestamps come from the transaction (getTxTimestamp) and JSON
 * is serialised with sorted keys. Date.now() and unordered object keys would produce
 * endorsement mismatches.
 */

'use strict';

const { Contract } = require('fabric-contract-api');
const stringify = require('json-stringify-deterministic');
const sortKeysRecursive = require('sort-keys-recursive');

const DOC_TYPE = {
    USER: 'user',
    RECORD: 'record',
    ACCESS: 'access',
    AUTH: 'auth',
    CONSENT: 'consent',
};

const ACTIONS = ['READ', 'DECRYPT', 'COMPUTE', 'GRANT', 'REVOKE', 'CREATE'];

class EHRContract extends Contract {
    // -----------------------------------------------------------------------
    // lifecycle
    // -----------------------------------------------------------------------

    async InitLedger(ctx) {
        await ctx.stub.putState(
            'meta:ledger',
            toBytes({
                docType: 'meta',
                initialised: true,
                initialisedAt: txTimestamp(ctx),
                schemaVersion: 1,
            })
        );
        return 'EHR ledger initialised';
    }

    // -----------------------------------------------------------------------
    // identity and attributes
    // -----------------------------------------------------------------------

    /**
     * Publish a user's attributes and the ABSA public keys that go with them.
     *
     * The public keys are the anchor for every later authentication: the verifier sums
     * the keys for the attributes a requester claims and checks one pairing equation
     * against them. Reading them from the ledger rather than from the request is what
     * stops a requester presenting keys of their own choosing.
     */
    async RegisterUser(ctx, userId, role, mspId, attributesJson, absaPublicKeysJson, maabeGid) {
        if (await this.UserExists(ctx, userId)) {
            throw new Error(`User ${userId} is already registered`);
        }

        const attributes = parseJson(attributesJson, 'attributes');
        const absaPublicKeys = parseJson(absaPublicKeysJson, 'absaPublicKeys');
        if (!Array.isArray(attributes)) {
            throw new Error('attributes must be a JSON array');
        }

        const missing = attributes.filter((attribute) => !absaPublicKeys[attribute]);
        if (missing.length > 0) {
            throw new Error(`Missing ABSA public keys for attributes: ${missing.join(', ')}`);
        }

        const user = {
            docType: DOC_TYPE.USER,
            userId,
            role,
            mspId,
            attributes,
            absaPublicKeys,
            maabeGid: maabeGid || userId,
            certificateId: ctx.clientIdentity.getID(),
            registeredAt: txTimestamp(ctx),
            active: true,
        };

        await ctx.stub.putState(userKey(userId), toBytes(user));
        ctx.stub.setEvent('UserRegistered', toBytes({ userId, role, attributes }));
        return stringify(sortKeysRecursive(user));
    }

    async GetUser(ctx, userId) {
        const bytes = await ctx.stub.getState(userKey(userId));
        if (!bytes || bytes.length === 0) {
            throw new Error(`User ${userId} does not exist`);
        }
        return bytes.toString();
    }

    async UserExists(ctx, userId) {
        const bytes = await ctx.stub.getState(userKey(userId));
        return Boolean(bytes && bytes.length > 0);
    }

    /** Suspend a user without deleting the audit trail that refers to them. */
    async SetUserActive(ctx, userId, active) {
        const user = JSON.parse(await this.GetUser(ctx, userId));
        user.active = active === 'true' || active === true;
        user.updatedAt = txTimestamp(ctx);
        await ctx.stub.putState(userKey(userId), toBytes(user));
        return stringify(sortKeysRecursive(user));
    }

    async QueryUsersByRole(ctx, role) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.USER, role } });
    }

    async GetAllUsers(ctx) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.USER } });
    }

    // -----------------------------------------------------------------------
    // authentication events
    // -----------------------------------------------------------------------

    /**
     * Record the outcome of an ABSA authentication.
     *
     * Failures are recorded as deliberately as successes -- a run of failed attempts
     * against one patient's records is exactly what an audit needs to surface.
     */
    async RecordAuthEvent(ctx, userId, event, success, signerCount, aggregateSignature, verifyMs) {
        const record = {
            docType: DOC_TYPE.AUTH,
            userId,
            event,
            success: success === 'true' || success === true,
            signerCount: Number(signerCount) || 0,
            aggregateSignature,
            verifyMs: Number(verifyMs) || 0,
            txId: ctx.stub.getTxID(),
            mspId: ctx.clientIdentity.getMSPID(),
            timestamp: txTimestamp(ctx),
        };

        await ctx.stub.putState(authKey(userId, ctx.stub.getTxID()), toBytes(record));
        ctx.stub.setEvent('AuthEventRecorded', toBytes({ userId, event, success: record.success }));
        return stringify(sortKeysRecursive(record));
    }

    async QueryAuthEvents(ctx, userId) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.AUTH, userId } });
    }

    // -----------------------------------------------------------------------
    // records
    // -----------------------------------------------------------------------

    /**
     * Register an encrypted record that now lives on IPFS.
     *
     * `cid` addresses the encrypted envelope and `envelopeHash` is the SHA-256 of the
     * exact bytes stored. IPFS content addressing already makes substitution detectable;
     * carrying the hash on-chain as well means the check does not depend on trusting the
     * IPFS node that serves the bytes back.
     */
    async CreateRecord(ctx, recordId, patientId, cid, policy, envelopeHash, metadataJson) {
        if (await this.RecordExists(ctx, recordId)) {
            throw new Error(`Record ${recordId} already exists`);
        }
        if (!cid) {
            throw new Error('An IPFS CID is required');
        }
        if (!policy) {
            throw new Error('An access policy is required');
        }

        const record = {
            docType: DOC_TYPE.RECORD,
            recordId,
            patientId,
            cid,
            policy,
            envelopeHash,
            metadata: parseJson(metadataJson || '{}', 'metadata'),
            createdBy: ctx.clientIdentity.getID(),
            mspId: ctx.clientIdentity.getMSPID(),
            createdAt: txTimestamp(ctx),
            txId: ctx.stub.getTxID(),
        };

        await ctx.stub.putState(recordKey(recordId), toBytes(record));
        ctx.stub.setEvent('RecordCreated', toBytes({ recordId, patientId, cid, policy }));
        return stringify(sortKeysRecursive(record));
    }

    async GetRecord(ctx, recordId) {
        const bytes = await ctx.stub.getState(recordKey(recordId));
        if (!bytes || bytes.length === 0) {
            throw new Error(`Record ${recordId} does not exist`);
        }
        return bytes.toString();
    }

    async RecordExists(ctx, recordId) {
        const bytes = await ctx.stub.getState(recordKey(recordId));
        return Boolean(bytes && bytes.length > 0);
    }

    /** Replace a record's access policy; the re-encrypted envelope gets a new CID. */
    async UpdateRecordPolicy(ctx, recordId, policy, cid, envelopeHash) {
        const record = JSON.parse(await this.GetRecord(ctx, recordId));
        record.policy = policy;
        record.cid = cid;
        record.envelopeHash = envelopeHash;
        record.updatedAt = txTimestamp(ctx);
        await ctx.stub.putState(recordKey(recordId), toBytes(record));
        ctx.stub.setEvent('RecordPolicyUpdated', toBytes({ recordId, policy, cid }));
        return stringify(sortKeysRecursive(record));
    }

    async QueryRecordsByPatient(ctx, patientId) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.RECORD, patientId } });
    }

    async GetAllRecords(ctx) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.RECORD } });
    }

    /** Every version of a record, straight from the block history. */
    async GetRecordHistory(ctx, recordId) {
        const iterator = await ctx.stub.getHistoryForKey(recordKey(recordId));
        const history = [];
        for (
            let result = await iterator.next();
            !result.done;
            result = await iterator.next() // eslint-disable-line no-await-in-loop
        ) {
            const entry = result.value;
            history.push({
                txId: entry.txId,
                timestamp: protoTimestamp(entry.timestamp),
                isDelete: Boolean(entry.isDelete),
                value: entry.isDelete ? null : safeParse(entry.value.toString('utf8')),
            });
        }
        await iterator.close();
        return JSON.stringify(history);
    }

    // -----------------------------------------------------------------------
    // consent
    // -----------------------------------------------------------------------

    /**
     * A patient's explicit grant to one named user.
     *
     * This sits alongside the MA-ABE policy rather than replacing it: the policy decides
     * who can decrypt, and consent records the patient's own decision. Cases where the
     * two disagree are precisely what an audit wants to see.
     */
    async GrantAccess(ctx, recordId, granteeId) {
        await this.GetRecord(ctx, recordId);
        const consent = {
            docType: DOC_TYPE.CONSENT,
            recordId,
            granteeId,
            active: true,
            grantedBy: ctx.clientIdentity.getID(),
            updatedAt: txTimestamp(ctx),
        };
        await ctx.stub.putState(consentKey(recordId, granteeId), toBytes(consent));
        await this._appendAccess(ctx, recordId, granteeId, 'GRANT', true, 'consent granted', '', 0, 0);
        ctx.stub.setEvent('AccessGranted', toBytes({ recordId, granteeId }));
        return stringify(sortKeysRecursive(consent));
    }

    async RevokeAccess(ctx, recordId, granteeId) {
        const bytes = await ctx.stub.getState(consentKey(recordId, granteeId));
        if (!bytes || bytes.length === 0) {
            throw new Error(`No consent recorded for ${granteeId} on ${recordId}`);
        }
        const consent = JSON.parse(bytes.toString());
        consent.active = false;
        consent.updatedAt = txTimestamp(ctx);
        await ctx.stub.putState(consentKey(recordId, granteeId), toBytes(consent));
        await this._appendAccess(ctx, recordId, granteeId, 'REVOKE', true, 'consent revoked', '', 0, 0);
        ctx.stub.setEvent('AccessRevoked', toBytes({ recordId, granteeId }));
        return stringify(sortKeysRecursive(consent));
    }

    async GetConsent(ctx, recordId, granteeId) {
        const bytes = await ctx.stub.getState(consentKey(recordId, granteeId));
        if (!bytes || bytes.length === 0) {
            return JSON.stringify({ recordId, granteeId, active: false, exists: false });
        }
        return bytes.toString();
    }

    async QueryConsentByRecord(ctx, recordId) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.CONSENT, recordId } });
    }

    // -----------------------------------------------------------------------
    // access log
    // -----------------------------------------------------------------------

    /**
     * Append one access attempt to the trail.
     *
     * `granted` false is not an error path. A denied decryption is the most interesting
     * event this system records, so it is written to the ledger exactly like a successful
     * one, with the reason the policy rejected the requester.
     */
    async LogAccess(
        ctx,
        recordId,
        requesterId,
        action,
        granted,
        reason,
        aggregateSignature,
        signerCount,
        verifyMs
    ) {
        if (!ACTIONS.includes(action)) {
            throw new Error(`Unknown action '${action}', expected one of ${ACTIONS.join(', ')}`);
        }
        await this.GetRecord(ctx, recordId);

        const entry = await this._appendAccess(
            ctx,
            recordId,
            requesterId,
            action,
            granted === 'true' || granted === true,
            reason,
            aggregateSignature,
            signerCount,
            verifyMs
        );
        ctx.stub.setEvent('AccessLogged', toBytes(entry));
        return stringify(sortKeysRecursive(entry));
    }

    async QueryAccessByRecord(ctx, recordId) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.ACCESS, recordId } });
    }

    async QueryAccessByRequester(ctx, requesterId) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.ACCESS, requesterId } });
    }

    async QueryDeniedAccess(ctx) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.ACCESS, granted: false } });
    }

    async GetAllAccessLogs(ctx) {
        return this._query(ctx, { selector: { docType: DOC_TYPE.ACCESS } });
    }

    /** Escape hatch for the audit UI: any CouchDB selector, passed straight through. */
    async QueryBySelector(ctx, selectorJson) {
        return this._query(ctx, parseJson(selectorJson, 'selector'));
    }

    // -----------------------------------------------------------------------
    // internals
    // -----------------------------------------------------------------------

    async _appendAccess(
        ctx,
        recordId,
        requesterId,
        action,
        granted,
        reason,
        aggregateSignature,
        signerCount,
        verifyMs
    ) {
        const entry = {
            docType: DOC_TYPE.ACCESS,
            recordId,
            requesterId,
            action,
            granted,
            reason: reason || '',
            aggregateSignature: aggregateSignature || '',
            signerCount: Number(signerCount) || 0,
            verifyMs: Number(verifyMs) || 0,
            callerId: ctx.clientIdentity.getID(),
            mspId: ctx.clientIdentity.getMSPID(),
            txId: ctx.stub.getTxID(),
            timestamp: txTimestamp(ctx),
        };
        await ctx.stub.putState(accessKey(recordId, ctx.stub.getTxID()), toBytes(entry));
        return entry;
    }

    async _query(ctx, query) {
        const iterator = await ctx.stub.getQueryResult(JSON.stringify(query));
        const results = [];
        for (
            let result = await iterator.next();
            !result.done;
            result = await iterator.next() // eslint-disable-line no-await-in-loop
        ) {
            results.push(safeParse(result.value.value.toString('utf8')));
        }
        await iterator.close();
        return JSON.stringify(results);
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const userKey = (userId) => `user:${userId}`;
const recordKey = (recordId) => `record:${recordId}`;
const accessKey = (recordId, txId) => `access:${recordId}:${txId}`;
const authKey = (userId, txId) => `auth:${userId}:${txId}`;
const consentKey = (recordId, granteeId) => `consent:${recordId}:${granteeId}`;

/**
 * Sorted-key JSON, so every peer produces identical bytes for identical state.
 *
 * Note that sortKeysRecursive also sorts array *elements*, so `attributes` comes back out
 * in alphabetical order rather than the order it was submitted in. That is harmless here
 * -- attribute order carries no meaning, ABSA sums public keys commutatively, and MA-ABE
 * works from a set -- but nothing should be written that depends on array order.
 */
function toBytes(value) {
    return Buffer.from(stringify(sortKeysRecursive(value)));
}

/** The transaction's own timestamp: identical on every endorsing peer, unlike Date.now(). */
function txTimestamp(ctx) {
    return protoTimestamp(ctx.stub.getTxTimestamp());
}

function protoTimestamp(timestamp) {
    if (!timestamp) {
        return new Date(0).toISOString();
    }
    const raw = timestamp.seconds;
    const seconds =
        raw && typeof raw.toNumber === 'function' ? raw.toNumber() : Number(raw ?? 0);
    const millis = seconds * 1000 + Math.round((timestamp.nanos || 0) / 1e6);
    return new Date(millis).toISOString();
}

function parseJson(text, field) {
    try {
        return JSON.parse(text);
    } catch (error) {
        throw new Error(`Field '${field}' is not valid JSON: ${error.message}`);
    }
}

function safeParse(text) {
    try {
        return JSON.parse(text);
    } catch {
        return text;
    }
}

module.exports = EHRContract;
