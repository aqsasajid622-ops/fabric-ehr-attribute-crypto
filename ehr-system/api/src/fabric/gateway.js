/*
 * Fabric Gateway connections.
 *
 * Transactions are submitted as the acting user, not as a shared service account, so the
 * `callerId` recorded against every access-log entry is that clinician's own certificate.
 * That is what makes the on-chain trail evidence rather than bookkeeping.
 *
 * gRPC connections are expensive, so one is opened per organisation and shared; gateway
 * instances are cached per user on top of it.
 */

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

import grpc from '@grpc/grpc-js';
import fabricGateway from '@hyperledger/fabric-gateway';

import { config, orgConfig } from '../config.js';
import { getIdentity, registerAndEnrollUser } from './ca.js';
import * as users from '../services/users.js';

const { connect, hash, signers } = fabricGateway;

const utf8Decoder = new TextDecoder();
const grpcClients = new Map();
const gateways = new Map();

async function grpcClientFor(orgId) {
    const org = orgConfig(orgId);
    if (grpcClients.has(org.id)) {
        return grpcClients.get(org.id);
    }

    const tlsCertPath = path.join(
        config.fabric.cryptoPath,
        org.domain,
        'peers',
        `peer0.${org.domain}`,
        'tls',
        'ca.crt'
    );
    const tlsRootCert = await readFile(tlsCertPath);
    const credentials = grpc.credentials.createSsl(tlsRootCert);

    const client = new grpc.Client(org.peerEndpoint, credentials, {
        'grpc.ssl_target_name_override': org.peerHostAlias,
    });
    grpcClients.set(org.id, client);
    return client;
}

/**
 * The user's X.509 identity, re-enrolling it if the wallet has lost it.
 *
 * The wallet is a Docker volume and the profiles live in CouchDB, so the two can drift
 * apart: clear the volume, mount a different one, or run a second container against the
 * same database, and every registered user becomes unusable with "no enrolled identity"
 * even though the ledger and the CA both still know them perfectly well.
 *
 * Re-enrolment is only attempted for users this system actually registered -- the profile
 * lookup is the gate. Without it a typo'd user id would quietly mint a new identity rather
 * than being reported as unknown.
 */
async function identityFor(orgId, userId) {
    try {
        return await getIdentity(orgId, userId);
    } catch (error) {
        let profile;
        try {
            profile = await users.profile(userId);
        } catch {
            throw error; // never registered here: report the original, honest message
        }

        console.warn(`Wallet has no identity for '${userId}'; re-enrolling against the CA`);
        const { identity } = await registerAndEnrollUser(profile.orgId ?? orgId, userId, {
            attributes: profile.attributes ?? [],
        });
        return identity;
    }
}

/** A gateway bound to one user's enrolled identity. */
async function gatewayFor(orgId, userId) {
    const org = orgConfig(orgId);
    const cacheKey = `${org.id}:${userId}`;
    if (gateways.has(cacheKey)) {
        return gateways.get(cacheKey);
    }

    const stored = await identityFor(org.id, userId);
    const client = await grpcClientFor(org.id);

    const privateKey = crypto.createPrivateKey(Buffer.from(stored.credentials.privateKey));

    const gateway = connect({
        client,
        identity: {
            mspId: org.mspId,
            credentials: Buffer.from(stored.credentials.certificate),
        },
        signer: signers.newPrivateKeySigner(privateKey),
        hash: hash.sha256,
        evaluateOptions: () => ({ deadline: Date.now() + 10000 }),
        endorseOptions: () => ({ deadline: Date.now() + 20000 }),
        submitOptions: () => ({ deadline: Date.now() + 10000 }),
        commitStatusOptions: () => ({ deadline: Date.now() + 60000 }),
    });

    gateways.set(cacheKey, gateway);
    return gateway;
}

async function contractFor(orgId, userId) {
    const gateway = await gatewayFor(orgId, userId);
    return gateway.getNetwork(config.fabric.channelName).getContract(config.fabric.chaincodeName);
}

/**
 * Submit a transaction (ordered, committed, endorsed by both orgs).
 * Returns the parsed payload plus the transaction id and latency the UI displays.
 */
export async function submit(orgId, userId, transactionName, ...args) {
    const contract = await contractFor(orgId, userId);
    const started = performance.now();
    const proposal = contract.newProposal(transactionName, { arguments: args.map(String) });
    const transaction = await proposal.endorse();
    const commit = await transaction.submit();
    const status = await commit.getStatus();
    const latencyMs = performance.now() - started;

    if (!status.successful) {
        throw new Error(`Transaction ${status.transactionId} failed with status code ${status.code}`);
    }

    return {
        result: decode(transaction.getResult()),
        txId: status.transactionId,
        blockNumber: Number(status.blockNumber ?? 0),
        latencyMs,
    };
}

/** Evaluate a query on a single peer -- no ordering, no commit. */
export async function evaluate(orgId, userId, transactionName, ...args) {
    const contract = await contractFor(orgId, userId);
    const started = performance.now();
    const bytes = await contract.evaluateTransaction(transactionName, ...args.map(String));
    return { result: decode(bytes), latencyMs: performance.now() - started };
}

function decode(bytes) {
    const text = utf8Decoder.decode(bytes);
    if (text.length === 0) {
        return null;
    }
    try {
        return JSON.parse(text);
    } catch {
        return text;
    }
}

/** Close every cached connection; called on shutdown. */
export function closeAll() {
    for (const gateway of gateways.values()) {
        gateway.close();
    }
    gateways.clear();
    for (const client of grpcClients.values()) {
        client.close();
    }
    grpcClients.clear();
}
