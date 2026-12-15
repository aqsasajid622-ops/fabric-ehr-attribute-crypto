/*
 * Configuration.
 *
 * Defaults match the fabric-samples test-network started with `-ca -s couchdb`, the IPFS
 * Kubo daemon on its standard local ports, and the application CouchDB from
 * docker/compose-appdb.yaml. Anything can be overridden through ehr-system/.env.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const here = path.dirname(fileURLToPath(import.meta.url));

/** ehr-system/ */
export const projectRoot = path.resolve(here, '..', '..');
/** the repository root, which holds test-network/ alongside ehr-system/ */
export const samplesRoot = path.resolve(projectRoot, '..');

dotenv.config({ path: path.join(projectRoot, '.env') });

const env = (name, fallback) => process.env[name] ?? fallback;
const int = (name, fallback) => Number.parseInt(env(name, String(fallback)), 10);

/**
 * Root of test-network/organizations. Overridable because in a container it is a mounted
 * volume rather than a sibling directory.
 */
const organizations = env('ORGANIZATIONS_PATH', path.join(samplesRoot, 'test-network', 'organizations'));

export const config = {
    port: int('PORT', 3000),

    fabric: {
        channelName: env('CHANNEL_NAME', 'mychannel'),
        chaincodeName: env('CHAINCODE_NAME', 'ehr'),
        walletPath: env('WALLET_PATH', path.join(projectRoot, 'wallet')),
        organizationsPath: organizations,
        cryptoPath: path.join(organizations, 'peerOrganizations'),
        adminUserId: env('CA_ADMIN_ID', 'admin'),
        adminSecret: env('CA_ADMIN_SECRET', 'adminpw'),
    },

    /*
     * The two test-network organisations. Endpoints and CA host names come straight from
     * test-network/compose/compose-test-net.yaml and compose-ca.yaml.
     *
     * The endpoints differ between the two ways of running this. On the host they are the
     * published ports on localhost. Inside a container on the fabric_test network they are
     * the container names -- `peer0.org1.example.com:7051` and `ca_org1:7054` -- which is
     * why the CA URL is overridable: the generated connection profile hard-codes
     * `https://localhost:7054`, and localhost inside a container is the container itself.
     */
    orgs: {
        1: {
            id: 1,
            mspId: 'Org1MSP',
            domain: 'org1.example.com',
            peerEndpoint: env('ORG1_PEER_ENDPOINT', 'localhost:7051'),
            peerHostAlias: 'peer0.org1.example.com',
            caHostName: 'ca.org1.example.com',
            caUrl: env('ORG1_CA_URL', ''),
            affiliation: 'org1.department1',
        },
        2: {
            id: 2,
            mspId: 'Org2MSP',
            domain: 'org2.example.com',
            peerEndpoint: env('ORG2_PEER_ENDPOINT', 'localhost:9051'),
            peerHostAlias: 'peer0.org2.example.com',
            caHostName: 'ca.org2.example.com',
            caUrl: env('ORG2_CA_URL', ''),
            affiliation: 'org2.department1',
        },
    },

    ipfs: {
        // Kubo's RPC API. The browser never talks to this directly: the daemon sends no
        // CORS headers, and proxying through the API keeps the node off the public path.
        url: env('IPFS_API_URL', 'http://127.0.0.1:5001/api/v0'),
        gateway: env('IPFS_GATEWAY_URL', 'http://127.0.0.1:8080/ipfs'),
        timeoutMs: int('IPFS_TIMEOUT_MS', 30000),
    },

    couch: {
        // Application metadata store, separate from the two CouchDB instances backing the
        // peers' world state so application writes can never disturb the ledger.
        url: env('COUCHDB_URL', 'http://admin:adminpw@127.0.0.1:6984'),
        databases: {
            meta: env('COUCHDB_META_DB', 'ehr_meta'),
            keys: env('COUCHDB_KEYS_DB', 'ehr_keys'),
            datasets: env('COUCHDB_DATASETS_DB', 'ehr_datasets'),
            bench: env('COUCHDB_BENCH_DB', 'ehr_bench'),
        },
    },

    auth: {
        challengeTtlMs: int('CHALLENGE_TTL_MS', 120000),
        sessionTtlMs: int('SESSION_TTL_MS', 3600000),
    },

    upload: {
        maxBytes: int('MAX_UPLOAD_BYTES', 25 * 1024 * 1024),
    },
};

export function orgConfig(orgId) {
    const org = config.orgs[Number(orgId)];
    if (!org) {
        throw new Error(`Unknown organisation '${orgId}'; expected 1 or 2`);
    }
    return org;
}
