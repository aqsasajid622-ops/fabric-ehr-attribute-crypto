/*
 * Fabric CA enrolment.
 *
 * This follows the standard fabric-samples flow -- enrol the CA admin once, then register
 * and enrol each user under it -- but propagates failures instead of logging and
 * returning, because an API needs to tell the caller why a registration failed.
 *
 * The network must have been started with `./network.sh up createChannel -ca`; without
 * the CA there is no connection profile to read and no registrar to enrol against.
 */

import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

import FabricCAServices from 'fabric-ca-client';
import fabricNetwork from 'fabric-network';

import { config, orgConfig } from '../config.js';

const { Wallets } = fabricNetwork;

const walletCache = new Map();
const profileCache = new Map();
const adminEnrolled = new Set();

/** One file-system wallet per organisation, under ehr-system/wallet/. */
export async function getWallet(orgId) {
    const org = orgConfig(orgId);
    if (!walletCache.has(org.id)) {
        const walletPath = path.join(config.fabric.walletPath, `org${org.id}`);
        walletCache.set(org.id, await Wallets.newFileSystemWallet(walletPath));
    }
    return walletCache.get(org.id);
}

/**
 * The connection profile the network generates when started with `-ca`. Read from
 * organizationsPath, so the same code works whether the material is a sibling directory
 * on the host or a mounted volume inside a container.
 */
export function connectionProfile(orgId) {
    const org = orgConfig(orgId);
    if (profileCache.has(org.id)) {
        return profileCache.get(org.id);
    }

    const profilePath = path.join(
        config.fabric.organizationsPath,
        'peerOrganizations',
        org.domain,
        `connection-org${org.id}.json`
    );
    if (!fs.existsSync(profilePath)) {
        throw new Error(
            `No connection profile at ${profilePath}. Start the network with '-ca': ` +
                './network.sh up createChannel -ca -s couchdb'
        );
    }

    const profile = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
    profileCache.set(org.id, profile);
    return profile;
}

function caClientFor(orgId) {
    const org = orgConfig(orgId);
    const ccp = connectionProfile(org.id);
    const caInfo = ccp.certificateAuthorities[org.caHostName];
    if (!caInfo) {
        throw new Error(`Connection profile has no CA named ${org.caHostName}`);
    }

    // The profile hard-codes https://localhost:<port>, which is wrong inside a container.
    // verify:false is what makes the substituted host name acceptable to TLS; the CA's
    // root certificate is still pinned through trustedRoots.
    const url = org.caUrl || caInfo.url;

    return new FabricCAServices(
        url,
        { trustedRoots: caInfo.tlsCACerts.pem, verify: false },
        caInfo.caName
    );
}

/** Enrol the CA admin, once per organisation per process. */
export async function enrollAdmin(orgId) {
    const org = orgConfig(orgId);
    const wallet = await getWallet(org.id);

    if (adminEnrolled.has(org.id) || (await wallet.get(config.fabric.adminUserId))) {
        adminEnrolled.add(org.id);
        return;
    }

    const enrollment = await caClientFor(org.id).enroll({
        enrollmentID: config.fabric.adminUserId,
        enrollmentSecret: config.fabric.adminSecret,
    });

    await wallet.put(config.fabric.adminUserId, {
        credentials: {
            certificate: enrollment.certificate,
            privateKey: enrollment.key.toBytes(),
        },
        mspId: org.mspId,
        type: 'X.509',
    });
    adminEnrolled.add(org.id);
}

/**
 * Register a new user with the CA and enrol them, storing the resulting X.509 identity in
 * the wallet. Returns the credentials so the gateway can sign transactions as this user:
 * every ledger entry then carries the acting clinician's own certificate rather than a
 * shared application identity.
 */
export async function registerAndEnrollUser(orgId, userId, { role = 'client', attributes = [] } = {}) {
    const org = orgConfig(orgId);
    const wallet = await getWallet(org.id);

    const existing = await wallet.get(userId);
    if (existing) {
        return { identity: existing, created: false };
    }

    await enrollAdmin(org.id);
    const caClient = caClientFor(org.id);

    const adminIdentity = await wallet.get(config.fabric.adminUserId);
    const provider = wallet.getProviderRegistry().getProvider(adminIdentity.type);
    const registrar = await provider.getUserContext(adminIdentity, config.fabric.adminUserId);

    const request = {
        affiliation: org.affiliation,
        enrollmentID: userId,
        role,
        // Certificate attributes let the chaincode see the enrolment id of the caller.
        attrs: attributes.map((name) => ({ name, value: 'true', ecert: true })),
        /*
         * The CA defaults a registered identity to a single enrolment. That is a trap for
         * a custodial deployment like this one: the wallet lives in a Docker volume, and
         * if it is ever cleared -- or if an enrolment response is lost to a timeout after
         * the CA has already counted it -- the identity becomes permanently unenrollable
         * and the user cannot be recovered by any means short of resetting the CA.
         * -1 matches the CA server's own registry.maxenrollments setting.
         */
        maxEnrollments: -1,
    };

    let secret;
    try {
        secret = await caClient.register(request, registrar);
    } catch (error) {
        if (!/already registered/i.test(error.message)) {
            throw error;
        }
        /*
         * The CA has the identity but we do not have its secret. This happens when a
         * previous attempt timed out after the CA had already committed the registration:
         * the enrolment secret is issued exactly once and was lost with the response.
         *
         * Without this branch that user can never be enrolled again by any means short of
         * resetting the CA. The registrar can set a fresh secret, so do that and carry on
         * rather than leaving the identity permanently stranded.
         */
        console.warn(`'${userId}' is already registered with the CA; resetting its enrolment secret`);
        secret = randomBytes(16).toString('hex');
        // IdentityService.update reads `enrollmentSecret`, not `secret`; passing the wrong
        // name is silently ignored and the enrolment then fails with an auth error.
        // maxEnrollments goes up with the secret: an identity registered before this fix,
        // or one whose enrolment the CA counted before the response was lost, has already
        // spent its single allowance and a new secret alone would still fail to enrol.
        await caClient.newIdentityService().update(
            userId,
            {
                affiliation: org.affiliation,
                attrs: request.attrs,
                enrollmentSecret: secret,
                maxEnrollments: -1,
            },
            registrar
        );
    }

    const enrollment = await caClient.enroll({ enrollmentID: userId, enrollmentSecret: secret });
    const identity = {
        credentials: {
            certificate: enrollment.certificate,
            privateKey: enrollment.key.toBytes(),
        },
        mspId: org.mspId,
        type: 'X.509',
    };

    await wallet.put(userId, identity);
    return { identity, created: true };
}

export async function getIdentity(orgId, userId) {
    const wallet = await getWallet(orgId);
    const identity = await wallet.get(userId);
    if (!identity) {
        throw new Error(`No enrolled identity for '${userId}' in org${orgId}; register the user first`);
    }
    return identity;
}

export async function listIdentities(orgId) {
    const wallet = await getWallet(orgId);
    return wallet.list();
}
