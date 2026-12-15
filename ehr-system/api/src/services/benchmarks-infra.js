/*
 * Infrastructure measurements: Fabric and IPFS.
 *
 * Split from benchmarks.js because these two need things running -- the network, a
 * registered user, the Kubo daemon -- while the cryptographic suites need nothing at all.
 * Keeping them apart means `node scripts/benchmark.js --all` works with only the crypto
 * workspace installed and no infrastructure up.
 */

import * as gateway from '../fabric/gateway.js';
import * as ipfs from '../storage/ipfs.js';
import * as users from './users.js';
import { stats, round } from './benchmarks.js';

/**
 * Fabric: submit latency and throughput.
 *
 * Writes real transactions, so it needs the network up and a registered user, and it
 * leaves its transactions in the ledger -- run it against a fresh network when the
 * numbers are going into a report.
 */
export async function benchmarkFabric({ userId, transactions = 30, concurrency = 5 } = {}) {
    const actor = userId ?? (await users.listProfiles())[0]?.userId;
    if (!actor) {
        throw new Error('Register a user before running the Fabric benchmark');
    }
    const orgId = await users.orgOf(actor);

    // Warm the connection so the first transaction does not pay for TLS and discovery.
    await gateway.evaluate(orgId, actor, 'GetUser', actor);

    const latencies = [];
    const started = performance.now();

    for (let sent = 0; sent < transactions; sent += concurrency) {
        const batch = Math.min(concurrency, transactions - sent);
        const results = await Promise.all(
            Array.from({ length: batch }, (_, i) =>
                gateway.submit(
                    orgId,
                    actor,
                    'RecordAuthEvent',
                    actor,
                    'BENCHMARK',
                    'true',
                    '1',
                    `bench-${sent + i}`,
                    '0'
                )
            )
        );
        latencies.push(...results.map((result) => result.latencyMs));
    }

    const elapsedMs = performance.now() - started;
    return {
        scheme: 'Hyperledger Fabric',
        rows: [
            {
                transactions,
                concurrency,
                elapsedMs: round(elapsedMs),
                throughputTps: round((transactions / elapsedMs) * 1000),
                latency: stats(latencies),
            },
        ],
    };
}

/** IPFS: add and retrieve time against payload size. */
export async function benchmarkIpfs({ sizesKb = [1, 16, 128, 1024], iterations = 3 } = {}) {
    const rows = [];
    for (const sizeKb of sizesKb) {
        const addMs = [];
        const catMs = [];

        for (let run = 0; run < iterations; run++) {
            // Randomise so IPFS stores a distinct block each run rather than deduplicating.
            const payload = Buffer.alloc(sizeKb * 1024);
            payload.write(`${sizeKb}-${run}-${Date.now()}`);

            const stored = await ipfs.add(payload);
            addMs.push(stored.addMs);

            const fetched = await ipfs.cat(stored.cid);
            catMs.push(fetched.catMs);
        }

        rows.push({ payloadKb: sizeKb, add: stats(addMs), cat: stats(catMs) });
    }

    return { scheme: 'IPFS', iterations, rows };
}
