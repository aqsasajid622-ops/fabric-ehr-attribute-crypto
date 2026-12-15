/*
 * Command-line benchmark runner.
 *
 *   node scripts/benchmark.js --all
 *   node scripts/benchmark.js absa --max-signers 30 --iterations 10
 *   node scripts/benchmark.js maabe paillier
 *
 * Writes one CSV per suite to ehr-system/results/ and prints a summary. The crypto suites
 * are self-contained; `fabric` and `ipfs` need the network and the daemon.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as benchmarks from '../api/src/services/benchmarks.js';

// Resolved here rather than imported from api/src/config.js, which pulls in dotenv --
// running the crypto suites should need nothing but the crypto workspace.
const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const SUITES = {
    absa: (options) => benchmarks.benchmarkAbsa(options),
    maabe: (options) => benchmarks.benchmarkMaabe(options),
    envelope: (options) => benchmarks.benchmarkEnvelope(options),
    paillier: (options) => benchmarks.benchmarkPaillier(options),
    // Loaded on demand: these pull in Fabric, IPFS and CouchDB clients, which the crypto
    // suites have no need of and should not have to have installed.
    ipfs: async (options) => (await import('../api/src/services/benchmarks-infra.js')).benchmarkIpfs(options),
    fabric: async (options) => (await import('../api/src/services/benchmarks-infra.js')).benchmarkFabric(options),
};

/** Crypto only. The other two touch running infrastructure, so --all leaves them out. */
const SELF_CONTAINED = ['absa', 'maabe', 'envelope', 'paillier'];

function parseArgs(argv) {
    const requested = [];
    const options = {};

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--all') {
            requested.push(...SELF_CONTAINED);
        } else if (arg === '--everything') {
            requested.push(...Object.keys(SUITES));
        } else if (arg.startsWith('--')) {
            const name = arg.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
            const next = argv[i + 1];
            if (next === undefined || next.startsWith('--')) {
                options[name] = true;
            } else {
                options[name] = Number.isNaN(Number(next)) ? next : Number(next);
                i++;
            }
        } else {
            requested.push(arg);
        }
    }

    return { suites: [...new Set(requested)], options };
}

function summarise(suite, result) {
    console.log(`\n  ${result.scheme}`);
    for (const row of result.rows) {
        const parts = [];
        for (const [key, value] of Object.entries(row)) {
            if (value && typeof value === 'object' && value.meanMs !== undefined) {
                parts.push(`${key} ${value.meanMs.toFixed(3)} ms`);
            } else if (typeof value !== 'object') {
                parts.push(`${key}=${value}`);
            }
        }
        console.log(`    ${parts.join('  ')}`);
    }

    if (suite === 'absa' && result.rows.length > 1) {
        const first = result.rows[0].verify.meanMs;
        const last = result.rows[result.rows.length - 1].verify.meanMs;
        const drift = first === 0 ? 0 : ((last - first) / first) * 100;
        console.log(
            `\n    Verification at ${result.rows[0].signerCount} signer: ${first.toFixed(3)} ms` +
                `, at ${result.rows[result.rows.length - 1].signerCount}: ${last.toFixed(3)} ms` +
                ` (${drift >= 0 ? '+' : ''}${drift.toFixed(1)}%)`
        );
        console.log('    Aggregate signature stays at ' + result.rows[0].aggregateBytes + ' bytes throughout.');
    }
}

async function main() {
    const { suites, options } = parseArgs(process.argv.slice(2));

    if (suites.length === 0) {
        console.log('Usage: node scripts/benchmark.js [--all | --everything | <suite>...] [--option value]');
        console.log(`Suites: ${Object.keys(SUITES).join(', ')}`);
        console.log('  --all         crypto suites only (no network needed)');
        console.log('  --everything  also fabric and ipfs');
        process.exit(1);
    }

    const unknown = suites.filter((name) => !SUITES[name]);
    if (unknown.length > 0) {
        console.error(`Unknown suite(s): ${unknown.join(', ')}`);
        process.exit(1);
    }

    const outputDir = path.join(projectRoot, 'results');
    await mkdir(outputDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');

    for (const suite of suites) {
        console.log(`\n=== ${suite} ===`);
        const started = Date.now();
        let result;
        try {
            result = await SUITES[suite](options);
        } catch (error) {
            console.error(`  failed: ${error.message}`);
            if (suite === 'fabric' || suite === 'ipfs') {
                console.error('  (this suite needs the network and the IPFS daemon running)');
            }
            continue;
        }

        summarise(suite, result);

        const file = path.join(outputDir, `${suite}-${stamp}.csv`);
        await writeFile(file, benchmarks.toCsv(result), 'utf8');
        console.log(`\n  ${Date.now() - started} ms  ->  ${path.relative(projectRoot, file)}`);
    }

    console.log('');
    process.exit(0);
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
