/*
 * Ingest dataset/dataset.csv: register every identity it names, then encrypt and publish
 * every record it lists.
 *
 *   node scripts/load-dataset.js                 # skips files over 64 MB
 *   node scripts/load-dataset.js --max-mb 512    # ingest everything
 *   node scripts/load-dataset.js --dry-run       # show the plan, change nothing
 *
 * Users first, records second, and both go all the way through: a registration is a real
 * Fabric CA enrolment plus MA-ABE and ABSA key issuance plus an on-chain RegisterUser, and
 * an upload is a real MA-ABE seal, a real IPFS add and a real CreateRecord. Nothing here
 * writes directly to CouchDB behind the API's back -- if it is in the ledger it went
 * through the same path the UI uses.
 *
 * Re-running is safe. Users that already exist are left alone and records whose id is
 * already on the ledger are skipped, so a partial run can simply be repeated.
 */

import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(projectRoot, '..');

const BASE = process.env.BASE_URL ?? 'http://localhost:3000';

const ok = (message) => console.log(`  ✓ ${message}`);
const skip = (message) => console.log(`  · ${message}`);
const bad = (message) => console.log(`  ✗ ${message}`);

async function call(method, url, body) {
    const options = { method, headers: {} };
    if (body instanceof FormData) {
        options.body = body;
    } else if (body !== undefined) {
        options.headers['content-type'] = 'application/json';
        options.body = JSON.stringify(body);
    }
    const response = await fetch(`${BASE}${url}`, options);
    const text = await response.text();
    const payload = text ? JSON.parse(text) : null;
    if (!response.ok) {
        const error = new Error(payload?.error ?? `${response.status} ${response.statusText}`);
        error.status = response.status;
        throw error;
    }
    return payload;
}

/** Minimal CSV reader: `#` comments, quoted fields, header row. */
function parseCsv(text) {
    const rows = [];
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim();
        if (line === '' || line.startsWith('#')) {
            continue;
        }
        const cells = [];
        let current = '';
        let quoted = false;
        for (let i = 0; i < raw.length; i++) {
            const char = raw[i];
            if (quoted) {
                if (char === '"') {
                    if (raw[i + 1] === '"') {
                        current += '"';
                        i++;
                    } else {
                        quoted = false;
                    }
                } else {
                    current += char;
                }
            } else if (char === '"') {
                quoted = true;
            } else if (char === ',') {
                cells.push(current);
                current = '';
            } else {
                current += char;
            }
        }
        cells.push(current);
        rows.push(cells.map((cell) => cell.trim()));
    }

    const header = rows[0];
    return rows.slice(1).map((cells) => Object.fromEntries(header.map((name, i) => [name, cells[i] ?? ''])));
}

function parseArgs(argv) {
    const options = {
        csv: path.join(repoRoot, 'dataset', 'dataset.csv'),
        images: path.join(repoRoot, 'dataset', 'images'),
        maxMb: 64,
        dryRun: false,
    };
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--csv' && argv[i + 1]) options.csv = path.resolve(argv[++i]);
        else if (argv[i] === '--images' && argv[i + 1]) options.images = path.resolve(argv[++i]);
        else if (argv[i] === '--max-mb' && argv[i + 1]) options.maxMb = Number(argv[++i]);
        else if (argv[i] === '--dry-run') options.dryRun = true;
    }
    return options;
}

/**
 * Every distinct identity the manifest names, patients and uploaders alike.
 * Patients get their attributes from the API's own defaults; uploaders bring theirs from
 * the manifest, because those attributes are what the access policies are written against.
 */
function identitiesIn(rows) {
    const users = new Map();

    for (const row of rows) {
        if (!users.has(row.patient_id)) {
            users.set(row.patient_id, {
                userId: row.patient_id,
                role: 'patient',
                orgId: Number(row.patient_org) || 1,
                attributes: [],
            });
        }
        if (!users.has(row.uploaded_by)) {
            users.set(row.uploaded_by, {
                userId: row.uploaded_by,
                role: row.uploader_role || 'doctor',
                orgId: Number(row.uploader_org) || 1,
                attributes: row.uploader_attributes ? row.uploader_attributes.split(';').filter(Boolean) : [],
            });
        }
    }

    return [...users.values()];
}

async function main() {
    const options = parseArgs(process.argv.slice(2));

    const rows = parseCsv(await readFile(options.csv, 'utf8'));
    const users = identitiesIn(rows);
    const maxBytes = options.maxMb * 1024 * 1024;

    console.log(`\nManifest  ${path.relative(repoRoot, options.csv)}`);
    console.log(`Images    ${path.relative(repoRoot, options.images)}`);
    console.log(`API       ${BASE}`);
    console.log(`Records   ${rows.length}, identities ${users.length}, size cap ${options.maxMb} MB`);

    if (options.dryRun) {
        console.log('\n-- dry run, nothing will be written --\n');
        for (const user of users) {
            console.log(`  register ${user.userId.padEnd(18)} ${user.role.padEnd(11)} Org${user.orgId}  ${user.attributes.join(' ')}`);
        }
        for (const row of rows) {
            const over = Number(row.bytes) > maxBytes;
            console.log(`  ${over ? 'SKIP    ' : 'upload  '} ${row.record_id.padEnd(34)} ${(Number(row.bytes) / 1048576).toFixed(1).padStart(7)} MB  ${row.file}`);
        }
        return;
    }

    const health = await call('GET', '/api/system/health').catch(() => null);
    if (!health) {
        console.error(`\nCannot reach the API at ${BASE}. Start it first.`);
        process.exit(1);
    }
    if (health.fabric?.online === false) {
        console.error(`\nFabric is unreachable: ${health.fabric.error}`);
        console.error('Start the network: bash scripts/start-network.sh');
        process.exit(1);
    }

    // --- identities ---------------------------------------------------------

    console.log('\nRegistering identities');
    const registered = new Set((await call('GET', '/api/auth/users')).map((user) => user.userId));

    for (const user of users) {
        if (registered.has(user.userId)) {
            skip(`${user.userId} already registered`);
            continue;
        }
        try {
            const result = await call('POST', '/api/auth/register', user);
            ok(
                `${result.userId.padEnd(18)} ${result.role.padEnd(11)} ${result.mspId}  ` +
                    `${result.attributes.length} attributes, tx ${result.txId.slice(0, 10)}`
            );
        } catch (error) {
            bad(`${user.userId}: ${error.message}`);
        }
    }

    // --- records ------------------------------------------------------------

    console.log('\nPublishing records');
    const existing = new Set(
        ((await call('GET', '/api/records').catch(() => ({ records: [] }))).records ?? []).map((r) => r.recordId)
    );

    let published = 0;
    let skipped = 0;
    let failed = 0;

    for (const row of rows) {
        if (existing.has(row.record_id)) {
            skip(`${row.record_id} already on the ledger`);
            skipped++;
            continue;
        }

        const file = path.join(options.images, row.file);
        let info;
        try {
            info = await stat(file);
        } catch {
            bad(`${row.record_id}: no such file ${row.file}`);
            failed++;
            continue;
        }

        if (info.size > maxBytes) {
            skip(`${row.record_id} is ${(info.size / 1048576).toFixed(0)} MB, over the ${options.maxMb} MB cap`);
            skipped++;
            continue;
        }

        try {
            const form = new FormData();
            form.set('recordId', row.record_id);
            form.set('patientId', row.patient_id);
            form.set('uploadedBy', row.uploaded_by);
            form.set('title', row.title);
            form.set('recordType', row.record_type);
            form.set('clinicalClause', row.policy_clause);
            form.set('file', new Blob([await readFile(file)], { type: row.mime }), row.file);

            const result = await call('POST', '/api/records', form);
            ok(
                `${result.recordId.padEnd(34)} ${(info.size / 1048576).toFixed(1).padStart(6)} MB  ` +
                    `${result.cid.slice(0, 14)}...  ${Math.round(result.timings.endToEndMs)} ms`
            );
            published++;
        } catch (error) {
            bad(`${row.record_id}: ${error.message}`);
            failed++;
        }
    }

    console.log(`\n${published} published, ${skipped} skipped, ${failed} failed`);

    const summary = await call('GET', '/api/audit/summary').catch(() => null);
    if (summary) {
        console.log(`Ledger now holds ${summary.users} users and ${summary.records} records.`);
    }
    process.exit(failed > 0 ? 1 : 0);
}

main().catch((error) => {
    console.error(`\n${error.message}`);
    process.exit(1);
});
