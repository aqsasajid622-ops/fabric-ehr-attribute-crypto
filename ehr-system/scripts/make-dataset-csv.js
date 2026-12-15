/*
 * Build dataset/dataset.csv from whatever is sitting in dataset/images.
 *
 *   node scripts/make-dataset-csv.js
 *   node scripts/make-dataset-csv.js --images ../dataset/images --out ../dataset/dataset.csv
 *
 * One row per file: which patient it belongs to, which clinician uploads it, the access
 * policy it will be sealed under, and its size. Everything is assigned deterministically
 * from the file name, so re-running against the same folder produces the same manifest and
 * the ledger does not fill with duplicate records under new ids.
 *
 * The users are not listed separately: scripts/load-dataset.js derives them from the
 * patient_id and uploaded_by columns and registers every distinct one before uploading
 * anything, so the identities in this file are exactly the identities in the system.
 */

import { createHash } from 'node:crypto';
import { readdir, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(projectRoot, '..');

const MEDIA = new Set(['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp', '.mp4', '.mov', '.avi', '.mkv', '.pdf', '.dcm']);

const MIME = {
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.bmp': 'image/bmp',
    '.webp': 'image/webp',
    '.mp4': 'video/mp4',
    '.mov': 'video/quicktime',
    '.avi': 'video/x-msvideo',
    '.mkv': 'video/x-matroska',
    '.pdf': 'application/pdf',
    '.dcm': 'application/dicom',
};

/**
 * The clinicians who upload records. Each is a real identity that gets enrolled with the
 * Fabric CA and issued MA-ABE and ABSA keys, so the attribute lists here decide who can
 * later decrypt what.
 */
const CLINICIANS = [
    {
        userId: 'dr.hart',
        role: 'doctor',
        orgId: 1,
        attributes: ['role:doctor@HOSP', 'role:cardiologist@HOSP', 'dept:cardiology@HOSP', 'staff:senior@HOSP'],
        clause: 'role:cardiologist@HOSP AND dept:cardiology@HOSP',
        types: ['cardiology-scan', 'echocardiogram'],
    },
    {
        userId: 'dr.okafor',
        role: 'doctor',
        orgId: 2,
        attributes: ['role:doctor@HOSP', 'role:radiologist@HOSP', 'dept:radiology@HOSP'],
        clause: 'role:radiologist@HOSP AND dept:radiology@HOSP',
        types: ['radiology-image', 'mri-series'],
    },
    {
        userId: 'nurse.bello',
        role: 'nurse',
        orgId: 1,
        attributes: ['role:nurse@HOSP', 'dept:emergency@HOSP'],
        clause: 'role:nurse@HOSP OR role:emergency@GOV',
        types: ['triage-photo', 'wound-progress'],
    },
    {
        userId: 'tech.novak',
        role: 'technician',
        orgId: 2,
        attributes: ['role:technician@LAB', 'lab:pathology@LAB'],
        clause: 'role:technician@LAB AND lab:pathology@LAB',
        types: ['pathology-slide', 'lab-capture'],
    },
];

const PATIENTS = [
    { userId: 'patient.annie', orgId: 1 },
    { userId: 'patient.marion', orgId: 1 },
    { userId: 'patient.carmen', orgId: 2 },
    { userId: 'patient.laverne', orgId: 2 },
];

/** Stable index from a file name, so assignments never move between runs. */
function pick(list, key, salt) {
    const digest = createHash('sha256').update(`${salt}:${key}`).digest();
    return list[digest.readUInt32BE(0) % list.length];
}

/** A record id that is readable, unique, and derived only from the file name. */
function recordId(name, index) {
    const slug = path
        .basename(name, path.extname(name))
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 28)
        .replace(/-+$/g, '');
    return `rec-${String(index + 1).padStart(2, '0')}-${slug || 'record'}`;
}

const csvCell = (value) => {
    const text = String(value);
    return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

function parseArgs(argv) {
    const options = {
        images: path.join(repoRoot, 'dataset', 'images'),
        out: path.join(repoRoot, 'dataset', 'dataset.csv'),
    };
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--images' && argv[i + 1]) {
            options.images = path.resolve(argv[++i]);
        } else if (argv[i] === '--out' && argv[i + 1]) {
            options.out = path.resolve(argv[++i]);
        }
    }
    return options;
}

async function main() {
    const { images, out } = parseArgs(process.argv.slice(2));

    let entries;
    try {
        entries = await readdir(images);
    } catch {
        console.error(`No such folder: ${images}`);
        console.error('Put the source files in dataset/images, or pass --images <path>.');
        process.exit(1);
    }

    const files = entries.filter((name) => MEDIA.has(path.extname(name).toLowerCase())).sort();
    if (files.length === 0) {
        console.error(`No media files in ${images}`);
        process.exit(1);
    }

    const header = [
        'record_id',
        'patient_id',
        'patient_org',
        'uploaded_by',
        'uploader_role',
        'uploader_org',
        'uploader_attributes',
        'record_type',
        'title',
        'file',
        'bytes',
        'mime',
        'policy_clause',
    ];

    const rows = [];
    for (const [index, name] of files.entries()) {
        const info = await stat(path.join(images, name));
        const clinician = pick(CLINICIANS, name, 'clinician');
        const patient = pick(PATIENTS, name, 'patient');
        const type = pick(clinician.types, name, 'type');

        rows.push([
            recordId(name, index),
            patient.userId,
            patient.orgId,
            clinician.userId,
            clinician.role,
            clinician.orgId,
            // Semicolons, because commas are the field separator.
            clinician.attributes.join(';'),
            type,
            path.basename(name, path.extname(name)).slice(0, 60),
            name,
            info.size,
            MIME[path.extname(name).toLowerCase()] ?? 'application/octet-stream',
            clinician.clause,
        ]);
    }

    const lines = [
        '# EHR record manifest, generated by scripts/make-dataset-csv.js from dataset/images.',
        '# One row per source file. Assignments are derived from the file name, so re-running',
        '# against the same folder reproduces this file exactly.',
        '#',
        '# scripts/load-dataset.js reads this, registers every distinct patient_id and',
        '# uploaded_by as a real identity, then encrypts and publishes each record.',
        '# The sealing policy is: owner:<patient_id>@PAT OR (<policy_clause>)',
        header.join(','),
        ...rows.map((row) => row.map(csvCell).join(',')),
    ];

    await writeFile(out, lines.join('\n') + '\n', 'utf8');

    const patients = new Set(rows.map((row) => row[1]));
    const uploaders = new Set(rows.map((row) => row[3]));
    const totalBytes = rows.reduce((total, row) => total + row[10], 0);

    console.log(`Wrote ${path.relative(repoRoot, out)}`);
    console.log(`  ${rows.length} records, ${(totalBytes / 1024 / 1024).toFixed(1)} MB total`);
    console.log(`  ${patients.size} patients: ${[...patients].join(', ')}`);
    console.log(`  ${uploaders.size} uploaders: ${[...uploaders].join(', ')}`);

    const large = rows.filter((row) => row[10] > 64 * 1024 * 1024);
    if (large.length > 0) {
        console.log(`\n  ${large.length} file(s) over 64 MB; load-dataset.js skips these by default:`);
        for (const row of large) {
            console.log(`    ${(row[10] / 1024 / 1024).toFixed(0).padStart(4)} MB  ${row[9]}`);
        }
        console.log('  Raise the limit with --max-mb if you want them ingested.');
    }
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
