/*
 * Write the source paper's figures as CSV, so each one can be loaded and redrawn in the
 * Results tab.
 *
 *   node scripts/make-paper-figures.js
 *
 * NOTHING HERE IS MEASURED BY THIS SYSTEM. Every number is read from Guo et al., "A Hybrid
 * Blockchain-Edge Architecture for Electronic Health Record Management with Attribute-based
 * Cryptographic Mechanisms", IEEE TNSM 2022. Values quoted in the paper's prose are exact;
 * values that exist only as points on a plot are marked approximate in the file header,
 * and the log-scale figures (13, 20) are the roughest because they are read off a
 * logarithmic axis.
 *
 * These land in data/paper/ rather than data/ so a measured file and a cited one can never
 * be confused for each other -- the two must never end up in the same column of the same
 * table by accident.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outputDir = path.join(projectRoot, 'data', 'paper');

const CITATION =
    'Guo, Li, Nejad and Shen, "A Hybrid Blockchain-Edge Architecture for Electronic Health\n' +
    'Record Management with Attribute-based Cryptographic Mechanisms", IEEE TNSM 2022.';

/** Every figure: its caption, provenance note, and rows. */
const FIGURES = [
    {
        file: 'fig10-maabe-policy.csv',
        title: 'Fig. 10 - MA-ABE encryption and decryption vs access policy',
        note: 'Exact values, quoted in Section VII-A.',
        header: ['access_policy', 'encryption_ms', 'decryption_ms'],
        rows: [
            ['Doctor or Nurse', 10, 12],
            ['Floor in (2-5)', 32, 39],
            ['Combined', 34, 43],
        ],
    },
    {
        file: 'fig11-he-keygen.csv',
        title: 'Fig. 11 - Paillier key generation vs modulus size',
        note:
            'Exact values, quoted in Section VII-B. The paper\'s prose reads "1071 bits for\n' +
            '2048 ms", which is a transposition: the figure plots ~1071 ms at 2048 bits.',
        header: ['modulus_bits', 'keygen_ms'],
        rows: [
            [128, 5],
            [256, 13],
            [512, 34],
            [1024, 161],
            [2048, 1071],
        ],
    },
    {
        file: 'fig12-paillier-operations.csv',
        title: 'Fig. 12 - Paillier operations vs text input size',
        note:
            'The 2^12 column is exact (226 / 230 / 223 ms, Section VII-B). The 2^8 and 2^16\n' +
            'columns are approximate: the paper states the times are constant across input\n' +
            'size and the figure shows them level.',
        header: ['text_input_size', 'encrypted_addition_ms', 'encrypted_multiplication_ms', 'decryption_ms'],
        rows: [
            ['2^8', 227, 229, 211],
            ['2^12', 226, 230, 223],
            ['2^16', 225, 233, 227],
        ],
    },
    {
        file: 'fig13-aggregation-phases.csv',
        title: 'Fig. 13 - Signature and verification key aggregation vs number of signatures',
        note:
            'APPROXIMATE. Read off a log-scale plot in seconds; converted to ms here. The\n' +
            'paper states both phases grow linearly with the signature count.',
        header: ['signatures', 'signature_aggregation_ms', 'verification_key_aggregation_ms'],
        rows: [
            [10, 5.5, 3.5],
            [100, 55, 40],
            [1000, 550, 200],
            [10000, 5500, 2000],
        ],
    },
    {
        file: 'fig14-throughput-vs-sendrate.csv',
        title: 'Fig. 14 - Transaction throughput vs send rate, by endorsement policy',
        note:
            'Plateau values are exact (27 / 17 / 13 tps above 30 tps, Section VII-D). The\n' +
            'ramp below 30 tps is approximate, read off the plot.',
        header: ['send_rate_tps', 'one_of_any_tps', 'two_of_any_tps', 'three_of_any_tps'],
        rows: [
            [5, 5.8, 5.4, 4.8],
            [10, 10.8, 8.6, 6.9],
            [15, 16.4, 11.2, 8.9],
            [20, 21.3, 13.1, 10.4],
            [25, 25.2, 15.3, 11.6],
            [30, 28.2, 17.0, 13.0],
            [35, 28.3, 17.1, 13.0],
            [40, 28.3, 17.0, 13.0],
        ],
    },
    {
        file: 'fig15-throughput-by-policy.csv',
        title: 'Fig. 15 - Minimum, average and maximum throughput at 30 tps',
        note:
            'Averages are exact (27.5 / 17.4 / 13 tps, Section VII-D). Minima and maxima are\n' +
            'approximate, read off the bar chart.',
        header: ['endorsement_policy', 'minimum_tps', 'average_tps', 'maximum_tps'],
        rows: [
            ['1-of-any', 26.4, 27.5, 29.6],
            ['2-of-any', 14.3, 17.4, 19.4],
            ['3-of-any', 12.1, 13.0, 13.8],
        ],
    },
    {
        file: 'fig16-latency-vs-sendrate.csv',
        title: 'Fig. 16 - Transaction latency vs send rate, by endorsement policy',
        note:
            'APPROXIMATE, read off the plot. The paper states 1-of-any holds near 0.5 s below\n' +
            '30 tps while the others climb steadily.',
        header: ['send_rate_tps', 'one_of_any_s', 'two_of_any_s', 'three_of_any_s'],
        rows: [
            [5, 0.47, 0.62, 1.19],
            [10, 0.48, 0.86, 1.45],
            [15, 0.49, 1.02, 1.72],
            [20, 0.50, 1.22, 2.05],
            [25, 0.51, 1.42, 2.36],
            [30, 0.52, 1.61, 2.68],
            [35, 0.54, 1.85, 3.01],
            [40, 0.56, 2.08, 3.48],
        ],
    },
    {
        file: 'fig17-latency-by-policy.csv',
        title: 'Fig. 17 - Minimum, average and maximum latency at 30 tps',
        note: 'APPROXIMATE, read off the bar chart.',
        header: ['endorsement_policy', 'minimum_s', 'average_s', 'maximum_s'],
        rows: [
            ['1-of-any', 0.22, 0.49, 0.80],
            ['2-of-any', 0.95, 1.57, 2.34],
            ['3-of-any', 1.27, 2.58, 3.51],
        ],
    },
    {
        file: 'fig18-keygen-comparison.csv',
        title: 'Fig. 18 - MA-ABE key generation vs number of attributes, three schemes',
        note:
            'The 10-attribute column is exact (47 ms for this paper and ABMS-EHR, 55 ms for\n' +
            'SHDPCPC-ABE, Section VII-F). The rest are approximate, read off the bar chart.',
        header: ['attributes', 'proposed_scheme_ms', 'shdpcpc_abe_ms', 'abms_ehr_ms'],
        rows: [
            [2, 9.6, 10.2, 9.3],
            [4, 19.1, 25.0, 18.6],
            [6, 27.9, 33.6, 27.7],
            [8, 38.0, 43.8, 37.4],
            [10, 47.0, 55.0, 47.0],
        ],
    },
    {
        file: 'fig19-encryption-comparison.csv',
        title: 'Fig. 19 - Encryption time vs input size, three schemes',
        note:
            'Representative values are exact (AES 1.5 ms, ABE 45 ms, HE 203 ms, Section\n' +
            'VII-F). Per-column variation is approximate; the paper states all three stay\n' +
            'constant as input size grows.',
        header: ['text_input_size', 'aes_healthchain_ms', 'abms_ehr_ms', 'he_proposed_ms'],
        rows: [
            ['2^8', 1.5, 41, 200],
            ['2^12', 1.5, 45, 203],
            ['2^16', 1.6, 47, 210],
        ],
    },
    {
        file: 'fig20-verification-comparison.csv',
        title: 'Fig. 20 - Verification time vs number of signatures, three schemes',
        note:
            'ABSA is exact and constant at 508 ms (Section VI-B and VII-F). The two\n' +
            'non-aggregating schemes are APPROXIMATE, read off a log-scale plot in seconds\n' +
            'and converted to ms. This is the headline comparison: aggregation makes\n' +
            'verification independent of the signature count.',
        header: ['signatures', 'absa_ms', 'abms_ms', 'shdpcpc_abe_ms'],
        rows: [
            [10, 508, 7000, 14000],
            [100, 508, 36000, 72000],
            [1000, 508, 700000, 800000],
            [10000, 508, 2400000, 6500000],
        ],
    },
];

function toCsv(figure) {
    const lines = [
        `# ${figure.title}`,
        '# NOT MEASURED ON THIS SYSTEM - transcribed for comparison from:',
        ...CITATION.split('\n').map((line) => `# ${line}`),
        ...figure.note.split('\n').map((line) => `# ${line}`),
        figure.header.join(','),
        ...figure.rows.map((row) => row.map((cell) => (String(cell).includes(',') ? `"${cell}"` : cell)).join(',')),
    ];
    return lines.join('\n') + '\n';
}

async function main() {
    await mkdir(outputDir, { recursive: true });
    console.log(`Writing the paper's figures to ${path.relative(projectRoot, outputDir)}/\n`);

    for (const figure of FIGURES) {
        await writeFile(path.join(outputDir, figure.file), toCsv(figure), 'utf8');
        console.log(`  ${figure.file.padEnd(38)} ${figure.title.replace(/^Fig\. \d+ - /, '')}`);
    }

    console.log(`\n${FIGURES.length} figures written. Load any of them from the Results tab.`);
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
