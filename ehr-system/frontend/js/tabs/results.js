/*
 * Results tab.
 *
 * Two ways in. Run a benchmark suite live, or upload a CSV and have it analysed. Both end
 * in the same place: a metrics table and a chart drawn from the actual numbers, never from
 * anything hard-coded.
 *
 * The metric that matters is the trend column. Signature aggregation's whole claim is that
 * verification cost does not track the number of signatures, and "constant" versus "grows"
 * is a statement about the fitted slope across the range, not about how the line looks.
 */

import { $, $$, api, el, notify, table, withBusy } from '../api.js';
import { analyse, parseCsv } from '../csv.js';
import { barChart, lineChart, seriesColour, suggestChartType } from '../chart.js';

const SUITE_NOTES = {
    absa: 'Signs a challenge with 1..20 attribute keys, aggregates, and verifies. Watch the verify series stay flat.',
    maabe: 'Encapsulates and decapsulates under an all-AND policy of 1..10 attributes, the worst case for reconstruction.',
    envelope: 'The full hybrid envelope against payload size: MA-ABE cost is fixed per record, AES cost scales with it.',
    paillier: 'Key generation, per-value encryption, homomorphic addition and decryption at 2048 bits.',
    ipfs: 'Add and retrieve against payload size. Needs the IPFS daemon.',
    fabric: 'Submits real transactions to measure latency and throughput. Needs the network up and a registered user.',
};

/** Measured on this machine by `npm run dataset`. */
const SAMPLES = [
    ['absa-verification.csv', 'ABSA cost vs signatures aggregated'],
    ['maabe-policy-cost.csv', 'MA-ABE cost vs policy size'],
    ['envelope-payload-cost.csv', 'Envelope cost vs record size'],
    ['paillier-keygen.csv', 'Paillier keygen vs modulus bits'],
    ['paillier-operations.csv', 'Paillier operations vs readings'],
];

/**
 * The source paper's figures, transcribed by `npm run figures`. Kept separate from the
 * measured datasets above, and every file says in its own header that it was not measured
 * here.
 */
const PAPER_FIGURES = [
    ['fig10-maabe-policy.csv', 'Fig 10', 'MA-ABE encryption/decryption vs access policy'],
    ['fig11-he-keygen.csv', 'Fig 11', 'Paillier key generation vs modulus size'],
    ['fig12-paillier-operations.csv', 'Fig 12', 'Paillier operations vs input size'],
    ['fig13-aggregation-phases.csv', 'Fig 13', 'Aggregation phases vs signature count'],
    ['fig14-throughput-vs-sendrate.csv', 'Fig 14', 'Throughput vs send rate'],
    ['fig15-throughput-by-policy.csv', 'Fig 15', 'Throughput by endorsement policy'],
    ['fig16-latency-vs-sendrate.csv', 'Fig 16', 'Latency vs send rate'],
    ['fig17-latency-by-policy.csv', 'Fig 17', 'Latency by endorsement policy'],
    ['fig18-keygen-comparison.csv', 'Fig 18', 'Key generation vs attributes, three schemes'],
    ['fig19-encryption-comparison.csv', 'Fig 19', 'Encryption vs input size, three schemes'],
    ['fig20-verification-comparison.csv', 'Fig 20', 'Verification vs signatures, three schemes'],
];

let suite = 'absa';
/** The analysis currently on screen, so series toggles can redraw without re-parsing. */
let current = null;
/** 'auto' defers to the data shape; 'line' and 'bar' are explicit overrides. */
let chartType = 'auto';

export function initResults() {
    initBenchmarks();
    initUpload();
}

// ---------------------------------------------------------------------------
// live benchmarks
// ---------------------------------------------------------------------------

function initBenchmarks() {
    $('#bench-suites').addEventListener('click', (event) => {
        const chip = event.target.closest('.chip');
        if (!chip) {
            return;
        }
        $$('#bench-suites .chip').forEach((other) => other.classList.toggle('is-active', other === chip));
        suite = chip.dataset.suite;
        $('#bench-note').textContent = SUITE_NOTES[suite] ?? '';
    });

    $('#bench-run').addEventListener('click', async () => {
        const result = await withBusy(`Running the ${suite} benchmark...`, () =>
            api.post(`/api/bench/${suite}`, optionsFor(suite))
        );
        // Route the live result through exactly the same CSV path as an upload, so the two
        // are analysed and drawn identically and there is one code path to trust.
        show(`${suite} benchmark`, toCsvText(result));
        notify(`${suite} benchmark finished in ${result.durationMs} ms`);
    });

    $('#bench-note').textContent = SUITE_NOTES[suite];
}

function optionsFor(name) {
    if (name === 'absa') {
        return { maxSigners: 20, iterations: 5 };
    }
    if (name === 'maabe') {
        return { maxAttributes: 8, iterations: 3 };
    }
    if (name === 'paillier') {
        return { bits: 2048, values: 20, iterations: 3 };
    }
    if (name === 'fabric') {
        return { transactions: 20, concurrency: 4 };
    }
    return {};
}

/** Flatten a benchmark result into the same tidy CSV shape the datasets use. */
function toCsvText(result) {
    const rows = result.rows.map((row) => flatten(row));
    const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))];
    const lines = [`# ${result.scheme} - run in this browser session`, columns.join(',')];
    for (const row of rows) {
        lines.push(columns.map((column) => row[column] ?? '').join(','));
    }
    return lines.join('\n');
}

function flatten(value, prefix = '') {
    const out = {};
    for (const [key, entry] of Object.entries(value)) {
        const name = prefix ? `${prefix}_${key}` : key;
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            Object.assign(out, flatten(entry, name));
        } else {
            out[name] = entry;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// CSV upload
// ---------------------------------------------------------------------------

function initUpload() {
    const input = $('#csv-input');
    const drop = $('#csv-drop');

    input.addEventListener('change', () => {
        if (input.files[0]) {
            readFile(input.files[0]);
        }
    });

    drop.addEventListener('click', () => input.click());
    drop.addEventListener('dragover', (event) => {
        event.preventDefault();
        drop.classList.add('is-over');
    });
    drop.addEventListener('dragleave', () => drop.classList.remove('is-over'));
    drop.addEventListener('drop', (event) => {
        event.preventDefault();
        drop.classList.remove('is-over');
        const file = event.dataTransfer?.files?.[0];
        if (file) {
            readFile(file);
        }
    });

    // Shortcuts to the generated datasets, fetched from the server rather than uploaded.
    const chip = (label, description, url) =>
        el(
            'button',
            {
                type: 'button',
                class: 'chip',
                title: description,
                onClick: async () => {
                    const text = await withBusy(`Loading ${label}...`, () => api.text(url));
                    chartType = 'auto';
                    syncChartTypeButtons();
                    show(url.split('/').pop(), text);
                },
            },
            label
        );

    $('#csv-samples').replaceChildren(
        ...SAMPLES.map(([file, description]) => chip(file.replace('.csv', ''), description, `/data/${file}`))
    );

    $('#paper-figures').replaceChildren(
        ...PAPER_FIGURES.map(([file, label, description]) => chip(label, description, `/data/paper/${file}`))
    );

    $('#chart-type').addEventListener('click', (event) => {
        const button = event.target.closest('.chip');
        if (!button) {
            return;
        }
        chartType = button.dataset.type;
        syncChartTypeButtons();
        render();
    });

    $('#csv-series').addEventListener('change', render);
}

function syncChartTypeButtons() {
    $$('#chart-type .chip').forEach((button) =>
        button.classList.toggle('is-active', button.dataset.type === chartType)
    );
}

function readFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
        try {
            show(file.name, String(reader.result));
            notify(`Analysed ${file.name}`);
        } catch (error) {
            notify(error.message, 'error');
        }
    };
    reader.onerror = () => notify(`Could not read ${file.name}`, 'error');
    reader.readAsText(file);
}

/** Parse, analyse, and put the whole lot on screen. */
function show(name, text) {
    let parsed;
    try {
        parsed = parseCsv(text);
        current = { name, analysis: analyse(parsed) };
    } catch (error) {
        current = null;
        $('#csv-summary').replaceChildren(el('div', { class: 'banner deny' }, `${name}: ${error.message}`));
        $('#csv-series').replaceChildren();
        $('#csv-chart').replaceChildren();
        $('#csv-metrics').replaceChildren();
        notify(error.message, 'error');
        return;
    }

    const { analysis } = current;

    $('#csv-summary').replaceChildren(
        el('div', { class: 'banner ok' }, `${name} - ${analysis.rowCount} rows, ${analysis.series.length} numeric series`),
        // The `#` header lines say what was measured and where it came from; join them so
        // the CSV's own line wrapping does not become a stack of one-line paragraphs.
        analysis.comments.length > 0
            ? el('p', { class: 'hint provenance' }, analysis.comments.join(' '))
            : null
    );

    // One checkbox per series. Only the dominant unit is on by default: a single y axis
    // shared by milliseconds and bytes puts "48" next to "91" and invites a false reading.
    // Everything stays available, it just is not pre-selected into a misleading chart.
    const preselected = dominantUnitGroup(analysis.series);

    $('#csv-series').replaceChildren(
        ...analysis.series.map((entry) =>
            el('label', { class: 'series-toggle' }, [
                el('input', {
                    type: 'checkbox',
                    checked: preselected.has(entry.name),
                    'data-series': entry.name,
                }),
                el('i', { class: 'swatch', style: `background:${seriesColour(entry.colourIndex)}` }),
                entry.name,
            ])
        )
    );

    render();
}

/** Column-name suffix as a crude unit: `verify_ms` -> ms, `header_bytes` -> bytes. */
function unitOf(name) {
    const match = /_(ms|bytes|kb|tps|s)$/.exec(name);
    return match ? match[1] : '';
}

/** The largest set of series sharing a unit; ties break towards the first group seen. */
function dominantUnitGroup(series) {
    const groups = new Map();
    for (const entry of series) {
        const unit = unitOf(entry.name);
        if (!groups.has(unit)) {
            groups.set(unit, []);
        }
        groups.get(unit).push(entry.name);
    }
    if (groups.size <= 1) {
        return new Set(series.map((entry) => entry.name));
    }
    const largest = [...groups.values()].reduce((best, group) => (group.length > best.length ? group : best));
    return new Set(largest);
}


function render() {
    if (!current) {
        return;
    }
    const { analysis } = current;
    const chosen = new Set(
        $$('#csv-series input:checked').map((input) => input.dataset.series)
    );
    const visible = analysis.series.filter((entry) => chosen.has(entry.name));

    const resolved =
        chartType === 'auto'
            ? suggestChartType({
                  xIsNumeric: analysis.xIsNumeric,
                  pointCount: Math.max(...analysis.series.map((entry) => entry.points.length), 0),
              })
            : chartType;

    // No separate legend: the series checkboxes above already carry the colour swatches,
    // and two colour keys for the same chart is one too many.
    $('#csv-chart').replaceChildren(
        resolved === 'bar'
            ? barChart(visible, { xLabel: analysis.x, yLabel: unitsOf(visible) })
            : lineChart(visible, {
                  xLabel: analysis.x,
                  yLabel: unitsOf(visible),
                  logX: analysis.logX,
                  xIsNumeric: analysis.xIsNumeric,
              })
    );

    $('#csv-metrics').replaceChildren(
        table(
            ['Series', 'n', 'Mean', 'Median', 'Min', 'Max', 'Std dev', 'CV %', 'First → last', 'Slope', 'R²', 'Trend'],
            analysis.series,
            (entry) => [
                el('td', { class: 'mono' }, entry.name),
                el('td', {}, String(entry.n)),
                el('td', { class: 'mono' }, String(entry.mean)),
                el('td', { class: 'mono' }, String(entry.median)),
                el('td', { class: 'mono' }, String(entry.min)),
                el('td', { class: 'mono' }, String(entry.max)),
                el('td', { class: 'mono' }, String(entry.stdDev)),
                el('td', { class: 'mono' }, String(entry.cv)),
                el('td', { class: 'mono' }, `${entry.first} → ${entry.last} (${entry.changePct > 0 ? '+' : ''}${entry.changePct}%)`),
                el('td', { class: 'mono' }, `${entry.slope} /${analysis.x}`),
                el('td', { class: 'mono' }, String(entry.r2)),
                el(
                    'td',
                    {},
                    el('span', { class: `tag ${entry.trend === 'constant' ? 'granted' : 'denied'}` }, `${entry.trend} · ${entry.note}`)
                ),
            ]
        ),
        el(
            'p',
            { class: 'hint' },
            'Slope is the least-squares gradient of the series against ' +
                `${analysis.x}, and R² how well that straight line fits. A series is called ` +
                'constant when the fitted line predicts under 15% change across the whole ' +
                'range — below that the trend is smaller than the measurement noise.'
        ),
        ...verdict(analysis)
    );
}

/**
 * Say in one line what the file shows, when it shows the thing the design is about:
 * a flat series next to a growing one is the aggregation result.
 */
function verdict(analysis) {
    const flat = analysis.series.filter((entry) => entry.trend === 'constant');
    const growing = analysis.series.filter((entry) => entry.trend !== 'constant');

    if (flat.length === 0 || growing.length === 0) {
        return [];
    }
    return [
        el('div', { class: 'banner ok' }, [
            el('strong', {}, `${flat.map((e) => e.name).join(', ')} `),
            `stays flat across ${analysis.x} while `,
            el('strong', {}, growing.map((e) => e.name).join(', ')),
            ` grows — ${growing[0].note}.`,
        ]),
    ];
}

/** Guess an axis label from the column names, so the chart is not unlabelled. */
function unitsOf(series) {
    if (series.length === 0) {
        return '';
    }
    if (series.every((entry) => entry.name.endsWith('_ms') || entry.name.includes('Ms'))) {
        return 'milliseconds';
    }
    if (series.every((entry) => entry.name.endsWith('_bytes'))) {
        return 'bytes';
    }
    return series.length === 1 ? series[0].name : 'value';
}
