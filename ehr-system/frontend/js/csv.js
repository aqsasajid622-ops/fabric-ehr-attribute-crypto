/*
 * CSV parsing and the evaluation statistics the Results tab reports.
 *
 * Everything here is pure: text in, numbers out, no DOM. The analysis is deliberately the
 * one the evaluation actually turns on -- not just averages, but whether a series is flat
 * or growing with the independent variable. That distinction is the whole claim behind
 * signature aggregation, and eyeballing a chart is not evidence for it.
 */

/**
 * Parse CSV text. Lines starting with `#` are kept as provenance notes rather than
 * discarded silently: the generated datasets use them to say what was measured and where
 * the numbers came from, and that belongs in front of the reader.
 */
export function parseCsv(text) {
    const comments = [];
    const records = [];

    for (const raw of String(text).split(/\r?\n/)) {
        const line = raw.trim();
        if (line === '') {
            continue;
        }
        if (line.startsWith('#')) {
            comments.push(line.replace(/^#\s?/, ''));
            continue;
        }
        records.push(splitRow(raw));
    }

    if (records.length < 2) {
        throw new Error('The file needs a header row and at least one data row');
    }

    const columns = records[0].map((name, index) => name.trim() || `column_${index + 1}`);
    const rows = records.slice(1).map((cells) => {
        const row = {};
        columns.forEach((column, index) => {
            row[column] = cells[index] === undefined ? '' : cells[index].trim();
        });
        return row;
    });

    return { comments, columns, rows };
}

/** Split one CSV line, honouring quoted fields and doubled quotes inside them. */
function splitRow(line) {
    const cells = [];
    let current = '';
    let quoted = false;

    for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (quoted) {
            if (char === '"') {
                if (line[i + 1] === '"') {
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
    return cells;
}

const isNumeric = (value) => value !== '' && Number.isFinite(Number(value));

/** A column counts as numeric when every non-blank cell parses as a number. */
export function numericColumns(parsed) {
    return parsed.columns.filter((column) => {
        const values = parsed.rows.map((row) => row[column]).filter((value) => value !== '');
        return values.length > 0 && values.every(isNumeric);
    });
}

/**
 * Work out what to plot against what.
 * The x axis is the first numeric column, which in every dataset here is the independent
 * variable; if none is numeric the row index is used and the first column labels the points.
 */
export function inferAxes(parsed) {
    const numeric = numericColumns(parsed);
    if (numeric.length === 0) {
        throw new Error('No numeric columns found; nothing to chart');
    }
    const x = numeric[0] === parsed.columns[0] ? numeric[0] : parsed.columns[0];
    const xIsNumeric = numeric.includes(x);
    return {
        x,
        xIsNumeric,
        series: numeric.filter((column) => column !== x),
    };
}

// ---------------------------------------------------------------------------
// statistics
// ---------------------------------------------------------------------------

const sum = (values) => values.reduce((total, value) => total + value, 0);
const round = (value, dp = 3) => Number(Number(value).toFixed(dp));

function median(values) {
    const sorted = [...values].sort((a, b) => a - b);
    const middle = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 0 ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle];
}

/** Ordinary least squares of y on x, plus the coefficient of determination. */
function regress(xs, ys) {
    const n = xs.length;
    if (n < 2) {
        return { slope: 0, intercept: ys[0] ?? 0, r2: 0 };
    }
    const meanX = sum(xs) / n;
    const meanY = sum(ys) / n;
    let sxy = 0;
    let sxx = 0;
    for (let i = 0; i < n; i++) {
        sxy += (xs[i] - meanX) * (ys[i] - meanY);
        sxx += (xs[i] - meanX) ** 2;
    }
    const slope = sxx === 0 ? 0 : sxy / sxx;
    const intercept = meanY - slope * meanX;

    let ssRes = 0;
    let ssTot = 0;
    for (let i = 0; i < n; i++) {
        ssRes += (ys[i] - (intercept + slope * xs[i])) ** 2;
        ssTot += (ys[i] - meanY) ** 2;
    }
    return { slope, intercept, r2: ssTot === 0 ? 1 : 1 - ssRes / ssTot };
}

/**
 * Is this series flat, or does it track the independent variable?
 *
 * The test is the change the fitted line predicts across the whole x range, as a fraction
 * of the series mean. Under 15% is called constant: at that point the trend is smaller
 * than the run-to-run noise in these measurements and claiming a trend would be reading
 * tea leaves. A slope alone is not enough, because a large slope on a large mean can still
 * be flat in relative terms.
 */
function classify(xs, ys, fit) {
    const meanY = sum(ys) / ys.length;
    const spanX = Math.max(...xs) - Math.min(...xs);
    const predictedChange = fit.slope * spanX;
    const relative = meanY === 0 ? 0 : predictedChange / meanY;

    if (Math.abs(relative) < 0.15) {
        return { trend: 'constant', relativeChange: relative, note: 'flat across the range' };
    }
    return {
        trend: relative > 0 ? 'grows' : 'falls',
        relativeChange: relative,
        note: `${relative > 0 ? '+' : ''}${(relative * 100).toFixed(0)}% across the range`,
    };
}

/** Summary statistics for one series, in the shape the metrics table renders. */
export function analyseSeries(parsed, xColumn, seriesColumn, xIsNumeric) {
    const points = [];
    parsed.rows.forEach((row, index) => {
        const y = row[seriesColumn];
        if (!isNumeric(y)) {
            return;
        }
        const x = xIsNumeric && isNumeric(row[xColumn]) ? Number(row[xColumn]) : index + 1;
        points.push({ x, y: Number(y), label: String(row[xColumn]) });
    });

    if (points.length === 0) {
        return null;
    }

    const xs = points.map((point) => point.x);
    const ys = points.map((point) => point.y);
    const n = ys.length;
    const meanY = sum(ys) / n;
    const variance = n < 2 ? 0 : sum(ys.map((y) => (y - meanY) ** 2)) / (n - 1);
    const stdDev = Math.sqrt(variance);
    const fit = regress(xs, ys);
    const first = ys[0];
    const last = ys[n - 1];

    return {
        name: seriesColumn,
        points,
        n,
        mean: round(meanY),
        median: round(median(ys)),
        min: round(Math.min(...ys)),
        max: round(Math.max(...ys)),
        stdDev: round(stdDev),
        // Coefficient of variation: spread relative to the mean, so series measured in
        // wildly different units stay comparable.
        cv: round(meanY === 0 ? 0 : (stdDev / meanY) * 100, 1),
        first: round(first),
        last: round(last),
        changePct: round(first === 0 ? 0 : ((last - first) / first) * 100, 1),
        slope: round(fit.slope, 4),
        r2: round(fit.r2, 3),
        ...classify(xs, ys, fit),
    };
}

/** Analyse every numeric series in a parsed file. */
export function analyse(parsed) {
    const { x, xIsNumeric, series } = inferAxes(parsed);
    const results = series
        .map((column) => analyseSeries(parsed, x, column, xIsNumeric))
        .filter(Boolean)
        // Fixed colour slot per series, so a series keeps its colour when others are hidden.
        .map((entry, index) => ({ ...entry, colourIndex: index }));

    return {
        x,
        xIsNumeric,
        rowCount: parsed.rows.length,
        comments: parsed.comments,
        series: results,
        // A log x axis is the honest choice when the independent variable spans orders of
        // magnitude, which is exactly how signature-count experiments are reported.
        logX: xIsNumeric && shouldUseLogScale(results),
    };
}

function shouldUseLogScale(series) {
    const xs = series.flatMap((entry) => entry.points.map((point) => point.x)).filter((x) => x > 0);
    if (xs.length < 3) {
        return false;
    }
    return Math.max(...xs) / Math.min(...xs) >= 100;
}
