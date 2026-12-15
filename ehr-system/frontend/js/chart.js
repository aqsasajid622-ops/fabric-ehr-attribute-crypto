/*
 * A small multi-series line chart in inline SVG.
 *
 * Hand-drawn rather than pulled from a charting library: there is one chart shape in this
 * application, the page has no build step, and a dependency would be more code than this.
 * Colours are fixed hex rather than theme tokens so a chart exported or screenshotted from
 * either theme keeps the same series identities.
 */

const PALETTE = ['#3d82f0', '#2fa96b', '#e05a56', '#d19a2e', '#9268d8', '#2aa3b0', '#d9629f'];

export const seriesColour = (index) => PALETTE[index % PALETTE.length];

const SVG_NS = 'http://www.w3.org/2000/svg';

function node(tag, attributes, text) {
    const element = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attributes)) {
        element.setAttribute(key, value);
    }
    if (text !== undefined) {
        element.textContent = text;
    }
    return element;
}

/**
 * @param {{name: string, points: {x: number, y: number, label: string}[]}[]} series
 * @param {{xLabel: string, yLabel: string, logX: boolean, xIsNumeric: boolean}} options
 */
export function lineChart(series, { xLabel = '', yLabel = '', logX = false, xIsNumeric = true } = {}) {
    const width = 760;
    const height = 300;
    const pad = { top: 18, right: 18, bottom: 46, left: 64 };

    const visible = series.filter((entry) => entry.points.length > 0);
    if (visible.length === 0) {
        const empty = node('svg', { viewBox: `0 0 ${width} 80`, class: 'chart' });
        empty.append(node('text', { x: 12, y: 44, class: 'label' }, 'No series selected'));
        return empty;
    }

    const allPoints = visible.flatMap((entry) => entry.points);
    const xs = allPoints.map((point) => point.x);
    const ys = allPoints.map((point) => point.y);

    // Log scaling needs strictly positive values; fall back to linear if anything is <= 0.
    const useLog = logX && xs.every((x) => x > 0);
    const tx = (x) => (useLog ? Math.log10(x) : x);

    const xMin = Math.min(...xs.map(tx));
    const xMax = Math.max(...xs.map(tx));
    const yMax = Math.max(...ys) * 1.12 || 1;
    // Start the y axis at zero: a truncated axis exaggerates differences, and "flat versus
    // linear" is precisely the kind of claim a truncated axis can fake.
    const yMin = 0;

    const plotWidth = width - pad.left - pad.right;
    const plotHeight = height - pad.top - pad.bottom;
    const px = (x) => pad.left + (xMax === xMin ? plotWidth / 2 : ((tx(x) - xMin) / (xMax - xMin)) * plotWidth);
    const py = (y) => height - pad.bottom - ((y - yMin) / (yMax - yMin)) * plotHeight;

    const svg = node('svg', {
        viewBox: `0 0 ${width} ${height}`,
        class: 'chart',
        role: 'img',
        'aria-label': `${yLabel} against ${xLabel}`,
    });

    // Axes and horizontal gridlines.
    svg.append(node('line', { class: 'axis', x1: pad.left, y1: pad.top, x2: pad.left, y2: height - pad.bottom }));
    svg.append(
        node('line', { class: 'axis', x1: pad.left, y1: height - pad.bottom, x2: width - pad.right, y2: height - pad.bottom })
    );

    for (let step = 0; step <= 4; step++) {
        const value = yMin + ((yMax - yMin) / 4) * step;
        svg.append(node('text', { class: 'label', x: pad.left - 8, y: py(value) + 3.5, 'text-anchor': 'end' }, formatTick(value)));
        if (step > 0) {
            svg.append(
                node('line', {
                    class: 'grid',
                    x1: pad.left,
                    y1: py(value),
                    x2: width - pad.right,
                    y2: py(value),
                })
            );
        }
    }

    // X ticks: every point when there are few, otherwise a thinned selection.
    const ticks = pickTicks(visible[0].points, useLog);
    for (const point of ticks) {
        svg.append(
            node(
                'text',
                { class: 'label', x: px(point.x), y: height - pad.bottom + 16, 'text-anchor': 'middle' },
                xIsNumeric ? formatTick(point.x) : truncate(point.label)
            )
        );
    }

    if (xLabel) {
        svg.append(
            node(
                'text',
                { class: 'label axis-title', x: pad.left + plotWidth / 2, y: height - 8, 'text-anchor': 'middle' },
                useLog ? `${xLabel} (log scale)` : xLabel
            )
        );
    }
    if (yLabel) {
        svg.append(
            node(
                'text',
                {
                    class: 'label axis-title',
                    x: 14,
                    y: pad.top + plotHeight / 2,
                    'text-anchor': 'middle',
                    transform: `rotate(-90 14 ${pad.top + plotHeight / 2})`,
                },
                yLabel
            )
        );
    }

    visible.forEach((entry, index) => {
        // colourIndex is the series' position in the *full* set, so hiding one does not
        // recolour the rest and leave the toggle swatches lying about which line is which.
        const colour = seriesColour(entry.colourIndex ?? index);
        const sorted = [...entry.points].sort((a, b) => a.x - b.x);
        svg.append(
            node('polyline', {
                points: sorted.map((point) => `${px(point.x)},${py(point.y)}`).join(' '),
                fill: 'none',
                stroke: colour,
                'stroke-width': 2,
                'stroke-linejoin': 'round',
            })
        );
        for (const point of sorted) {
            const dot = node('circle', { cx: px(point.x), cy: py(point.y), r: 2.8, fill: colour });
            dot.append(node('title', {}, `${entry.name}: ${point.y} at ${point.label}`));
            svg.append(dot);
        }
    });

    return svg;
}

/**
 * Grouped bar chart: one group per x value, one bar per series.
 *
 * This is the shape most of the source paper's figures use -- cost against a handful of
 * named access policies, or three schemes compared at each input size -- where the x values
 * are categories rather than a continuum and joining them with a line would imply a trend
 * between points that does not exist.
 */
export function barChart(series, { xLabel = '', yLabel = '' } = {}) {
    const width = 760;
    const height = 300;
    const pad = { top: 18, right: 18, bottom: 52, left: 64 };

    const visible = series.filter((entry) => entry.points.length > 0);
    if (visible.length === 0) {
        const empty = node('svg', { viewBox: `0 0 ${width} 80`, class: 'chart' });
        empty.append(node('text', { x: 12, y: 44, class: 'label' }, 'No series selected'));
        return empty;
    }

    // Groups are the x values of the longest series, so a series with gaps still lines up.
    const spine = visible.reduce((best, entry) => (entry.points.length > best.points.length ? entry : best));
    const groups = spine.points.map((point) => ({ x: point.x, label: point.label }));
    const yMax = Math.max(...visible.flatMap((entry) => entry.points.map((point) => point.y))) * 1.12 || 1;

    const plotWidth = width - pad.left - pad.right;
    const plotHeight = height - pad.top - pad.bottom;
    const groupWidth = plotWidth / groups.length;
    // Leave a fifth of each group as padding so neighbouring groups stay visually distinct.
    const barWidth = Math.max(2, (groupWidth * 0.8) / visible.length);
    const py = (y) => height - pad.bottom - (y / yMax) * plotHeight;

    const svg = node('svg', {
        viewBox: `0 0 ${width} ${height}`,
        class: 'chart',
        role: 'img',
        'aria-label': `${yLabel} by ${xLabel}`,
    });

    svg.append(node('line', { class: 'axis', x1: pad.left, y1: pad.top, x2: pad.left, y2: height - pad.bottom }));
    svg.append(
        node('line', { class: 'axis', x1: pad.left, y1: height - pad.bottom, x2: width - pad.right, y2: height - pad.bottom })
    );

    for (let step = 0; step <= 4; step++) {
        const value = (yMax / 4) * step;
        svg.append(node('text', { class: 'label', x: pad.left - 8, y: py(value) + 3.5, 'text-anchor': 'end' }, formatTick(value)));
        if (step > 0) {
            svg.append(node('line', { class: 'grid', x1: pad.left, y1: py(value), x2: width - pad.right, y2: py(value) }));
        }
    }

    groups.forEach((group, groupIndex) => {
        const groupLeft = pad.left + groupIndex * groupWidth + (groupWidth - barWidth * visible.length) / 2;

        visible.forEach((entry, seriesIndex) => {
            const point = entry.points.find((candidate) => candidate.x === group.x);
            if (!point) {
                return;
            }
            const x = groupLeft + seriesIndex * barWidth;
            const y = py(point.y);
            const bar = node('rect', {
                x,
                y,
                width: Math.max(1, barWidth - 1),
                height: Math.max(0, height - pad.bottom - y),
                fill: seriesColour(entry.colourIndex ?? seriesIndex),
                rx: 1.5,
            });
            bar.append(node('title', {}, `${entry.name}: ${point.y} at ${point.label}`));
            svg.append(bar);
        });

        svg.append(
            node(
                'text',
                {
                    class: 'label',
                    x: pad.left + groupIndex * groupWidth + groupWidth / 2,
                    y: height - pad.bottom + 16,
                    'text-anchor': 'middle',
                },
                wrapLabel(group.label)
            )
        );
    });

    if (xLabel) {
        svg.append(
            node(
                'text',
                { class: 'label axis-title', x: pad.left + plotWidth / 2, y: height - 8, 'text-anchor': 'middle' },
                xLabel
            )
        );
    }
    if (yLabel) {
        svg.append(
            node(
                'text',
                {
                    class: 'label axis-title',
                    x: 14,
                    y: pad.top + plotHeight / 2,
                    'text-anchor': 'middle',
                    transform: `rotate(-90 14 ${pad.top + plotHeight / 2})`,
                },
                yLabel
            )
        );
    }

    return svg;
}

/**
 * Pick a chart type when the user has not.
 *
 * Bars for categories, lines for a continuum. Joining named policies with a line would
 * imply the space between them means something; drawing forty signature counts as bars
 * would be unreadable.
 */
export function suggestChartType({ xIsNumeric, pointCount }) {
    if (!xIsNumeric) {
        return 'bar';
    }
    return pointCount > 8 ? 'line' : 'bar';
}

const wrapLabel = (text) => (text.length > 14 ? `${text.slice(0, 13)}…` : text);

function pickTicks(points, useLog) {
    if (points.length <= 10) {
        return points;
    }
    if (useLog) {
        // One tick per decade reads better than evenly spaced indices on a log axis.
        const seen = new Set();
        return points.filter((point) => {
            const decade = Math.floor(Math.log10(point.x));
            if (seen.has(decade)) {
                return false;
            }
            seen.add(decade);
            return true;
        });
    }
    const stride = Math.ceil(points.length / 8);
    return points.filter((_, index) => index % stride === 0 || index === points.length - 1);
}

function formatTick(value) {
    const absolute = Math.abs(value);
    if (absolute >= 1000) {
        return absolute >= 10000 ? `${Math.round(value / 1000)}k` : String(Math.round(value));
    }
    if (absolute >= 10) {
        return String(Math.round(value));
    }
    if (absolute === 0) {
        return '0';
    }
    return String(Number(value.toFixed(2)));
}

const truncate = (text) => (text.length > 10 ? `${text.slice(0, 9)}…` : text);
