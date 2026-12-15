/*
 * Access policies: boolean formula -> LSSS share-generating matrix.
 *
 * MA-ABE encrypts under a monotone boolean formula such as
 *
 *     (role:cardiologist@HOSP AND dept:cardiology@HOSP) OR role:emergency@GOV
 *
 * A ciphertext-policy ABE scheme cannot use the formula directly; it needs a linear
 * secret sharing scheme (LSSS). This module implements the standard Lewko-Waters
 * conversion: walk the parse tree top-down handing each node a vector, splitting at
 * AND gates and duplicating at OR gates. Row x of the resulting matrix belongs to the
 * attribute rho(x), and any set of rows whose attributes satisfy the formula can
 * linearly reconstruct the secret vector (1, 0, ..., 0).
 *
 * Attributes are written `name@AUTHORITY`. The authority suffix tells MA-ABE which
 * attribute authority issued the key for that attribute; an attribute with no suffix
 * belongs to the default authority.
 */

import { fr } from './bls.js';

const DEFAULT_AUTHORITY = 'DEFAULT';
const ATTRIBUTE_CHARS = /[A-Za-z0-9_\-.:@/]/;

/** `role:cardiologist@HOSP` -> `HOSP`. */
export function authorityOf(attribute) {
    const at = attribute.lastIndexOf('@');
    return at === -1 ? DEFAULT_AUTHORITY : attribute.slice(at + 1);
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

function tokenize(policy) {
    const tokens = [];
    let i = 0;
    while (i < policy.length) {
        const ch = policy[i];
        if (/\s/.test(ch)) {
            i++;
        } else if (ch === '(' || ch === ')') {
            tokens.push({ type: ch });
            i++;
        } else if (policy.startsWith('&&', i)) {
            tokens.push({ type: 'AND' });
            i += 2;
        } else if (policy.startsWith('||', i)) {
            tokens.push({ type: 'OR' });
            i += 2;
        } else if (ATTRIBUTE_CHARS.test(ch)) {
            let start = i;
            while (i < policy.length && ATTRIBUTE_CHARS.test(policy[i])) {
                i++;
            }
            const word = policy.slice(start, i);
            const upper = word.toUpperCase();
            if (upper === 'AND' || upper === 'OR') {
                tokens.push({ type: upper });
            } else {
                tokens.push({ type: 'ATTR', value: word });
            }
        } else {
            throw new Error(`Invalid character '${ch}' at position ${i} of policy`);
        }
    }
    return tokens;
}

/** Recursive descent: expression := term (OR term)*, term := factor (AND factor)*. */
export function parsePolicy(policy) {
    const tokens = tokenize(policy);
    let pos = 0;

    const peek = () => tokens[pos];
    const expect = (type) => {
        if (!peek() || peek().type !== type) {
            throw new Error(`Expected ${type} at token ${pos} in policy: ${policy}`);
        }
        return tokens[pos++];
    };

    function factor() {
        const token = peek();
        if (!token) {
            throw new Error(`Unexpected end of policy: ${policy}`);
        }
        if (token.type === '(') {
            pos++;
            const inner = expression();
            expect(')');
            return inner;
        }
        if (token.type === 'ATTR') {
            pos++;
            return { type: 'leaf', attribute: token.value };
        }
        throw new Error(`Unexpected token '${token.type}' at position ${pos} in policy: ${policy}`);
    }

    function term() {
        let node = factor();
        while (peek() && peek().type === 'AND') {
            pos++;
            node = { type: 'and', left: node, right: factor() };
        }
        return node;
    }

    function expression() {
        let node = term();
        while (peek() && peek().type === 'OR') {
            pos++;
            node = { type: 'or', left: node, right: term() };
        }
        return node;
    }

    const tree = expression();
    if (pos !== tokens.length) {
        throw new Error(`Trailing input after position ${pos} in policy: ${policy}`);
    }
    return tree;
}

/** Every distinct attribute mentioned by a policy. */
export function policyAttributes(policy) {
    const found = new Set();
    const walk = (node) => {
        if (node.type === 'leaf') {
            found.add(node.attribute);
        } else {
            walk(node.left);
            walk(node.right);
        }
    };
    walk(parsePolicy(policy));
    return [...found];
}

// ---------------------------------------------------------------------------
// LSSS conversion
// ---------------------------------------------------------------------------

/**
 * Convert a policy string into { matrix, rho, cols }.
 * `matrix[x]` is a row of Z_r elements and `rho[x]` the attribute owning that row.
 */
export function toLSSS(policy) {
    const tree = parsePolicy(policy);
    const rows = [];
    let cols = 1;

    // Each pending entry carries the vector its subtree inherited from the parent.
    const stack = [{ node: tree, vector: [1n] }];
    while (stack.length > 0) {
        const { node, vector } = stack.pop();
        if (node.type === 'leaf') {
            rows.push({ vector, attribute: node.attribute });
            continue;
        }
        if (node.type === 'or') {
            // Either child alone reconstructs the parent's share.
            stack.push({ node: node.left, vector: [...vector] });
            stack.push({ node: node.right, vector: [...vector] });
            continue;
        }
        // AND: split the share across a fresh column so both children are required.
        const padded = pad(vector, cols);
        const left = [...padded, 1n];
        const right = [...new Array(cols).fill(0n), -1n];
        cols += 1;
        stack.push({ node: node.left, vector: left });
        stack.push({ node: node.right, vector: right });
    }

    const matrix = rows.map((row) => pad(row.vector, cols).map((value) => fr.create(value)));
    const rho = rows.map((row) => row.attribute);
    return { matrix, rho, cols, rows: matrix.length };
}

function pad(vector, length) {
    const out = [...vector];
    while (out.length < length) {
        out.push(0n);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Reconstruction
// ---------------------------------------------------------------------------

/**
 * Given the rows a user can satisfy, find coefficients c with sum(c_x * M_x) = (1,0,...,0).
 * Returns null when the attribute set does not satisfy the policy.
 */
export function reconstructionCoefficients(matrix, rowIndices, cols) {
    if (rowIndices.length === 0) {
        return null;
    }
    // Unknowns are the coefficients, one per selected row; equations are the columns.
    const a = [];
    for (let col = 0; col < cols; col++) {
        a.push(rowIndices.map((rowIndex) => matrix[rowIndex][col]));
    }
    const b = new Array(cols).fill(0n);
    b[0] = 1n;
    return solveModular(a, b);
}

/**
 * Which rows of an LSSS matrix a user can use, and the coefficients to combine them.
 * Returns null when the policy is not satisfied.
 */
export function satisfy(lsss, userAttributes) {
    const owned = new Set(userAttributes);
    const rowIndices = [];
    lsss.rho.forEach((attribute, index) => {
        if (owned.has(attribute)) {
            rowIndices.push(index);
        }
    });
    const coefficients = reconstructionCoefficients(lsss.matrix, rowIndices, lsss.cols);
    if (!coefficients) {
        return null;
    }
    // Rows with a zero coefficient contribute nothing; dropping them saves pairings.
    const used = [];
    rowIndices.forEach((rowIndex, i) => {
        if (coefficients[i] !== 0n) {
            used.push({ row: rowIndex, attribute: lsss.rho[rowIndex], coefficient: coefficients[i] });
        }
    });
    return used;
}

/** Gauss-Jordan elimination over Z_r. Returns a particular solution, or null if inconsistent. */
function solveModular(a, b) {
    const equations = a.length;
    const unknowns = a[0].length;
    const m = a.map((row, i) => [...row.map((v) => fr.create(v)), fr.create(b[i])]);

    const pivotCols = [];
    let rank = 0;
    for (let col = 0; col < unknowns && rank < equations; col++) {
        let pivot = -1;
        for (let row = rank; row < equations; row++) {
            if (m[row][col] !== 0n) {
                pivot = row;
                break;
            }
        }
        if (pivot === -1) {
            continue;
        }
        [m[rank], m[pivot]] = [m[pivot], m[rank]];

        const inverse = fr.inv(m[rank][col]);
        for (let j = col; j <= unknowns; j++) {
            m[rank][j] = fr.mul(m[rank][j], inverse);
        }
        for (let row = 0; row < equations; row++) {
            if (row !== rank && m[row][col] !== 0n) {
                const factor = m[row][col];
                for (let j = col; j <= unknowns; j++) {
                    m[row][j] = fr.sub(m[row][j], fr.mul(factor, m[rank][j]));
                }
            }
        }
        pivotCols.push(col);
        rank++;
    }

    // A non-zero constant in an all-zero row means the system has no solution.
    for (let row = rank; row < equations; row++) {
        if (m[row][unknowns] !== 0n) {
            return null;
        }
    }

    const solution = new Array(unknowns).fill(0n);
    pivotCols.forEach((col, i) => {
        solution[col] = m[i][unknowns];
    });
    return solution;
}
