/*
 * Small HTTP helpers shared by the routes.
 */

export class HttpError extends Error {
    constructor(status, message, details) {
        super(message);
        this.name = 'HttpError';
        this.status = status;
        this.details = details;
    }
}

export const badRequest = (message, details) => new HttpError(400, message, details);
export const unauthorized = (message, details) => new HttpError(401, message, details);
export const forbidden = (message, details) => new HttpError(403, message, details);
export const notFound = (message, details) => new HttpError(404, message, details);

/** Wrap an async handler so rejected promises reach the error middleware. */
export const handler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/** Read a required field from a request body, with a message that names it. */
export function required(body, field) {
    const value = body?.[field];
    if (value === undefined || value === null || value === '') {
        throw badRequest(`'${field}' is required`);
    }
    return value;
}

/** Round timing values so the UI and the CSVs agree on precision. */
export function ms(value) {
    return Math.round(Number(value) * 1000) / 1000;
}

export function timings(object) {
    return Object.fromEntries(Object.entries(object).map(([key, value]) => [key, ms(value)]));
}
