/*
 * Short-lived handles on decrypted plaintext.
 *
 * A decrypted scan or video should not be shipped back inside the JSON response. Base64
 * inflates it by a third, it has to be held as a string on top of the buffer it came from,
 * and the browser then has to decode it again before anything can be saved. Instead the
 * plaintext stays here for a few minutes under a random token, and the page fetches it as
 * a normal binary response with a filename and a content type.
 *
 * The token is what carries the authorisation. It is only ever handed out after ABSA
 * verification and a successful MA-ABE decryption, so possession of one means that check
 * already passed. It expires on its own, and everything is in memory: a restart drops the
 * lot, which is the right behaviour for decrypted patient data.
 *
 * This is deliberately close to the one-time URL in the architecture it implements, with
 * one difference worth being clear about: a token survives repeated fetches within its
 * lifetime rather than dying on first use, because the page previews an image and then
 * downloads it with the same handle. The window, not the use count, is what limits it.
 */

import { randomBytes } from 'node:crypto';

/** token -> { bytes, filename, contentType, recordId, userId, expiresAt } */
const handles = new Map();

const TTL_MS = Number.parseInt(process.env.DOWNLOAD_TTL_MS ?? '300000', 10);
/** Total plaintext held at once. Decrypted media is large; this bounds the damage. */
const MAX_CACHE_BYTES = Number.parseInt(process.env.DOWNLOAD_CACHE_BYTES ?? String(256 * 1024 * 1024), 10);

function sweep() {
    const now = Date.now();
    for (const [token, entry] of handles) {
        if (now > entry.expiresAt) {
            handles.delete(token);
        }
    }
}

const held = () => [...handles.values()].reduce((total, entry) => total + entry.bytes.length, 0);

/**
 * Park decrypted bytes and return the handle to fetch them with.
 * Returns null when the payload alone is larger than the whole cache budget -- the caller
 * falls back to inlining it rather than pretending a download is available.
 */
export function offer({ bytes, filename, contentType, recordId, userId }) {
    sweep();

    if (bytes.length > MAX_CACHE_BYTES) {
        return null;
    }

    // Evict oldest first until the newcomer fits.
    while (held() + bytes.length > MAX_CACHE_BYTES && handles.size > 0) {
        const oldest = [...handles.entries()].sort((a, b) => a[1].expiresAt - b[1].expiresAt)[0];
        handles.delete(oldest[0]);
    }

    const token = randomBytes(24).toString('hex');
    const expiresAt = Date.now() + TTL_MS;
    handles.set(token, { bytes, filename, contentType, recordId, userId, expiresAt });

    return {
        token,
        filename,
        contentType,
        bytes: bytes.length,
        expiresAt,
        ttlMs: TTL_MS,
        url: `/api/records/${encodeURIComponent(recordId)}/download/${token}`,
    };
}

/**
 * Redeem a handle. The record id must match the one it was issued for, so a token cannot
 * be pointed at a different record.
 */
export function claim(recordId, token) {
    sweep();
    const entry = handles.get(token);
    if (!entry) {
        return null;
    }
    if (entry.recordId !== recordId) {
        return null;
    }
    return entry;
}

export function revoke(token) {
    return handles.delete(token);
}

export function stats() {
    sweep();
    return { handles: handles.size, heldBytes: held(), maxBytes: MAX_CACHE_BYTES, ttlMs: TTL_MS };
}
