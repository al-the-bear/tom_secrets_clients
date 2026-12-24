// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { createHash } from 'node:crypto';

/** protocol.md 9.1's length prefix: the length as 4 bytes big-endian, then the bytes. */
export function lp(data: Uint8Array): Buffer {
  const out = Buffer.alloc(4 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.set(data, 4);
  return out;
}

/** `lp` of a string's UTF-8. */
export function lps(text: string): Buffer {
  return lp(Buffer.from(text, 'utf8'));
}

export function sha256(data: Uint8Array): Buffer {
  return createHash('sha256').update(data).digest();
}

export function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as object).sort()) {
      out[k] = sorted((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

/**
 * Canonical JSON: object members sorted by name at every depth, no
 * whitespace. JSON.stringify escapes as Dart's jsonEncode does (quote,
 * backslash, control characters; everything else as UTF-8), so the bytes
 * are the ones the Dart side signs. Members are sorted by UTF-16 code
 * units, Dart's order.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sorted(value));
}

/** Strict standard base64: undefined when `text` is not. */
export function fromBase64(text: unknown): Buffer | undefined {
  if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    return undefined;
  }
  return Buffer.from(text, 'base64');
}

/** base64url without padding. */
export function base64Url(data: Uint8Array): string {
  return Buffer.from(data).toString('base64url');
}
