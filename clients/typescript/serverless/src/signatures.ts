// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { createHash, createPublicKey, verify as nodeVerify, type KeyObject } from 'node:crypto';

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

import { canonicalJson, fromBase64, lp, lps } from './encoding.js';
import { ServerlessError } from './errors.js';

const mlDsa65PublicKeySize = 1952;
const mlDsa65SignatureSize = 3309;
const ed25519PublicKeySize = 32;
const ed25519SignatureSize = 64;
const compositePrefix = 'CompositeAlgorithmSignatures2025';
const compositeLabel = 'COMPSIG-MLDSA65-Ed25519-SHA512';
const approverKeyIdLabel = 'tsm-approver-key-v1';

function ed25519Key(raw: Uint8Array): KeyObject | undefined {
  if (raw.length !== ed25519PublicKeySize) return undefined;
  try {
    return createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') },
      format: 'jwk',
    });
  } catch {
    return undefined;
  }
}

function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  const key = ed25519Key(publicKey);
  if (key === undefined || signature.length !== ed25519SignatureSize) return false;
  try {
    return nodeVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

function mlDsa65Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, context: Uint8Array): boolean {
  if (publicKey.length !== mlDsa65PublicKeySize || signature.length !== mlDsa65SignatureSize) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context });
  } catch {
    return false;
  }
}

/**
 * The message both halves of a composite signature sign (RFC 10073): the
 * prefix, the label, the context's length and the context, then SHA-512
 * of `message`.
 */
function compositeRepresentative(message: Uint8Array, context: Uint8Array): Buffer {
  return Buffer.concat([
    Buffer.from(compositePrefix + compositeLabel, 'ascii'),
    Buffer.from([context.length]),
    context,
    createHash('sha512').update(message).digest(),
  ]);
}

/**
 * Whether `signature` is a valid composite ML-DSA-65 + Ed25519 signature
 * (the service identity's algorithm, RFC 10073) of `message` under
 * `publicKey` (ML-DSA-65's key, then Ed25519's) and the application
 * `context`: both halves must verify. Malformed input is an invalid
 * signature.
 */
export function verifyComposite(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array,
): boolean {
  if (
    publicKey.length !== mlDsa65PublicKeySize + ed25519PublicKeySize ||
    signature.length !== mlDsa65SignatureSize + ed25519SignatureSize ||
    context.length > 255
  ) {
    return false;
  }
  const m = compositeRepresentative(message, context);
  return (
    mlDsa65Verify(
      publicKey.subarray(0, mlDsa65PublicKeySize),
      m,
      signature.subarray(0, mlDsa65SignatureSize),
      Buffer.from(compositeLabel, 'ascii'),
    ) && ed25519Verify(publicKey.subarray(mlDsa65PublicKeySize), m, signature.subarray(mlDsa65SignatureSize))
  );
}

/** The public half of a group approver's key (protocol.md 9.2): Ed25519 and ML-DSA-65 used together. */
export interface ApproverKey {
  readonly ed25519: Uint8Array;
  readonly mlDsa65: Uint8Array;
}

/**
 * An approver key's id: the first 16 bytes of SHA-256(lp(label) ||
 * lp(ed25519) || lp(ml-dsa-65)) in lower-case hex.
 */
export function approverKeyId(key: ApproverKey): string {
  return createHash('sha256')
    .update(Buffer.concat([lps(approverKeyIdLabel), lp(key.ed25519), lp(key.mlDsa65)]))
    .digest()
    .subarray(0, 16)
    .toString('hex');
}

/**
 * The group's approver keys as `tsm groups bundle` prints them
 * (`TSM_GROUP_APPROVERS`): a JSON array (text or parsed) whose items are
 * each `{ed25519, mlDsa65}` (base64) or `{device, approverKey: {...}}`.
 */
export function parseApproverKeys(json: unknown): ApproverKey[] {
  let items: unknown = json;
  if (typeof json === 'string') {
    try {
      items = JSON.parse(json);
    } catch {
      throw new ServerlessError('malformed', 'the approver keys are a JSON array of keys');
    }
  }
  if (!Array.isArray(items)) throw new ServerlessError('malformed', 'the approver keys are a JSON array of keys');
  const keys = items.map((item: unknown) => {
    let m = item as Record<string, unknown> | null;
    if (m && typeof m === 'object' && m['approverKey'] && typeof m['approverKey'] === 'object') {
      m = m['approverKey'] as Record<string, unknown>;
    }
    const ed = fromBase64(m?.['ed25519']);
    const ml = fromBase64(m?.['mlDsa65']);
    if (!ed || !ml || ed.length !== ed25519PublicKeySize || ml.length !== mlDsa65PublicKeySize) {
      throw new ServerlessError('malformed', 'an approver key is {ed25519, mlDsa65} in base64');
    }
    return { ed25519: ed, mlDsa65: ml };
  });
  if (keys.length === 0) throw new ServerlessError('malformed', 'no approver key to trust');
  return keys;
}

/**
 * The text a member of a signed workload document is signed as: a string
 * as is, an object or array as canonical JSON, a number in decimal, a bool
 * as true/false, absent as the empty string.
 */
function memberText(value: unknown): string {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return canonicalJson(value);
}

/** protocol.md 9.3's signed bytes: lp(label), then lp(member text) of each field in order. */
export function signedBytes(label: string, fields: readonly string[], object: Record<string, unknown>): Buffer {
  return Buffer.concat([lps(label), ...fields.map((f) => lps(memberText(object[f])))]);
}

/**
 * Whether one key of `trusted` signed `object` under `label` with both
 * Ed25519 and ML-DSA-65 (9.4: both required, items of the same key id,
 * ML-DSA-65 with the label as its context).
 */
export function signedByApprover(
  label: string,
  fields: readonly string[],
  object: Record<string, unknown>,
  trusted: readonly ApproverKey[],
): boolean {
  const message = signedBytes(label, fields, object);
  const items = Array.isArray(object['signatures']) ? (object['signatures'] as unknown[]) : [];
  const context = Buffer.from(label, 'utf8');
  for (const key of trusted) {
    const id = approverKeyId(key);
    let ed = false;
    let ml = false;
    for (const raw of items) {
      const item = raw as Record<string, unknown> | null;
      if (!item || typeof item !== 'object' || item['keyId'] !== id) continue;
      const sig = fromBase64(item['sig']);
      if (!sig) continue;
      if (item['alg'] === 'ed25519') ed = ed || ed25519Verify(key.ed25519, message, sig);
      if (item['alg'] === 'ml-dsa-65') ml = ml || mlDsa65Verify(key.mlDsa65, message, sig, context);
    }
    if (ed && ml) return true;
  }
  return false;
}
