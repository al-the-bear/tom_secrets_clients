// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { createDecipheriv } from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { canonicalJson, fromBase64 } from './encoding.js';
import { ServerlessError } from './errors.js';
import { kmsUnwrapper, type Unwrapper } from './kms.js';
import { ServerlessValue } from './value.js';

/** The format a bundle's header names. */
export const bundleFormat = 'tsm-bundle';

const maxHeader = 4096;
const headerMembers = ['created', 'expires', 'format', 'id', 'kms', 'nonce', 'version', 'wrappedKey'];
const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** A bundle's header as read (protocol.md 6.30). */
export interface BundleHeader {
  readonly id: string;
  readonly provider: 'aws' | 'gcp' | 'azure';
  /** The KMS key at the provider. */
  readonly key: string;
  readonly created: Date;
  readonly expires: Date;
  readonly nonce: Buffer;
  readonly wrappedKey: Buffer;
  /** What the data key is bound to at the KMS: `tsm-bundle:<id>`. */
  readonly dataKeyId: string;
  /** The header line, the associated data of the sealing. */
  readonly aad: Buffer;
  /** Where the ciphertext starts. */
  readonly cipherOffset: number;
  /** The header's `created` as written. */
  readonly createdText: string;
}

/**
 * The header `data` begins with, refusing (kind `format`) what 6.30
 * refuses: no header line within 4 KiB, not JSON, another format, members
 * missing or extra, another version, a provider other than aws, gcp or
 * azure, a nonce not 12 bytes, a time not `YYYY-MM-DDTHH:MM:SSZ`, a header
 * not in canonical form, no ciphertext.
 */
export function readBundleHeader(data: Uint8Array): BundleHeader {
  const bad = (why: string): never => {
    throw new ServerlessError('format', `not a tsm bundle: ${why}`);
  };
  const bytes = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  const end = bytes.subarray(0, maxHeader + 1).indexOf(0x0a);
  if (end < 0) bad('no header line');
  const line = bytes.subarray(0, end + 1);
  let h: Record<string, unknown>;
  try {
    h = JSON.parse(line.toString('utf8')) as Record<string, unknown>;
  } catch {
    return bad('the header is not JSON');
  }
  if (h === null || typeof h !== 'object' || Array.isArray(h) || h['format'] !== bundleFormat) {
    bad('the header names another format');
  }
  const names = Object.keys(h);
  if (names.length !== headerMembers.length || !headerMembers.every((m) => m in h) || h['version'] !== 1) {
    bad("the header's members or version");
  }
  const kms = h['kms'] as Record<string, unknown> | null;
  const provider = kms?.['provider'];
  if (
    kms === null ||
    typeof kms !== 'object' ||
    Object.keys(kms).length !== 2 ||
    typeof kms['key'] !== 'string' ||
    kms['key'] === '' ||
    (provider !== 'aws' && provider !== 'gcp' && provider !== 'azure')
  ) {
    bad('the KMS key');
  }
  const nonce = fromBase64(h['nonce']);
  const wrapped = fromBase64(h['wrappedKey']);
  if (!nonce || !wrapped || nonce.length !== 12) bad('the nonce or wrapped key');
  const times = ['created', 'expires'].map((name) => {
    const t = h[name];
    if (typeof t !== 'string' || !timestamp.test(t) || Number.isNaN(Date.parse(t))) bad(name);
    return new Date(t as string);
  });
  if (typeof h['id'] !== 'string' || h['id'] === '') bad('id');
  if (`${canonicalJson(h)}\n` !== line.toString('utf8')) bad('the header is not in canonical form');
  if (bytes.length < end + 1 + 16) bad('no ciphertext');
  const id = h['id'] as string;
  return {
    id,
    provider: provider as BundleHeader['provider'],
    key: kms!['key'] as string,
    created: times[0]!,
    expires: times[1]!,
    nonce: nonce!,
    wrappedKey: wrapped!,
    dataKeyId: `tsm-bundle:${id}`,
    aad: Buffer.from(line),
    cipherOffset: end + 1,
    createdText: h['created'] as string,
  };
}

/** The options of {@link TomSecretsBundle.open}. */
export interface OpenOptions {
  /** Unwraps the data key (default: the KMS the header names, with the process's cloud identity). */
  readonly unwrapper?: Unwrapper;
  /** The time the expiry is checked against (default now). */
  readonly now?: Date;
  /** Open an expired bundle (never in a function: a rotation needs a new bundle). */
  readonly allowExpired?: boolean;
}

/**
 * An opened bundle: its values by reference, who it was sealed for, when
 * it was sealed and when it expires.
 */
export class TomSecretsBundle {
  readonly #values: Map<string, ServerlessValue>;

  private constructor(
    readonly header: BundleHeader,
    readonly subject: string,
    values: Map<string, ServerlessValue>,
  ) {
    this.#values = values;
  }

  /** The references in the order they were sealed. */
  get refs(): string[] {
    return [...this.#values.keys()];
  }

  /**
   * The value sealed under `ref` (exactly as `tsm bundle` was given it,
   * `<tsm reference>[#<field>]`); kind `missing` when it holds none.
   */
  value(ref: string): ServerlessValue {
    const v = this.#values.get(ref);
    if (!v) throw new ServerlessError('missing', `the bundle holds no value at "${ref}": seal it with that reference`);
    return v;
  }

  /**
   * Opens the bundle `data`: its data key unwrapped by the KMS key its
   * header names (one call), the plaintext opened with AES-256-GCM under
   * it with the header line as associated data. Failures are a
   * {@link ServerlessError} of kind `format`, `expired`, `kms` or `sealed`.
   */
  static async open(data: Uint8Array, options: OpenOptions = {}): Promise<TomSecretsBundle> {
    const h = readBundleHeader(data);
    const now = options.now ?? new Date();
    if (!options.allowExpired && h.expires.getTime() <= now.getTime()) {
      throw new ServerlessError('expired', `the bundle expired at ${h.expires.toISOString()}: deploy a new one (tsm bundle)`);
    }
    let dataKey: Buffer;
    try {
      dataKey = Buffer.from(await (options.unwrapper ?? kmsUnwrapper())(h));
    } catch (e) {
      throw new ServerlessError(
        'kms',
        `the KMS key ${h.provider}:${h.key} did not unwrap the bundle's data key (${(e as Error).message}): ` +
          "this function's identity may not decrypt with it, or the key is disabled",
      );
    }
    let plain: Buffer;
    try {
      if (dataKey.length !== 32) throw new ServerlessError('kms', `the KMS answered a data key of ${dataKey.length} bytes`);
      const rest = Buffer.from(data).subarray(h.cipherOffset);
      const decipher = createDecipheriv('aes-256-gcm', dataKey, h.nonce);
      decipher.setAAD(h.aad);
      decipher.setAuthTag(rest.subarray(rest.length - 16));
      try {
        plain = Buffer.concat([decipher.update(rest.subarray(0, rest.length - 16)), decipher.final()]);
      } catch {
        throw new ServerlessError(
          'sealed',
          'the bundle does not open under its data key: it was changed, or its header belongs to another bundle',
        );
      }
    } finally {
      dataKey.fill(0);
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(plain.toString('utf8')) as Record<string, unknown>;
    } catch {
      throw new ServerlessError('format', "the bundle's plaintext is not JSON");
    } finally {
      plain.fill(0);
    }
    if (
      body === null ||
      typeof body !== 'object' ||
      typeof body['subject'] !== 'string' ||
      !Array.isArray(body['values']) ||
      body['created'] !== h.createdText
    ) {
      throw new ServerlessError('format', "the bundle's plaintext is not {created, subject, values}");
    }
    const values = new Map<string, ServerlessValue>();
    for (const raw of body['values'] as unknown[]) {
      const v = raw as Record<string, unknown> | null;
      if (
        v === null ||
        typeof v !== 'object' ||
        typeof v['ref'] !== 'string' ||
        typeof v['value'] !== 'string' ||
        typeof v['version'] !== 'string' ||
        (v['encoding'] !== undefined && v['encoding'] !== 'base64')
      ) {
        throw new ServerlessError('format', 'a value of the bundle is not {ref, value, version[, encoding]}');
      }
      const binary = v['encoding'] === 'base64';
      const bytes = binary ? fromBase64(v['value']) : Buffer.from(v['value'], 'utf8');
      if (!bytes) throw new ServerlessError('format', 'a binary value of the bundle is no base64');
      values.set(v['ref'], new ServerlessValue(bytes, !binary, v['version']));
    }
    return new TomSecretsBundle(h, body['subject'], values);
  }

  /** {@link open} of the file at `path` (default `TSM_BUNDLE`, else `secrets.tsmb`). */
  static async openFile(path?: string, options: OpenOptions = {}): Promise<TomSecretsBundle> {
    const file = path ?? (process.env['TSM_BUNDLE'] || 'secrets.tsmb');
    let data: Buffer;
    try {
      data = await readFile(file);
    } catch (e) {
      throw new ServerlessError('format', `the bundle ${file}: ${(e as Error).message}`);
    }
    return TomSecretsBundle.open(data, options);
  }
}
