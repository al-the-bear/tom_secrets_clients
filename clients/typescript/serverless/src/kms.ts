// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { awsCredentialsFromEnvironment, sigV4 } from './aws.js';
import type { BundleHeader } from './bundle.js';
import { processEnvironment, send, type Environment } from './http.js';
import { azureToken, googleAccessToken } from './proof.js';

/** Unwraps a bundle's data key at the KMS key its header names, bound to the header's `dataKeyId`. */
export type Unwrapper = (header: BundleHeader) => Promise<Uint8Array>;

/** The options of {@link kmsUnwrapper}. */
export interface KmsOptions {
  /** The environment (default the process's). */
  readonly env?: Environment;
  /** Replaces https://kms.<region>.amazonaws.com/ (default `AWS_ENDPOINT_URL_KMS`, else `AWS_ENDPOINT_URL`). */
  readonly awsEndpoint?: string;
  /** Replaces https://cloudkms.googleapis.com/. */
  readonly gcpEndpoint?: string;
  /** Replaces the scheme and host of an Azure key's vault (a private endpoint, a test). */
  readonly azureEndpoint?: string;
  /** The Azure unwrap algorithm (default RSA-OAEP-256). */
  readonly azureAlgorithm?: string;
  /** The clock for SigV4. */
  readonly now?: () => Date;
}

/**
 * Unwraps bundle data keys at the cloud KMS the header names (tom_core's
 * key-encryption keys, which `tsm bundle` wraps with), with the process's
 * cloud identity:
 *
 * - AWS KMS: Decrypt signed with SigV4, the encryption context
 *   `{"tom-data-key": "tsm-bundle:<id>"}`; the region from the key ARN,
 *   else `AWS_REGION`;
 * - Google Cloud KMS: `:decrypt` with the binding as additional
 *   authenticated data, the metadata server's token;
 * - Azure Key Vault: `unwrapkey` of the key version the wrapped key names;
 *   the vault answers the frame len(id) || id || data key, whose id must
 *   be the binding; workload identity or the managed identity.
 */
export function kmsUnwrapper(options: KmsOptions = {}): Unwrapper {
  const env = options.env ?? processEnvironment;
  return async (header) => {
    switch (header.provider) {
      case 'aws':
        return aws(header, env, options);
      case 'gcp':
        return gcp(header, env, options);
      default:
        return azure(header, env, options);
    }
  };
}

function field(text: string, name: string, who: string): Buffer {
  const value = (JSON.parse(text) as Record<string, unknown>)[name];
  if (typeof value !== 'string' || value === '') throw new Error(`${who} answered no ${name}`);
  return Buffer.from(value, name === 'value' ? 'base64url' : 'base64');
}

async function aws(header: BundleHeader, env: Environment, options: KmsOptions): Promise<Uint8Array> {
  const region =
    /^arn:aws[^:]*:kms:([^:]+):/.exec(header.key)?.[1] ?? env('AWS_REGION') ?? env('AWS_DEFAULT_REGION');
  if (!region) throw new Error('the AWS region is needed: a key ARN names it, else set AWS_REGION');
  const url = new URL(
    options.awsEndpoint ?? env('AWS_ENDPOINT_URL_KMS') ?? env('AWS_ENDPOINT_URL') ?? `https://kms.${region}.amazonaws.com/`,
  );
  const payload = JSON.stringify({
    KeyId: header.key,
    CiphertextBlob: Buffer.from(header.wrappedKey).toString('base64'),
    EncryptionContext: { 'tom-data-key': header.dataKeyId },
  });
  const headers = sigV4(
    await awsCredentialsFromEnvironment(env),
    region,
    'kms',
    'POST',
    url,
    { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'TrentService.Decrypt' },
    payload,
    options.now?.() ?? new Date(),
  );
  delete headers['host'];
  return field(await send(url.toString(), { method: 'POST', headers, body: payload }), 'Plaintext', 'AWS KMS');
}

async function gcp(header: BundleHeader, env: Environment, options: KmsOptions): Promise<Uint8Array> {
  const endpoint = (options.gcpEndpoint ?? 'https://cloudkms.googleapis.com/').replace(/\/$/, '');
  const token = await googleAccessToken(env);
  const text = await send(`${endpoint}/v1/${header.key}:decrypt`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ciphertext: Buffer.from(header.wrappedKey).toString('base64'),
      additionalAuthenticatedData: Buffer.from(header.dataKeyId).toString('base64'),
    }),
  });
  return field(text, 'plaintext', 'Cloud KMS');
}

async function azure(header: BundleHeader, env: Environment, options: KmsOptions): Promise<Uint8Array> {
  const key = new URL(header.key);
  const segments = key.pathname.replace(/^\/|\/$/g, '').split('/');
  if (segments.length < 2 || segments[0] !== 'keys') {
    throw new Error('an Azure key is https://<vault>/keys/<name>[/<version>]');
  }
  const wrapped = Buffer.from(header.wrappedKey);
  const n = wrapped[0] ?? 0;
  if (n === 0 || wrapped.length <= 1 + n) throw new Error('the wrapped key names no Key Vault key version');
  const version = wrapped.subarray(1, 1 + n).toString('utf8');
  const base = options.azureEndpoint ? new URL(options.azureEndpoint) : key;
  const token = await azureToken(env, 'https://vault.azure.net');
  const text = await send(`${base.protocol}//${base.host}/keys/${segments[1]}/${version}/unwrapkey?api-version=7.4`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      alg: options.azureAlgorithm ?? 'RSA-OAEP-256',
      value: wrapped.subarray(1 + n).toString('base64url'),
    }),
  });
  return unframeAzure(field(text, 'value', 'Key Vault'), header.dataKeyId, 32);
}

/**
 * The data key a Key Vault frame holds for `keyId`: the id's length in one
 * byte, the id, the key (padded to a multiple of eight); an error when the
 * frame records another id.
 */
export function unframeAzure(frame: Uint8Array, keyId: string, keyLength: number): Buffer {
  const f = Buffer.from(frame);
  const n = f[0];
  if (n === undefined || f.length < 1 + n + keyLength) throw new Error('a short frame');
  if (f.subarray(1, 1 + n).toString('utf8') !== keyId) {
    throw new Error(`the wrapped key was not wrapped for the data key ${keyId}`);
  }
  return Buffer.from(f.subarray(1 + n, 1 + n + keyLength));
}
