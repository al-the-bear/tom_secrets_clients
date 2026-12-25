// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { base64Url } from './encoding.js';
import { ServerlessError } from './errors.js';
import { processEnvironment, send, type Environment } from './http.js';

/** AWS access keys, with a session token for temporary ones. */
export interface AwsCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

/**
 * The function's AWS credentials, found as the AWS SDKs find them:
 * `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` (how
 * Lambda gives a function its role); a web identity (`AWS_ROLE_ARN` with
 * `AWS_WEB_IDENTITY_TOKEN_FILE`: EKS IRSA) exchanged at STS; the container
 * credentials endpoint (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or
 * `_RELATIVE_URI`: ECS, EKS Pod Identity, with
 * `AWS_CONTAINER_AUTHORIZATION_TOKEN` or its `_FILE`); the instance
 * metadata service (IMDSv2).
 */
export async function awsCredentialsFromEnvironment(env: Environment = processEnvironment): Promise<AwsCredentials> {
  const id = env('AWS_ACCESS_KEY_ID');
  const secret = env('AWS_SECRET_ACCESS_KEY');
  if (id && secret) return { accessKeyId: id, secretAccessKey: secret, sessionToken: env('AWS_SESSION_TOKEN') };
  const role = env('AWS_ROLE_ARN');
  const file = env('AWS_WEB_IDENTITY_TOKEN_FILE');
  if (role && file) return awsWebIdentity(env, role, file);
  const full = env('AWS_CONTAINER_CREDENTIALS_FULL_URI');
  const relative = env('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI');
  if (full || relative) {
    let token = env('AWS_CONTAINER_AUTHORIZATION_TOKEN');
    const tokenFile = env('AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE');
    if (tokenFile) token = readFileSync(tokenFile, 'utf8').trim();
    return credentialsJson(full ?? `http://169.254.170.2${relative}`, token ? { Authorization: token } : {});
  }
  return awsImds();
}

async function credentialsJson(url: string, headers: Record<string, string>): Promise<AwsCredentials> {
  const body = JSON.parse(await send(url, { headers })) as Record<string, unknown>;
  if (typeof body['AccessKeyId'] !== 'string' || typeof body['SecretAccessKey'] !== 'string') {
    throw new ServerlessError('transport', 'the credentials endpoint answered no credentials');
  }
  return {
    accessKeyId: body['AccessKeyId'],
    secretAccessKey: body['SecretAccessKey'],
    sessionToken: typeof body['Token'] === 'string' ? body['Token'] : undefined,
  };
}

async function awsImds(): Promise<AwsCredentials> {
  const base = 'http://169.254.169.254/latest/';
  let token: string;
  try {
    token = await send(`${base}api/token`, {
      method: 'PUT',
      headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '300' },
    });
  } catch (e) {
    throw new ServerlessError(
      'transport',
      `no AWS credentials in the environment, and the instance metadata service: ${(e as Error).message}`,
    );
  }
  const headers = { 'X-aws-ec2-metadata-token': token };
  const role = (await send(`${base}meta-data/iam/security-credentials/`, { headers })).split('\n')[0]!.trim();
  return credentialsJson(`${base}meta-data/iam/security-credentials/${role}`, headers);
}

async function awsWebIdentity(env: Environment, role: string, file: string): Promise<AwsCredentials> {
  const jwt = readFileSync(file, 'utf8').trim();
  const region = env('AWS_REGION');
  const endpoint = region ? `https://sts.${region}.amazonaws.com/` : 'https://sts.amazonaws.com/';
  const q = new URLSearchParams({
    Action: 'AssumeRoleWithWebIdentity',
    Version: '2011-06-15',
    RoleArn: role,
    RoleSessionName: env('AWS_ROLE_SESSION_NAME') ?? 'tsm-serverless',
    WebIdentityToken: jwt,
  });
  const xml = await send(`${endpoint}?${q.toString()}`, {});
  const tag = (name: string): string | undefined => new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml)?.[1];
  const accessKeyId = tag('AccessKeyId');
  const secretAccessKey = tag('SecretAccessKey');
  if (!accessKeyId || !secretAccessKey) {
    throw new ServerlessError('transport', 'STS answered no credentials for the web identity');
  }
  return { accessKeyId, secretAccessKey, sessionToken: tag('SessionToken') };
}

const hmac = (key: Uint8Array | string, data: string): Buffer => createHmac('sha256', key).update(data).digest();
const hex = (data: Uint8Array | string): string => createHash('sha256').update(data).digest('hex');

function rfc3986(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function canonicalQuery(url: URL): string {
  const pairs: Array<[string, string]> = [];
  url.searchParams.forEach((v, k) => pairs.push([rfc3986(k), rfc3986(v)]));
  pairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

/**
 * Signs a request as AWS Signature Version 4 does and answers every header
 * to send, `authorization` and `host` included. The signed headers are the
 * given ones (lower-cased), host, x-amz-date, x-amz-content-sha256 and,
 * with a session token, x-amz-security-token: what tom_core's
 * TomAwsV4Signer signs, so a proof made here is the one its verifier reads.
 */
export function sigV4(
  credentials: AwsCredentials,
  region: string,
  service: string,
  method: string,
  url: URL,
  headers: Record<string, string>,
  payload: Uint8Array | string,
  now: Date,
): Record<string, string> {
  const amzDate = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amzDate.slice(0, 8);
  const all: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) all[k.toLowerCase()] = v;
  all['host'] = url.host;
  all['x-amz-date'] = amzDate;
  all['x-amz-content-sha256'] = hex(payload);
  if (credentials.sessionToken) all['x-amz-security-token'] = credentials.sessionToken;
  const names = Object.keys(all).sort();
  const canonicalHeaders = names.map((n) => `${n}:${all[n]!.trim().replace(/ +/g, ' ')}\n`).join('');
  const signed = names.join(';');
  const canonicalRequest = [
    method,
    url.pathname || '/',
    canonicalQuery(url),
    canonicalHeaders,
    signed,
    all['x-amz-content-sha256'],
  ].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const toSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${hex(canonicalRequest)}`;
  let key = hmac(`AWS4${credentials.secretAccessKey}`, date);
  key = hmac(key, region);
  key = hmac(key, service);
  key = hmac(key, 'aws4_request');
  all['authorization'] =
    `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, ` +
    `SignedHeaders=${signed}, Signature=${hmac(key, toSign).toString('hex')}`;
  return all;
}

const stsBody = 'Action=GetCallerIdentity&Version=2011-06-15';
const stsContentType = 'application/x-www-form-urlencoded; charset=utf-8';

/**
 * The `aws-sts` proof: STS GetCallerIdentity signed with SigV4 by
 * `credentials`, with the header x-tom-server-id naming `serverId` and a
 * fresh x-tom-nonce (`nonce` for a test), as base64url (no padding) of
 * `{method, url, headers, body}`: what the gateway sends to STS to learn
 * the caller's role (tom_core's TomAwsIdentityProof).
 */
export function awsIdentityProof(
  credentials: AwsCredentials,
  serverId: string,
  region = 'us-east-1',
  now: Date = new Date(),
  nonce: string = base64Url(randomBytes(16)),
): string {
  const endpoint = region === 'us-east-1' ? 'https://sts.amazonaws.com/' : `https://sts.${region}.amazonaws.com/`;
  const headers = sigV4(
    credentials,
    region,
    'sts',
    'POST',
    new URL(endpoint),
    { 'content-type': stsContentType, 'x-tom-server-id': serverId, 'x-tom-nonce': nonce },
    stsBody,
    now,
  );
  return base64Url(Buffer.from(JSON.stringify({ method: 'POST', url: endpoint, headers, body: stsBody })));
}
