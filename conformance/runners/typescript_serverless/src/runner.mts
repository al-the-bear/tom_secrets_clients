// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The conformance runner of the Node.js function library
// (@al-the-bear/tom-secrets-serverless, protocol.md 6.30).
//
// Reads one case of the gateway table per line on standard input,
//   {"case": name, "runtimeDir": dir, "action": {...}, "gateway": {...}}
// runs its action against the fake gateway and KMS the driver started, and
// writes one canonical result line per case on standard output,
//   {"case": name, "result": {...}}
// conformance/README.md defines the actions and the result shapes.

import { join } from 'node:path';
import { createInterface } from 'node:readline';

import {
  GatewayClient,
  ServerlessError,
  ServerlessValue,
  TomSecretsBundle,
  environmentOf,
  kmsUnwrapper,
  parseApproverKeys,
  type Ref,
} from '../../../../clients/typescript/serverless/dist/index.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

interface Gateway {
  url: string;
  group: string;
  approvers: Json;
  kms: { aws: string; gcp: string; azure: string };
  environment: Record<string, string>;
}

interface Call {
  get?: string;
  field?: string;
  refresh?: boolean;
  getMany?: Array<{ ref: string; field?: string }>;
}

function canonical(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k]!)}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

function failure(kind: string, reason?: string): Json {
  return { error: reason ? { kind, reason } : { kind } };
}

function errorResult(e: unknown): Json {
  return e instanceof ServerlessError ? failure(e.kind, e.reason) : failure('internal');
}

function value(v: ServerlessValue): Json {
  return { text: v.text(), version: v.version };
}

/** The calls in order on one client, with a Kubernetes proof whose token carries the session's binding. */
async function gateway(action: { calls: Call[]; client?: { retryWindowMs?: unknown } }, g: Gateway): Promise<Json> {
  const retryWindowMs = action.client?.retryWindowMs;
  const client = new GatewayClient({
    url: g.url,
    group: g.group,
    approvers: parseApproverKeys(JSON.stringify(g.approvers)),
    proof: async (binding) => ({ kind: 'kubernetes', jwt: `demo.${binding}` }),
    ...(typeof retryWindowMs === 'number' ? { retryWindowMs } : {}),
  });
  const results: Json[] = [];
  try {
    for (const c of action.calls) {
      try {
        if (c.get !== undefined) {
          results.push(value(await client.get(c.get, { field: c.field, refresh: c.refresh })));
        } else {
          const refs: Ref[] = (c.getMany ?? []).map((r) => ({ ref: r.ref, field: r.field }));
          const answers = await client.getMany(refs, { refresh: c.refresh });
          results.push({ values: answers.map((a) => (a instanceof ServerlessValue ? value(a) : errorResult(a))) });
        }
      } catch (e) {
        results.push(errorResult(e));
      }
    }
  } finally {
    client.close();
  }
  return { results };
}

/** The bundle in the runtime directory, its data key unwrapped at the fake KMS with the function's environment. */
async function bundle(action: { file: string; refs: string[] }, g: Gateway, runtimeDir: string): Promise<Json> {
  try {
    const b = await TomSecretsBundle.openFile(join(runtimeDir, action.file), {
      unwrapper: kmsUnwrapper({
        env: environmentOf(g.environment),
        awsEndpoint: g.kms.aws,
        gcpEndpoint: g.kms.gcp,
        azureEndpoint: g.kms.azure,
      }),
    });
    return { subject: b.subject, values: action.refs.map((ref) => value(b.value(ref))) };
  } catch (e) {
    return errorResult(e);
  }
}

async function main(): Promise<void> {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    if (line.trim() === '') continue;
    const request = JSON.parse(line) as { case: string; runtimeDir: string; action: { do: string }; gateway: Gateway };
    let result: Json;
    switch (request.action.do) {
      case 'gateway':
        result = await gateway(request.action as unknown as { calls: Call[] }, request.gateway);
        break;
      case 'bundle':
        result = await bundle(request.action as unknown as { file: string; refs: string[] }, request.gateway, request.runtimeDir);
        break;
      default:
        result = failure('unsupported');
    }
    process.stdout.write(`${canonical({ case: request.case, result })}\n`);
  }
}

await main();
