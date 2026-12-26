// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The gateway client against a fake gateway on loopback: HTTPS with the
// throwaway demo certificate of tom_secrets_provider's tests, a real
// composite identity key, a member statement signed by a real approver
// key. A session is opened with the function's proof and taken; a value is
// kept with its version and read again only on refresh; getMany answers
// values and errors in place; a statement no trusted approver signed, a
// session signed for another certificate and a removed member are refused
// with no request after; a session the gateway forgot is opened again; the
// client from the environment. Demo keys and values only.

import * as assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign as nodeSign, X509Certificate, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

import { approverKeyId, canonicalJsonForTest, environmentOf, GatewayClient, parseApproverKeys, ServerlessError, ServerlessValue } from './support.js';

type Json = Record<string, unknown>;

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, '..', '..', '..', '..', 'dart', 'tom_secrets_provider', 'test', 'fixtures');
const cert = readFileSync(join(fixtures, 'gateway_demo_cert.pem'), 'utf8');
const key = readFileSync(join(fixtures, 'gateway_demo_key.pem'), 'utf8');
const certHash = createHash('sha256').update(new X509Certificate(cert).raw).digest('hex');

const lp = (b: Uint8Array): Buffer => {
  const out = Buffer.alloc(4 + b.length);
  out.writeUInt32BE(b.length, 0);
  out.set(b, 4);
  return out;
};
const lps = (s: string): Buffer => lp(Buffer.from(s));

function ed25519Pair(): { priv: KeyObject; pub: Buffer } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { priv: privateKey, pub: Buffer.from(publicKey.export({ format: 'jwk' }).x!, 'base64url') };
}

/** An approver key: Ed25519 and ML-DSA-65. */
class Approver {
  readonly ed = ed25519Pair();
  readonly ml = ml_dsa65.keygen(randomBytes(32));
  get json(): Json {
    return { ed25519: this.ed.pub.toString('base64'), mlDsa65: Buffer.from(this.ml.publicKey).toString('base64') };
  }
  get keyId(): string {
    return approverKeyId({ ed25519: this.ed.pub, mlDsa65: this.ml.publicKey });
  }
  signStatement(statement: Json): Json {
    const label = 'tsm-groupmembers-v1';
    const text = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : canonicalJsonForTest(v));
    const msg = Buffer.concat([
      lps(label),
      ...['group', 'version', 'members', 'approvers', 'written', 'writer'].map((f) => lps(text(statement[f]))),
    ]);
    return {
      ...statement,
      signatures: [
        { alg: 'ed25519', keyId: this.keyId, sig: nodeSign(null, msg, this.ed.priv).toString('base64') },
        {
          alg: 'ml-dsa-65',
          keyId: this.keyId,
          sig: Buffer.from(ml_dsa65.sign(msg, this.ml.secretKey, { context: Buffer.from(label) })).toString('base64'),
        },
      ],
    };
  }
}

/** A composite ML-DSA-65 + Ed25519 identity key. */
class Identity {
  readonly ml = ml_dsa65.keygen(randomBytes(32));
  readonly ed = ed25519Pair();
  get publicKey(): Buffer {
    return Buffer.concat([this.ml.publicKey, this.ed.pub]);
  }
  sign(message: Uint8Array, context: Uint8Array): Buffer {
    const label = 'COMPSIG-MLDSA65-Ed25519-SHA512';
    const m = Buffer.concat([
      Buffer.from('CompositeAlgorithmSignatures2025' + label),
      Buffer.from([context.length]),
      context,
      createHash('sha512').update(message).digest(),
    ]);
    return Buffer.concat([ml_dsa65.sign(m, this.ml.secretKey, { context: Buffer.from(label) }), nodeSign(null, m, this.ed.priv)]);
  }
}

class FakeGateway {
  readonly identity = new Identity();
  readonly approver = new Approver();
  server!: Server;
  memberState = 'active';
  signOtherTls = false;
  tokens = new Set<string>();
  sessions = 0;
  clientCalls = 0;
  proofs: Json[] = [];
  values: Record<string, { text: string; modified: string; revision: string }> = {
    'team/Api/Token': { text: 'demo-api-token', modified: '2026-12-24T10:00:00Z', revision: 'r1' },
    'team/Db/Main#UserName': { text: 'demo-user', modified: '2026-12-20T08:00:00Z', revision: 'r2' },
  };

  async start(): Promise<void> {
    this.server = createServer({ cert, key }, (req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString()) as Json;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(req.url === '/v1/session' ? this.#session(body) : this.#client(body, req.headers['authorization'], res)));
      });
    });
    await new Promise<void>((r) => this.server.listen(0, '127.0.0.1', r));
  }

  get url(): string {
    return `https://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  close(): void {
    this.server.closeAllConnections();
    this.server.close();
  }

  /**
   * Stops for [downMs] (its port refuses) and starts again on the same port,
   * having forgotten its sessions, as a member restarted in a rolling update.
   */
  async restart(downMs: number): Promise<void> {
    const port = (this.server.address() as AddressInfo).port;
    this.close();
    this.tokens.clear();
    await new Promise((r) => setTimeout(r, downMs));
    await new Promise<void>((r) => this.server.listen(port, '127.0.0.1', r));
  }

  #session(body: Json): Json {
    this.sessions++;
    this.proofs.push(body['proof'] as Json);
    const nonce = Buffer.from(body['nonce'] as string, 'base64');
    const token = randomBytes(24).toString('base64url');
    this.tokens.add(token);
    const subject = 'aws:111122223333:fn-web-api';
    const signedTls = this.signOtherTls ? '0'.repeat(64) : certHash;
    const fingerprint = createHash('sha256').update(this.identity.publicKey).digest('hex');
    return {
      op: 'gateway.session',
      token,
      expires: new Date(Date.now() + 15 * 60_000).toISOString(),
      subject,
      identity: this.identity.publicKey.toString('base64'),
      group: this.approver.signStatement({
        group: 'web-api',
        version: 2,
        members: [{ device: 'gw-1', identity: fingerprint, state: this.memberState }],
        approvers: [this.approver.keyId],
        written: '2026-12-24T10:00:00Z',
        writer: 'mbp',
      }),
      tls: signedTls,
      signature: this.identity
        .sign(Buffer.concat([nonce, lps(subject), lps(token), lps(signedTls)]), Buffer.from('tsm-gateway-v1'))
        .toString('base64'),
    };
  }

  #value(r: Json): Json {
    const k = r['field'] ? `${r['ref'] as string}#${r['field'] as string}` : (r['ref'] as string);
    const v = this.values[k];
    if (!v) return { op: 'error', kind: 'denied', message: 'no grant', details: { reason: 'approval_needed' } };
    return { op: 'value', id: 1, value: v.text, encoding: 'utf8', version: { modified: v.modified, revision: v.revision } };
  }

  #client(body: Json, auth: string | undefined, res: { statusCode: number }): Json {
    this.clientCalls++;
    if (!auth || !this.tokens.has(auth.replace(/^Tsm /, ''))) {
      res.statusCode = 401;
      return { op: 'error', kind: 'denied', message: 'no session', details: { reason: 'session' } };
    }
    if (body['op'] === 'get') return this.#value(body);
    return { op: 'values', id: 1, results: (body['refs'] as Json[]).map((r) => this.#value(r)) };
  }
}

async function start(
  trusted?: Approver,
  retryWindowMs?: number,
): Promise<{ client: GatewayClient; gateway: FakeGateway; done: () => void }> {
  const gateway = new FakeGateway();
  await gateway.start();
  const client = new GatewayClient({
    url: gateway.url,
    group: 'web-api',
    approvers: parseApproverKeys([(trusted ?? gateway.approver).json]),
    proof: async (b) => ({ kind: 'kubernetes', jwt: `demo.${b}` }),
    ...(retryWindowMs === undefined ? {} : { retryWindowMs }),
  });
  return {
    client,
    gateway,
    done: () => {
      client.close();
      gateway.close();
    },
  };
}

test('a session with the function\'s proof; a value kept with its version, read again only on refresh', async () => {
  const { client, gateway, done } = await start();
  try {
    const v = await client.get('team/Api/Token');
    assert.equal(v.text(), 'demo-api-token');
    assert.equal(v.version, '2026-12-24T10:00:00Z r1');
    assert.ok(v instanceof ServerlessValue);
    for (const shown of [String(v), `${v}`, inspect(v), JSON.stringify({ v })]) {
      assert.ok(!shown.includes('demo-api-token'), shown);
    }
    assert.equal(client.subject, 'aws:111122223333:fn-web-api');
    assert.equal((gateway.proofs[0]!['jwt'] as string).length, 'demo.'.length + 64);
    await client.get('team/Api/Token');
    assert.equal(gateway.clientCalls, 1, 'kept');
    await client.get('team/Api/Token', { refresh: true });
    assert.equal(gateway.clientCalls, 2);
    assert.equal(gateway.sessions, 1);
  } finally {
    done();
  }
});

test('getMany: values and errors in place; a single refused value throws', async () => {
  const { client, done } = await start();
  try {
    const [first, second] = await client.getMany([{ ref: 'team/Db/Main', field: 'UserName' }, { ref: 'team/Other' }]);
    assert.ok(first instanceof ServerlessValue);
    assert.equal(first.text(), 'demo-user');
    assert.ok(second instanceof ServerlessError);
    assert.equal(second.kind, 'denied');
    assert.equal(second.reason, 'approval_needed');
    await assert.rejects(client.get('team/Other'), (e) => e instanceof ServerlessError && e.reason === 'approval_needed');
  } finally {
    done();
  }
});

for (const [why, reason, setUp, stranger] of [
  ['a statement no trusted approver signed', 'group', () => undefined, true],
  ['a session signed for another certificate', 'tls', (g: FakeGateway) => (g.signOtherTls = true), false],
  ['a removed member', 'member', (g: FakeGateway) => (g.memberState = 'removed'), false],
] as const) {
  test(`refused by the client: ${why}`, async () => {
    const { client, gateway, done } = await start(stranger ? new Approver() : undefined);
    try {
      setUp(gateway);
      await assert.rejects(
        client.get('team/Api/Token'),
        (e) => e instanceof ServerlessError && e.kind === 'session' && e.reason === reason,
      );
      assert.equal(gateway.clientCalls, 0, 'no request after a refusal');
    } finally {
      done();
    }
  });
}

test('a session the gateway forgot is opened again', async () => {
  const { client, gateway, done } = await start();
  try {
    await client.get('team/Api/Token');
    gateway.tokens.clear();
    assert.equal((await client.get('team/Api/Token', { refresh: true })).text(), 'demo-api-token');
    assert.equal(gateway.sessions, 2);
  } finally {
    done();
  }
});

test('a gateway restarting: its refused port tried again, the values kept, the session opened again', async () => {
  const { client, gateway, done } = await start();
  try {
    assert.equal(client.retryWindowMs, 10_000);
    await client.get('team/Api/Token');
    const restarted = gateway.restart(400);
    // Sent while the port refuses: tried again until the gateway is back.
    const user = await client.get('team/Db/Main', { field: 'UserName' });
    await restarted;
    assert.equal(user.text(), 'demo-user');
    assert.equal((await client.get('team/Api/Token')).text(), 'demo-api-token');
    assert.equal(gateway.sessions, 2, 'the forgotten session opened again');
    assert.equal(gateway.clientCalls, 3, 'the kept value read from the cache');
  } finally {
    done();
  }
});

test('a gateway down longer than the window: transport; 0 never retries', async () => {
  for (const [windowMs, atLeast] of [[400, 350], [0, 0]] as const) {
    const { client, gateway, done } = await start(undefined, windowMs);
    try {
      await client.get('team/Api/Token');
      gateway.close();
      const started = Date.now();
      await assert.rejects(
        client.get('team/Api/Token', { refresh: true }),
        (e) => e instanceof ServerlessError && e.kind === 'transport',
      );
      const took = Date.now() - started;
      assert.ok(took >= atLeast && took < atLeast + 2000, `took ${took} ms`);
    } finally {
      done();
    }
  }
});

test('from the environment: the approvers as keys or as the bundle\'s entries', () => {
  const a = new Approver();
  for (const keys of [[a.json], [{ device: 'mbp', approverKey: a.json }]]) {
    const client = GatewayClient.fromEnvironment(
      environmentOf({
        TSM_GATEWAY: 'https://gateway.internal:8443',
        TSM_GATEWAY_GROUP: 'web-api',
        TSM_GROUP_APPROVERS: JSON.stringify(keys),
        TSM_GATEWAY_PROOF: 'kubernetes',
      }),
    );
    assert.equal(client.group, 'web-api');
    assert.equal(approverKeyId(client.approvers[0]!), a.keyId);
  }
  assert.throws(
    () => GatewayClient.fromEnvironment(environmentOf({ TSM_GATEWAY: 'http://gateway.internal', TSM_GATEWAY_GROUP: 'g', TSM_GROUP_APPROVERS: '[]' })),
    (e) => e instanceof ServerlessError,
  );
});
