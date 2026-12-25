// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The package against protocol/vectors/serverless.json (written by
// tool/vectors_dart from the Dart implementation, which tom_secrets_provider's
// tests check against the Dart code): the composite signature, the member
// statement, ten gateway sessions accepted or refused, an aws-sts proof
// byte for byte, a bundle of each KMS against fake KMS servers; and the
// refused bundle headers of workloads.json.

import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  approverKeyId,
  awsIdentityProof,
  binding,
  checkSession,
  environmentOf,
  kmsUnwrapper,
  parseApproverKeys,
  readBundleHeader,
  ServerlessError,
  signedByApprover,
  signedBytes,
  TomSecretsBundle,
  verifyComposite,
} from '../src/index.js';

type Json = Record<string, unknown>;

// Compiled to build/test/: the package root is two levels up.
const here = dirname(fileURLToPath(import.meta.url));
const vectorsDir = join(here, '..', '..', '..', '..', '..', 'protocol', 'vectors');
const load = (name: string): Json => JSON.parse(readFileSync(join(vectorsDir, name), 'utf8')) as Json;
const v = load('serverless.json');
const b64 = (s: unknown): Buffer => Buffer.from(s as string, 'base64');

function isKind(kind: string, reason?: string): (e: unknown) => boolean {
  return (e) => e instanceof ServerlessError && e.kind === kind && (reason === undefined || e.reason === reason);
}

describe('signatures', () => {
  test('the composite signature verifies; the changed ones do not', () => {
    const c = v['composite'] as Json;
    const pk = b64(c['publicKey']);
    const msg = Buffer.from(c['messageHex'] as string, 'hex');
    const ctx = Buffer.from(c['context'] as string);
    assert.ok(verifyComposite(pk, msg, b64(c['signature']), ctx));
    for (const r of c['refused'] as Json[]) {
      assert.equal(verifyComposite(pk, msg, b64(r['signature']), ctx), false, r['name'] as string);
    }
    assert.equal(verifyComposite(pk, msg.subarray(1), b64(c['signature']), ctx), false);
  });

  test('the approver key id, the statement\'s signed bytes and its signatures', () => {
    const [approver] = parseApproverKeys([v['approver']]);
    assert.equal(approverKeyId(approver!), (v['approver'] as Json)['keyId']);
    const g = v['groupMembers'] as Json;
    const statement = g['statement'] as Json;
    const fields = ['group', 'version', 'members', 'approvers', 'written', 'writer'];
    assert.equal(signedBytes(g['label'] as string, fields, statement).toString('hex'), g['signedBytesHex']);
    assert.ok(signedByApprover(g['label'] as string, fields, statement, [approver!]));
    const [stranger] = parseApproverKeys([v['stranger']]);
    assert.equal(signedByApprover(g['label'] as string, fields, statement, [stranger!]), false);
    // The {device, approverKey} form reads the same key.
    const [wrapped] = parseApproverKeys(JSON.stringify([{ device: 'mbp', approverKey: v['approver'] }]));
    assert.equal(approverKeyId(wrapped!), approverKeyId(approver!));
    assert.throws(() => parseApproverKeys('[]'), isKind('malformed'));
  });
});

describe('gateway sessions', () => {
  const g = v['gateway'] as Json;
  const nonce = b64(g['nonce']);
  const approvers = parseApproverKeys([v['approver']]);
  const now = new Date(g['now'] as string);
  test('the binding', () => {
    assert.equal(binding(g['group'] as string, nonce), g['binding']);
  });
  for (const c of g['sessions'] as Json[]) {
    test(`${c['name'] as string}: ${c['outcome'] as string}`, () => {
      const check = () => checkSession(c['answer'] as Json, nonce, g['group'] as string, approvers, g['tls'] as string, now);
      if (c['outcome'] === 'ok') {
        const s = check();
        assert.equal(s.member, 'web-api-gw1');
        assert.ok(s.subject.length > 0);
      } else {
        assert.throws(check, isKind('session', c['outcome'] as string));
      }
    });
  }
});

test('the aws-sts proof is what tom_core\'s SigV4 signer writes', () => {
  const a = v['awsProof'] as Json;
  const proof = awsIdentityProof(
    {
      accessKeyId: a['accessKeyId'] as string,
      secretAccessKey: a['secretAccessKey'] as string,
      sessionToken: a['sessionToken'] as string,
    },
    a['serverId'] as string,
    a['region'] as string,
    new Date(a['now'] as string),
    a['nonce'] as string,
  );
  const got = JSON.parse(Buffer.from(proof, 'base64url').toString('utf8')) as Json;
  assert.deepEqual(got['headers'], a['headers']);
  assert.equal(got['url'], a['url']);
  assert.equal(got['body'], a['body']);
  assert.equal(got['method'], 'POST');
  // A fresh proof carries a fresh nonce.
  const creds = { accessKeyId: 'A', secretAccessKey: 'S' };
  const at = new Date();
  assert.notEqual(awsIdentityProof(creds, 'x', 'us-east-1', at), awsIdentityProof(creds, 'x', 'us-east-1', at));
});

/** A fake cloud answering the KMS of one bundle vector, only for `allowed`. */
function fakeKms(vector: Json): Promise<{ url: string; state: { allowed: string; bindings: string[] }; close: () => void }> {
  const state = { allowed: 'function-role', bindings: [] as string[] };
  const fake = vector['fake'] as Json;
  const binding0 = vector['binding'] as string;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? (JSON.parse(Buffer.concat(chunks).toString()) as Json) : {};
      const auth = req.headers['authorization'] ?? '';
      const path = new URL(req.url!, 'http://x').pathname;
      const deny = (status: number) => {
        res.statusCode = status;
        res.end('{"error":"denied"}');
      };
      if (path.startsWith('/computeMetadata/')) return res.end('{"access_token":"function-role","expires_in":3600}');
      if (path === '/identity') return res.end('{"access_token":"function-role","expires_in":"3600"}');
      if (vector['provider'] === 'aws') {
        if (!auth.includes(`Credential=${state.allowed}/`) || req.headers['x-amz-target'] !== 'TrentService.Decrypt') {
          return deny(400);
        }
        const ctx = (body['EncryptionContext'] as Json)['tom-data-key'] as string;
        state.bindings.push(ctx);
        return ctx === binding0 ? res.end(JSON.stringify({ Plaintext: fake['dataKey'] })) : deny(400);
      }
      if (vector['provider'] === 'gcp') {
        if (auth !== `Bearer ${state.allowed}` || !path.endsWith(':decrypt')) return deny(403);
        const aad = Buffer.from(body['additionalAuthenticatedData'] as string, 'base64').toString();
        state.bindings.push(aad);
        return aad === binding0 ? res.end(JSON.stringify({ plaintext: fake['dataKey'] })) : deny(400);
      }
      const q = new URL(req.url!, 'http://x').searchParams;
      if (
        auth !== `Bearer ${state.allowed}` ||
        path !== `/keys/tsm-bundle/${fake['version'] as string}/unwrapkey` ||
        body['value'] !== fake['vaultValue'] ||
        q.get('api-version') !== '7.4'
      ) {
        return deny(403);
      }
      state.bindings.push(binding0);
      return res.end(JSON.stringify({ kid: 'k', value: fake['frame'] }));
    });
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      resolve({ url, state, close: () => server.close() });
    }),
  );
}

describe('bundles', () => {
  for (const vector of v['bundles'] as Json[]) {
    test(`${vector['provider'] as string}: opened with one unwrap; missing, changed, expired, another identity`, async () => {
      const kms = await fakeKms(vector);
      try {
        const env = environmentOf({
          AWS_ACCESS_KEY_ID: 'function-role',
          AWS_SECRET_ACCESS_KEY: 'demo-secret',
          AWS_SESSION_TOKEN: 'demo-session',
          GCE_METADATA_HOST: kms.url.replace('http://', ''),
          IDENTITY_ENDPOINT: `${kms.url}/identity`,
          IDENTITY_HEADER: 'demo-header',
        });
        const unwrapper = kmsUnwrapper({ env, awsEndpoint: `${kms.url}/`, gcpEndpoint: `${kms.url}/`, azureEndpoint: kms.url });
        const now = new Date(vector['now'] as string);
        const data = b64(vector['bundle']);
        const bundle = await TomSecretsBundle.open(data, { unwrapper, now });
        assert.deepEqual(kms.state.bindings, [vector['binding']]);
        assert.equal(bundle.subject, vector['subject']);
        for (const want of vector['values'] as Json[]) {
          const got = bundle.value(want['ref'] as string);
          assert.equal(got.version, want['version']);
          if (want['encoding'] === 'base64') {
            assert.equal(got.isText, false);
            assert.equal(got.bytes().toString('base64'), want['value']);
          } else {
            assert.equal(got.text(), want['value']);
          }
          assert.ok(!String(got).includes(got.text()));
          assert.ok(!JSON.stringify({ got }).includes(got.text()));
        }
        assert.deepEqual(bundle.refs, (vector['values'] as Json[]).map((x) => x['ref']));
        assert.throws(() => bundle.value('team/Other'), isKind('missing'));
        await assert.rejects(TomSecretsBundle.open(b64(vector['changed']), { unwrapper, now }), isKind('sealed'));
        await assert.rejects(
          TomSecretsBundle.open(data, { unwrapper, now: new Date(vector['afterExpiry'] as string) }),
          isKind('expired'),
        );
        kms.state.allowed = 'another-role';
        await assert.rejects(TomSecretsBundle.open(data, { unwrapper, now }), isKind('kms'));
      } finally {
        kms.close();
      }
    });
  }

  test('the header of workloads.json is read; its refused headers are refused', () => {
    const w = load('workloads.json');
    const bundle = w['bundle'] as Json;
    const header = readBundleHeader(Buffer.concat([Buffer.from(bundle['headerHex'] as string, 'hex'), Buffer.alloc(32)]));
    const parsed = (bundle['parsed'] as Json)['header'] as Json;
    assert.equal(header.dataKeyId, `tsm-bundle:${parsed['id'] as string}`);
    assert.equal(header.provider, (parsed['kms'] as Json)['provider']);
    for (const r of w['refusedHeaders'] as Json[]) {
      const bytes = Buffer.from(r['hex'] as string, 'hex');
      if (!bytes.toString('latin1').includes('tsm-bundle')) continue; // sealed state (6.31)
      assert.throws(() => readBundleHeader(bytes), isKind('format'), r['why'] as string);
    }
  });
});
