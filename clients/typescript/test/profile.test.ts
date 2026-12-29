// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// [D] Environment profiles (protocol.md 5.9): the profile.plan frame vector
// read as a plan, never a value; a loaded profile's environment, refusing a
// variable without its value. Demo data only.

import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { LoadedProfile, SecretValue, SecretsError, planFromMessage, type EnvPlan } from '../src/index';

type Json = Record<string, unknown>;

function frame(op: string): Json {
  const path = join(__dirname, '..', '..', '..', '..', 'protocol', 'vectors', 'frames.json');
  const frames = (JSON.parse(readFileSync(path, 'utf8')) as Json)['frames'] as Json[];
  const found = frames.find((f) => (f['json'] as Json | undefined)?.['op'] === op);
  assert.ok(found, `no frame ${op}`);
  return found['json'] as Json;
}

const value = (text: string): SecretValue =>
  SecretValue.fromMessage('fleet/Db', {
    op: 'value',
    value: text,
    encoding: 'utf8',
    entry: { store: 'fleet', uuid: '0123456789abcdef0123456789abcdef', source: 'github', fetchedAt: '2026-11-10T12:00:00Z' },
    bound: {},
    version: { modified: '2026-11-01T08:30:00Z', revision: 'r1' },
  });

test('the profile.plan frame reads as a plan', () => {
  const plan = planFromMessage(frame('profile.plan'));
  assert.equal(plan.profile, 'fleet/Profiles/Web');
  assert.deepEqual(plan.dimensions, { env: 'prod' });
  assert.equal(plan.description, 'the demo web shop');
  assert.equal(plan.variables.length, 1);
  assert.equal(plan.variables[0]!.name, 'DB_PASSWORD');
  assert.equal(plan.variables[0]!.delivery, 'pipe');
  assert.deepEqual(plan.variables[0]!.bound, { env: 'prod' });
  assert.equal(plan.digest, '0'.repeat(64));
});

test('a loaded profile gives its env variables as an environment', () => {
  const plan: EnvPlan = {
    profile: 'p',
    dimensions: {},
    description: '',
    digest: 'd',
    variables: [
      { name: 'A', reference: 'a', delivery: 'env', profile: 'p', bound: {} },
      { name: 'B', reference: 'b', delivery: 'file', profile: 'p', bound: {} },
    ],
  };
  const loaded = new LoadedProfile(plan, [{ value: value('one') }, { value: value('two') }]);
  assert.deepEqual(loaded.environment(), { A: 'one' });
  assert.equal(loaded.firstError, undefined);
  loaded.dispose();
  const failed = new LoadedProfile(plan, [{ error: new SecretsError('denied', 'no') }, { value: value('two') }]);
  assert.equal(failed.firstError?.kind, 'denied');
  assert.throws(() => failed.environment(), SecretsError);
});
