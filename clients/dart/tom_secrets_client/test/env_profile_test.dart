// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Environment profiles in the client (protocol.md 5.9): the plan
/// read from `profile.plan` (the frame vector's), the `profile` member a
/// `getMany` sends, and a loaded profile's environment. Demo data only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

Map<String, Object?> _frame(String op) {
  final frames =
      jsonDecode(
            File('../../../protocol/vectors/frames.json').readAsStringSync(),
          )
          as Map<String, Object?>;
  for (final f in (frames['frames']! as List).cast<Map<String, Object?>>()) {
    if ((f['json'] as Map?)?['op'] == op) {
      return (f['json']! as Map).cast();
    }
  }
  throw StateError('no frame $op');
}

Map<String, Object?> _value(String text) => {
  'op': 'value',
  'value': text,
  'encoding': 'utf8',
  'entry': {
    'store': 'fleet',
    'uuid': '00000000-0000-4000-8000-000000000001',
    'source': 'local',
    'fetchedAt': '2026-12-29T00:00:00Z',
  },
  'bound': <String, String>{},
  'version': {'modified': '2026-12-29T00:00:00Z', 'revision': '1'},
};

void main() {
  test('the plan reads profile.plan and names itself in a getMany', () {
    final plan = TomSecretsEnvPlan.fromJson(_frame('profile.plan'));
    expect(plan.profile, 'fleet/Profiles/Web');
    expect(plan.dimensions, {'env': 'prod'});
    expect(plan.description, 'the demo web shop');
    expect(plan.variables.single.name, 'DB_PASSWORD');
    expect(plan.variables.single.delivery, TomSecretsEnvDelivery.pipe);
    expect(plan.variables.single.bound, {'env': 'prod'});
    expect(plan.request, {
      'ref': 'fleet/Profiles/Web',
      'dims': {'env': 'prod'},
      'digest': '0' * 64,
    });
  });

  test('a loaded profile gives the env variables as an environment, '
      'and refuses one without its value', () {
    const plan = TomSecretsEnvPlan(
      profile: 'p',
      dimensions: {},
      description: '',
      digest: 'd',
      variables: [
        TomSecretsEnvVariable(
          name: 'A',
          reference: 'a',
          delivery: TomSecretsEnvDelivery.env,
          profile: 'p',
        ),
        TomSecretsEnvVariable(
          name: 'B',
          reference: 'b',
          delivery: TomSecretsEnvDelivery.file,
          profile: 'p',
        ),
      ],
    );
    final loaded = TomSecretsLoadedProfile(plan, [
      TomSecretResult.value(TomSecretValue.fromMessage('a', _value('one'))),
      TomSecretResult.value(TomSecretValue.fromMessage('b', _value('two'))),
    ]);
    expect(loaded.environment, {'A': 'one'});
    expect(loaded.firstError, isNull);
    loaded.dispose();
    final failed = TomSecretsLoadedProfile(plan, [
      TomSecretResult.error(
        TomSecretsClientException(TomSecretsErrorKind.denied, 'no'),
      ),
      TomSecretResult.value(TomSecretValue.fromMessage('b', _value('two'))),
    ]);
    expect(failed.firstError, isNotNull);
    expect(() => failed.environment, throwsStateError);
  });
}
