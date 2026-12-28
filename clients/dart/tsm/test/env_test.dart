// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm env` against the service in this process (protocol.md 5.9):
/// a profile kept in a vault run with its dimensions (short form, `--dim`,
/// `tsm run --profile`, `--env-file env://…`), every value in one request
/// (one approval), each delivered as the profile says, the command started
/// only when all were answered and its exit code tsm's; `--check` lists the
/// plan without a value and fails where the run would. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

import 'support/demo.dart';

/// Allows every value and counts the batches decided (one prompt each).
final class _Counting implements TomSecretsAccessPolicy {
  int batches = 0;

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async {
    batches++;
    return [for (final _ in batch.items) const TomSecretsAccessAllowed()];
  }
}

Map<String, String> _profile(Map<String, Object?> definition) => {
  'tsm.type': 'env-profile',
  'tsm.profile': jsonEncode(definition),
};

void main() {
  late Demo demo;
  late TomInMemorySecretStore keychain;
  late _Counting policy;

  setUp(() async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
    policy = _Counting();
    await demo.addEntry('team', 'Db', 'Main', const {}, password: 'dev-db');
    await demo.addEntry(
      'team',
      'Profiles',
      'Web',
      _profile({
        'description': 'the demo web shop',
        'dimensions': {
          'env': {
            'required': true,
            'values': ['dev', 'prod'],
          },
        },
        'variables': [
          {'name': 'API_TOKEN', 'reference': 'team/Api/Token'},
          {'name': 'DB_FILE', 'reference': 'team/Db/Main', 'delivery': 'file'},
          if (!Platform.isWindows)
            {
              'name': 'DB_PIPE',
              'reference': 'team/Db/Main',
              'delivery': 'pipe',
            },
        ],
      }),
    );
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key, policy: policy);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
  });

  test('tsmProfileSpec reads the short form; --dim wins', () {
    void spec(
      String text,
      List<String> dims,
      String ref,
      Map<String, String> v,
    ) {
      final (profile, values) = tsmProfileSpec(text, dims);
      expect(profile, ref, reason: text);
      expect(values, v, reason: text);
    }

    spec('team/Profiles/Web', const [], 'team/Profiles/Web', const {});
    spec(
      'team/Profiles/Web@env=prod,region=eu',
      const [],
      'team/Profiles/Web',
      const {'env': 'prod', 'region': 'eu'},
    );
    spec(
      'team/Profiles/Web@env=dev',
      const ['env=prod'],
      'team/Profiles/Web',
      const {'env': 'prod'},
    );
    // An '@' that is no dimension list belongs to the reference.
    spec('team/@env:prod/Web', const [], 'team/@env:prod/Web', const {});
  });

  test('tsm env runs the command with every variable, one request, each '
      'delivered as the profile says; its exit code is tsm\'s', () async {
    Map<String, String>? environment;
    final read = <String, String>{};
    final r = await demo.tsm(
      ['env', 'team/Profiles/Web@env=dev', '--', 'serve', '--port', '1'],
      run: (cmd, env) async {
        expect(cmd, ['/demo/bin/serve', '--port', '1']);
        environment = env;
        read['DB_FILE'] = await File(env['DB_FILE']!).readAsString();
        if (env['DB_PIPE'] case final pipe?) {
          read['DB_PIPE'] = await File(pipe).readAsString();
        }
        return 42;
      },
    );
    expect(r.code, 42, reason: '$r');
    expect(environment!['API_TOKEN'], 'demo-api-token');
    expect(read['DB_FILE'], 'dev-db');
    if (!Platform.isWindows) expect(read['DB_PIPE'], 'dev-db');
    expect(policy.batches, 1, reason: 'one request, one approval');
    // The file is gone when the command ended.
    expect(File(environment!['DB_FILE']!).existsSync(), isFalse);
  });

  test('tsm run --profile and --env-file env:// are tsm env', () async {
    for (final args in [
      ['run', '--profile', 'team/Profiles/Web@env=dev', '--', 'x'],
      ['run', '--env-file', 'env://team/Profiles/Web?env=dev', '--', 'x'],
    ]) {
      Map<String, String>? environment;
      final r = await demo.tsm(
        args,
        run: (_, env) async {
          environment = env;
          return 0;
        },
      );
      expect(r.code, 0, reason: '$args $r');
      expect(environment!['API_TOKEN'], 'demo-api-token', reason: '$args');
    }
    final mixed = await demo.tsm([
      'run',
      '--profile',
      'team/Profiles/Web@env=dev',
      '--map',
      'A=team/Api/Token',
      '--',
      'x',
    ]);
    expect(mixed.code, TsmExit.usage);
  });

  test('a required dimension missing, or a value not allowed, starts '
      'nothing', () async {
    var started = false;
    for (final spec in ['team/Profiles/Web', 'team/Profiles/Web@env=qa']) {
      final r = await demo.tsm(
        ['env', spec, '--', 'x'],
        run: (_, _) async {
          started = true;
          return 0;
        },
      );
      expect(r.code, isNot(0), reason: spec);
    }
    expect(started, isFalse);
    expect(policy.batches, 0);
  });

  test('--check lists the plan, never a value; --json as JSON', () async {
    var r = await demo.tsm([
      'env',
      'team/Profiles/Web',
      '--dim',
      'env=dev',
      '--check',
    ]);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('API_TOKEN  env  team/Api/Token'));
    expect(r.text, contains('DB_FILE  file  team/Db/Main'));
    expect(r.text, isNot(contains('demo-api-token')));
    expect(r.text, isNot(contains('dev-db')));
    r = await demo.tsm([
      'env',
      'team/Profiles/Web@env=dev',
      '--check',
      '--json',
    ]);
    final json = jsonDecode(r.text) as Map;
    expect(json['dimensions'], {'env': 'dev'});
    expect((json['variables'] as List).first['delivery'], 'env');
    expect(json['digest'], matches(RegExp(r'^[0-9a-f]{64}$')));
    expect(policy.batches, 0, reason: 'no value read');
    r = await demo.tsm(['env', 'team/Profiles/Nothing@env=dev', '--check']);
    expect(r.code, isNot(0));
  });
}
