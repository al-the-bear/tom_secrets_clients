// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `--purpose` and the release key kept in a vault, against the
/// service in this process (protocol.md 5.2, 6.31, decision 104;
/// tom_deploy's `dptsm3`):
///
/// - `tsm get`, `tsm run` and `tsm env` send their `--purpose` with the
///   request (the test's policy records what it decided on);
/// - `tsm generate --kind release-key` makes the workspace's release key
///   inside the vault and writes its public half; `tsm release keys add
///   --all-hosts` registers it for every host; `tsm release sign
///   --key-ref` signs a build with the key read from the vault (audited
///   with the purpose `tsm release sign <version>`) through the service
///   executable's helper mode (a Dart stand-in answering as the executable
///   does); `tsm release publish --all-hosts` writes the statement to
///   `releases/_all/`, where this host takes it.
///
/// Demo data only.
@TestOn('vm && !windows')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

import 'support/demo.dart';

/// Allows everything (as [AllowAll]) and records the purpose of each value
/// request.
final class _Recording
    implements
        TomSecretsAccessPolicy,
        TomSecretsGenerationPolicy,
        TomSecretsEntryRequestPolicy {
  _Recording();

  static const _allow = AllowAll();

  final List<(List<String>, String?)> asked = [];

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) {
    asked.add(([for (final i in batch.items) i.reference], batch.purpose));
    return _allow.check(batch);
  }

  @override
  Future<TomSecretsAccess> decideGeneration(
    TomSecretsAccessBatch batch,
    TomSecretsGenerationAsk ask,
  ) => _allow.decideGeneration(batch, ask);

  @override
  Future<TomSecretsAccess> decideEntryRequest(
    TomSecretsAccessBatch batch, {
    required String reference,
    required String store,
  }) => _allow.decideEntryRequest(batch, reference: reference, store: store);
}

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomInMemorySecretStore keychain;
  late _Recording policy;

  late Uint8List adminKey;

  /// Starts the service in this process with [policy] (null: the real
  /// approvals) and unlocks it through tsm.
  Future<void> start(TomSecretsAccessPolicy? policy) async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
    adminKey = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: adminKey, policy: policy);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(adminKey),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
  }

  test('get, run and env send --purpose with the request', () async {
    policy = _Recording();
    await start(policy);
    final got = await demo.tsm([
      'get',
      'team/Api/Token',
      '--purpose',
      'deploy shop to integration (release 1.2.0)',
    ]);
    expect(got.code, 0, reason: '$got');
    expect(policy.asked.last.$1, ['team/Api/Token']);
    expect(policy.asked.last.$2, 'deploy shop to integration (release 1.2.0)');
    final ran = await demo.tsm([
      'run',
      '--map',
      'TOKEN=team/Api/Token',
      '--purpose',
      'publish shop 1.2.0',
      '--',
      'true',
    ], run: (cmd, env) async => env['TOKEN'] == 'demo-api-token' ? 0 : 9);
    expect(ran.code, 0, reason: '$ran');
    expect(policy.asked.last.$2, 'publish shop 1.2.0');
    final bad = await demo.tsm([
      'get',
      'team/Api/Token',
      '--purpose',
      'x' * 513,
    ]);
    expect(bad.code, TsmExit.of('malformed'), reason: '$bad');
  });

  test('a release key made in the vault signs a build published for every '
      'host', () async {
    // The real approvals: the release keys live in the primary's trust.
    await start(null);
    final admin = await TomSecretsAdminClient.connect(demo.runtime, adminKey);
    addTearDown(admin.close);
    await admin.request('subscribe');
    // tsm runs in this process: this process is the program the grants name.
    final me = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': me.kind == 'script'
            ? 'script ${me.interpreter} ${me.script}'
            : 'exe ${me.exe}',
        'pin': 'off',
        'secret': 'store team',
        'decision': 'allow',
      },
    });
    // A generation is confirmed by an approver, once.
    final confirm = admin.events.firstWhere(
      (e) => e['op'] == 'approval_needed' && e['generate'] != null,
    );
    unawaited(
      confirm.then(
        (e) => admin.request('approve', {
          'approvalId': e['approvalId'],
          'decision': 'once',
          'secret': 'ref',
        }),
      ),
    );
    final dir = Directory('${demo.dir}/pipeline')..createSync();
    final public = '${dir.path}/release-key.pub.json';
    final made = await demo.tsm([
      'generate',
      'team/Release/Workspace tools',
      '--kind',
      'release-key',
      '--purpose',
      'sign the workspace tools',
      '--public-out',
      public,
    ]);
    expect(made.code, 0, reason: '$made');
    final half = (jsonDecode(File(public).readAsStringSync()) as Map)
        .cast<String, Object?>();
    expect(half.keys, containsAll(['keyId', 'key']));

    const pattern = '**/tom_binaries/tom/*/deploykit/deploykit';
    final added = await demo.tsm([
      'release',
      'keys',
      'add',
      '--all-hosts',
      '--public',
      public,
      '--program',
      pattern,
    ], keychain: keychain);
    expect(added.code, 0, reason: '$added');

    // The service executable's helper mode: a stand-in that answers as it.
    final helper = File('${dir.path}/tom-secrets-service')
      ..writeAsStringSync(
        '#!/bin/sh\nexec "${Platform.resolvedExecutable}" run '
        '"${File('test/support/identity_helper.dart').absolute.path}" "\$@"\n',
      );
    Process.runSync('chmod', ['755', helper.path]);
    demo.environmentOverrides = {'TSM_SERVICE': helper.path};
    final build = File('${dir.path}/deploykit')
      ..writeAsStringSync('deploykit build 2');
    final statementFile = '${dir.path}/deploykit-1.0.1.json';
    final signed = await demo.tsm([
      'release',
      'sign',
      '--key-ref',
      'team/Release/Workspace tools',
      '--file',
      build.path,
      '--program',
      pattern,
      '--version',
      '1.0.1',
      '--out',
      statementFile,
    ]);
    expect(signed.code, 0, reason: '$signed');
    final records =
        ((await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List)
            .cast<Map>();
    final read = records.lastWhere(
      (r) => (r['refs'] as List).contains('team/Release/Workspace tools'),
    );
    expect(read['outcome'], 'allowed');
    expect(read['purpose'], 'tsm release sign 1.0.1');
    final statement = (jsonDecode(
      File(statementFile).readAsStringSync(),
    ) as Map).cast<String, Object?>();
    expect(statement['program'], pattern);
    expect(statement['releaseKey'], half['keyId']);

    final published = await demo.tsm([
      'release',
      'publish',
      '--all-hosts',
      statementFile,
    ], keychain: keychain);
    expect(published.code, 0, reason: '$published');
    expect(published.text, contains('releases/_all/'));
    expect(service.releases.map((r) => r.program), [pattern]);

    // Both ways of naming the key at once are a usage error.
    final both = await demo.tsm([
      'release',
      'sign',
      '--key',
      'k.json',
      '--key-ref',
      'team/Release/Workspace tools',
      '--file',
      build.path,
      '--version',
      '1',
    ]);
    expect(both.code, TsmExit.usage);
  });
}
