// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm fingerprint` against the service in this process
/// (protocol.md 5.12): the fingerprints of values in a context with their
/// versions, never a value; a copy compared from standard input or a file,
/// `same` exit 0, `different` exit 1; usage errors before anything is
/// sent. Demo data only.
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

void main() {
  late Demo demo;

  setUp(() async {
    demo = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
  });

  test('fingerprints with their versions, never a value', () async {
    final r = await demo.tsm([
      'fingerprint',
      'team/Api/Token',
      '--context',
      'deploy:shop/prod',
    ]);
    expect(r.code, 0, reason: '$r');
    expect(
      r.text.trim(),
      matches(RegExp(r'^team/Api/Token  tsmfp1:[0-9a-f]{64}  \S+$')),
    );
    expect(r.text, isNot(contains('demo-api-token')));
    final json = await demo.tsm([
      'fingerprint',
      'team/Api/Token',
      '--context',
      'deploy:shop/prod',
      '--json',
    ]);
    final f = ((jsonDecode(json.text) as Map)['fingerprints'] as List).single
        as Map;
    expect(r.text, contains(f['fingerprint'] as String));
    expect((f['version'] as Map)['revision'], isNotEmpty);
  });

  test('a copy from standard input or a file: same exit 0, different '
      'exit 1', () async {
    Future<TsmRun> fromStdin(String copy) => demo.tsm([
      'fingerprint',
      'team/Api/Token',
      '--context',
      'deploy:shop/prod',
      '--compare-stdin',
    ], stdinLines: [copy]);
    var r = await fromStdin('demo-api-token');
    expect((r.code, r.text.trim()), (0, 'same'), reason: '$r');
    r = await fromStdin('changed on the platform');
    expect((r.code, r.text.trim()), (TsmExit.empty, 'different'));
    final file = File('${demo.dir}/copy')..writeAsStringSync('demo-api-token');
    r = await demo.tsm([
      'fingerprint',
      'team/Api/Token',
      '--context',
      'deploy:shop/prod',
      '--compare-file',
      file.path,
    ]);
    expect((r.code, r.text.trim()), (0, 'same'), reason: '$r');
  });

  test('usage: no context, no reference, a comparison of two', () async {
    for (final args in [
      ['fingerprint', 'team/Api/Token'],
      ['fingerprint', '--context', 'c'],
      ['fingerprint', 'a/b', 'c/d', '--context', 'c', '--compare-stdin'],
    ]) {
      expect((await demo.tsm(args)).code, TsmExit.usage, reason: '$args');
    }
  });
}
