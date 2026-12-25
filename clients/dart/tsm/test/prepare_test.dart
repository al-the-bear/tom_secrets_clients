// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm grants prepare` and the image form of `tsm release sign`
/// (protocol.md 6.31, 7.3): what each takes, checked before anything is
/// sent. The service's side runs in the service's signer_grants_test and
/// kubernetes_test.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

Future<({int code, String err})> tsm(List<String> args) async {
  final out = BytesBuilder();
  final err = StringBuffer();
  final code = await tsmMain(
    args,
    TsmIo(
      writeOut: out.add,
      err: err,
      readSecret: (_) async => null,
      readLine: () async => null,
      environment: const {'TSM_RUNTIME_DIR': '/nonexistent/tsm-run'},
      keychain: () async => null,
      executableDirectory: '/nonexistent',
      runCommand: (command, env) async => 0,
    ),
  );
  utf8.decode(out.takeBytes());
  return (code: code, err: '$err');
}

void main() {
  test(
    'grants prepare names a grant or program and a hash or a build',
    () async {
      for (final args in [
        ['grants', 'prepare', '--hash', 'a' * 64],
        ['grants', 'prepare', '--grant', 'g-1'],
        ['grants', 'prepare', '--grant', 'g-1', '--hash', 'x', '--file', 'b'],
      ]) {
        final r = await tsm(args);
        expect(r.code, TsmExit.usage, reason: args.join(' '));
        expect(r.err, contains('grants prepare takes'));
      }
    },
  );

  test(
    'release sign: an image release names its repository and digests',
    () async {
      final r = await tsm([
        'release', 'sign', '--key', 'k.json', '--version', '1', //
        '--digest', 'sha256:${'a1' * 32}',
      ]);
      expect(r.code, TsmExit.usage);
      expect(r.err, contains('image repository'));
      final bad = await tsm([
        'release', 'sign', '--key', 'k.json', '--version', '1', //
        '--digest', 'sha256:short', '--program', 'registry.example/web-api',
      ]);
      expect(bad.code, TsmExit.usage);
      final both = await tsm([
        'release', 'sign', '--key', 'k.json', '--version', '1', //
        '--file', 'b', '--digest', 'sha256:${'a1' * 32}',
      ]);
      expect(both.code, TsmExit.usage);
    },
  );
}
