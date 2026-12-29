// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// tsm run from its source (`dart run bin/tsm.dart`) has no folder of its
/// own: the Dart SDK's `bin/`, where the VM is, is neither looked in nor
/// written to. A `tsm` once written through a link onto the SDK's `dartvm`
/// stopped every Dart process on the machine (tsm_d23). Demo data only.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart'
    show tsmExecutableDirectoryOf;

import 'support/sdk_guard.dart';

void main() {
  test('the folder beside tsm: its executable\'s, none for the Dart VM', () {
    expect(tsmExecutableDirectoryOf('/opt/tsm/bin/tsm'), '/opt/tsm/bin');
    expect(
      tsmExecutableDirectoryOf('/usr/local/bin/git-credential-tsm'),
      '/usr/local/bin',
    );
    expect(
      tsmExecutableDirectoryOf(r'C:\Program Files\TomSecrets\tsm\bin\tsm.exe'),
      r'C:\Program Files\TomSecrets\tsm\bin',
    );
    for (final vm in [
      '/sdk/dart-sdk/bin/dart',
      '/sdk/dart-sdk/bin/dartvm',
      '/sdk/dart-sdk/bin/dartaotruntime',
      r'C:\sdk\dart-sdk\bin\dart.exe',
      r'C:\sdk\dart-sdk\bin\DartVM.EXE',
    ]) {
      expect(tsmExecutableDirectoryOf(vm), isNull, reason: vm);
    }
    // This test runs on the VM: tsm in it has no folder of its own.
    expect(tsmExecutableDirectoryOf(Platform.resolvedExecutable), isNull);
  });

  group(
    'under dart run',
    () {
      late Directory home;
      late Map<String, TsmSdkEntry> before;
      late String? signature;
      final sdk = tsmDartSdk();
      final dart =
          '${sdk.path}${Platform.pathSeparator}bin'
          '${Platform.pathSeparator}dart${Platform.isWindows ? '.exe' : ''}';

      setUpAll(() async {
        home = Directory.systemTemp.createTempSync('tsm_from_source');
        before = tsmSdkBinSnapshot();
        signature = await tsmVmSignature();
      });

      tearDownAll(() => home.deleteSync(recursive: true));

      /// `dart run bin/tsm.dart [args]` in a demo home: nothing of this
      /// machine's own (HOME, the runtime, data and config folders).
      Future<ProcessResult> tsm(List<String> args) => Process.run(
        dart,
        ['run', 'bin/tsm.dart', ...args],
        environment: {
          'HOME': home.path,
          'USERPROFILE': home.path,
          'TSM_RUNTIME_DIR': '${home.path}/run',
          'TSM_DATA_DIR': '${home.path}/data',
          'TSM_CONFIG_DIR': '${home.path}/config',
          'XDG_CONFIG_HOME': '${home.path}/.config',
          'PATH': '${sdk.path}/bin:/usr/bin:/bin',
        },
        includeParentEnvironment: false,
      );

      test('the helpers\' links are refused, not made beside the VM', () async {
        for (final args in [
          ['integrations', 'install', 'git'],
          ['integrations', 'install', 'docker', '--every-registry'],
        ]) {
          final r = await tsm(args);
          expect(r.exitCode, isNot(0), reason: '$args: ${r.stderr}');
          expect(
            '${r.stderr}',
            contains('tsm runs from its source (dart run)'),
            reason: '$args',
          );
        }
        // Nothing was written in the demo home either: the link comes first.
        expect(File('${home.path}/.gitconfig').existsSync(), isFalse);
        expect(File('${home.path}/.docker/config.json').existsSync(), isFalse);
      });

      test('no service is looked for beside the VM', () async {
        // A bootstrap is there (start reads it first); never a service.
        final bootstrap = File('${home.path}/bootstrap.yaml')
          ..writeAsStringSync('# demo\n');
        for (final args in [
          ['start', '--bootstrap', bootstrap.path],
          ['install', '--plan'],
        ]) {
          final r = await tsm(args);
          expect(r.exitCode, isNot(0), reason: '$args');
          expect(
            '${r.stderr}',
            contains('tsm runs from its source'),
            reason: '$args: ${r.stderr}',
          );
          expect('${r.stderr}', isNot(contains('${sdk.path}/bin')));
        }
      });

      test('the SDK\'s bin/ is as it was, its VM still signed', () async {
        // After the other tests of this group (they run in order).
        expect(tsmSdkBinSnapshot(), before);
        for (final name in [
          'tsm',
          'git-credential-tsm',
          'docker-credential-tsm',
          'office-credential-tsm',
          'tom_secrets_service',
        ]) {
          expect(
            FileSystemEntity.typeSync(
              '${sdk.path}/bin/$name',
              followLinks: false,
            ),
            FileSystemEntityType.notFound,
            reason: name,
          );
        }
        expect(await tsmVmSignature(), signature);
        if (Platform.isMacOS) expect(signature, startsWith('verify 0, '));
      });
    },
    testOn: '!windows',
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
