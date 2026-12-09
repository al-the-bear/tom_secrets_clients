// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// `tsm run --file` leaves nothing behind (tsm_vuln6): a hung-up terminal
// is passed on to the command (tsm outlives it and removes its files), and
// the private directories of a tsm killed outright are removed by the next
// `tsm run`. Demo bytes only.

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

void main() {
  test('SIGHUP is passed on to the command, with SIGINT and SIGTERM', () {
    if (Platform.isWindows) {
      expect(tsmRunForwardedSignals, [ProcessSignal.sigint]);
    } else {
      expect(
        tsmRunForwardedSignals,
        containsAll([
          ProcessSignal.sigint,
          ProcessSignal.sigterm,
          ProcessSignal.sighup,
        ]),
      );
    }
  });

  test('on Linux the private directories are in memory (/dev/shm)', () {
    if (Platform.isLinux && Directory('/dev/shm').existsSync()) {
      expect(tsmRunTemporaryRoot().path, '/dev/shm');
    } else {
      expect(tsmRunTemporaryRoot().path, Directory.systemTemp.path);
    }
  });

  group('the sweep', () {
    late Directory root;
    setUp(() {
      root = Directory.systemTemp.createTempSync('tsm_sweep');
      addTearDown(() => root.deleteSync(recursive: true));
    });

    Directory runDir(String name, {String? owner}) {
      final d = Directory('${root.path}/$tsmRunDirectoryPrefix$name')
        ..createSync();
      File('${d.path}/KEY/private-key.pem')
        ..createSync(recursive: true)
        ..writeAsStringSync('demo-key');
      if (owner != null) {
        File('${d.path}/$tsmRunOwnerFile').writeAsStringSync(owner);
      }
      return d;
    }

    test('a directory whose tsm is gone is removed; one whose tsm runs, '
        'this process\'s, one without an owner and anything else are '
        'left', () {
      final dead = runDir('dead', owner: '4000001');
      final running = runDir('running', owner: '4000002');
      final mine = runDir('mine', owner: '$pid');
      final unowned = runDir('unowned');
      final other = Directory('${root.path}/other-folder')..createSync();
      final removed = tsmSweepRunDirectories(
        root: root,
        isRunning: (p) => p == 4000002,
      );
      // The sweep names the folder with the platform's separator.
      expect(removed, [
        dead.path.replaceAll('/', Platform.pathSeparator),
      ]);
      expect(dead.existsSync(), isFalse);
      for (final kept in [running, mine, unowned, other]) {
        expect(kept.existsSync(), isTrue, reason: kept.path);
      }
    });

    test('with the real process check: a pid that is no process is '
        'gone', () {
      final dead = runDir('dead', owner: '999999');
      final live = runDir(
        'live',
        owner:
            '${Process.runSync(Platform.resolvedExecutable, ['--version']).pid}',
      );
      // That process has ended too; this one runs.
      final me = runDir('me', owner: '$pid');
      tsmSweepRunDirectories(root: root);
      expect(dead.existsSync(), isFalse);
      expect(live.existsSync(), isFalse);
      expect(me.existsSync(), isTrue);
    });
  });
}
