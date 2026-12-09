// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// tsm whose output pipe closed (`tsm status | head -1`): the reader has
/// gone, so tsm stops writing and ends with 141 (128 + SIGPIPE, as a shell
/// tool does), without a stack trace; every other write error stays loud.
@TestOn('mac-os || linux')
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

void main() {
  group('the write guard', () {
    test('a broken pipe is the reader gone: onClosed, nothing thrown', () {
      var closed = 0;
      final write = tsmGuardedWrite(
        (_) => throw const FileSystemException(
          'writeFrom failed',
          '',
          OSError('Broken pipe', 32),
        ),
        onClosed: () => closed++,
      );
      write([1, 2, 3]);
      expect(closed, 1);
    });

    test('the socket form of a broken pipe too', () {
      var closed = 0;
      tsmGuardedWrite(
        (_) => throw const SocketException(
          'write failed',
          osError: OSError('Broken pipe', 32),
        ),
        onClosed: () => closed++,
      )([1]);
      expect(closed, 1);
    });

    test('any other write error stays loud', () {
      final write = tsmGuardedWrite(
        (_) => throw const FileSystemException(
          'writeFrom failed',
          '',
          OSError('No space left on device', 28),
        ),
        onClosed: () => fail('not a closed pipe'),
      );
      expect(() => write([1]), throwsA(isA<FileSystemException>()));
    });

    test('tsmIsBrokenPipe: errno 32 only', () {
      expect(
        tsmIsBrokenPipe(const FileSystemException('', '', OSError('', 32))),
        isTrue,
      );
      expect(
        tsmIsBrokenPipe(const FileSystemException('', '', OSError('', 5))),
        isFalse,
      );
      expect(tsmIsBrokenPipe(StateError('x')), isFalse);
    });
  });

  test('tsm status into a pipe whose reader is gone: no trace on stderr, '
      'exit 141', () async {
    final home = Directory.systemTemp.createTempSync('tsm_closed_pipe');
    addTearDown(() => home.deleteSync(recursive: true));
    final dart = Platform.resolvedExecutable;
    // `true` ends at once: tsm writes "not running" into a closed pipe.
    final r = await Process.run(
      'bash',
      [
        '-c',
        '"\$DART" run bin/tsm.dart status | true; '
            'echo "tsm=\${PIPESTATUS[0]}"',
      ],
      environment: {
        'DART': dart,
        'HOME': home.path,
        'TSM_RUNTIME_DIR': '${home.path}/run',
        'TSM_DATA_DIR': '${home.path}/data',
        'TSM_CONFIG_DIR': '${home.path}/config',
        'XDG_CONFIG_HOME': '${home.path}/.config',
        'PATH': '${File(dart).parent.path}:/usr/bin:/bin',
      },
      includeParentEnvironment: false,
    );
    final err = '${r.stderr}';
    expect(err, isNot(contains('Broken pipe')), reason: err);
    expect(err, isNot(contains('Exception')), reason: err);
    expect(err, isNot(contains('#0 ')), reason: err);
    expect('${r.stdout}'.trim(), 'tsm=141', reason: err);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
