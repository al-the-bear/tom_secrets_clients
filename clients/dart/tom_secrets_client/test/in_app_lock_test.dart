// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The in-app lock of the runtime directory (protocol.md 6.7): held while
/// an in-app service runs, seen by another process, refused to a second
/// in-app service, free again once the holder ends. Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

TomSecretsRuntime _runtime(String d) =>
    TomSecretsRuntime(d, transport: TomSecretsTransport.unix);

void main() {
  late Directory dir;
  setUp(() async {
    dir = await Directory.systemTemp.createTemp('tsm_in_app_lock');
  });
  tearDown(() => dir.delete(recursive: true));

  test('no lock file: no in-app service', () async {
    expect(await _runtime(dir.path).inAppRunning(), isFalse);
  });

  test('held by another process: running, and a second one is refused; '
      'free once it ends', () async {
    final holder = await Process.start(Platform.resolvedExecutable, [
      'test/support/hold_in_app_lock.dart',
      dir.path,
    ]);
    final lines = holder.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter());
    expect(await lines.first, 'held');
    final runtime = _runtime(dir.path);
    expect(await runtime.inAppRunning(), isTrue);
    await expectLater(
      runtime.acquireInApp(),
      throwsA(isA<TomSecretsAlreadyRunning>()),
    );
    await holder.stdin.close();
    expect(await holder.exitCode, 0);
    expect(await runtime.inAppRunning(), isFalse);
  });

  test('held in this process: running, until released', () async {
    final runtime = _runtime(dir.path);
    await runtime.acquireInApp();
    expect(await _runtime(dir.path).inAppRunning(), isTrue);
    await runtime.releaseInApp();
    expect(await _runtime(dir.path).inAppRunning(), isFalse);
  });
}
