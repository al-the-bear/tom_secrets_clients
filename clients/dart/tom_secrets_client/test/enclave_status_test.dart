// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The enclave's status as its parent relays it (protocol.md 6.11):
/// read from `enclave-status.sock` once the directory and the socket are
/// the user's alone; nothing there reads as no parent.
@TestOn('linux || mac-os')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

void main() {
  late Directory dir;
  late TomSecretsRuntime runtime;

  setUp(() {
    dir = Directory.systemTemp.createTempSync('tsm_es');
    Process.runSync('chmod', ['700', dir.path]);
    runtime = TomSecretsRuntime(dir.path, transport: TomSecretsTransport.unix);
  });
  tearDown(() => dir.deleteSync(recursive: true));

  test('no parent: null', () async {
    expect(runtime.enclaveStatusSocket, endsWith('/enclave-status.sock'));
    expect(await tomSecretsReadEnclaveStatus(runtime), isNull);
    // Also in a directory others may read: no socket, no parent.
    Process.runSync('chmod', ['755', dir.path]);
    expect(await tomSecretsReadEnclaveStatus(runtime), isNull);
  });

  test('the parent\'s line is read', () async {
    final server = await ServerSocket.bind(
      InternetAddress(
        runtime.enclaveStatusSocket,
        type: InternetAddressType.unix,
      ),
      0,
    );
    addTearDown(server.close);
    Process.runSync('chmod', ['600', runtime.enclaveStatusSocket]);
    server.listen((s) async {
      s.writeln(
        jsonEncode({
          'parent': {'connected': true},
        }),
      );
      await s.flush();
      await s.close();
    });
    expect(await tomSecretsReadEnclaveStatus(runtime), {
      'parent': {'connected': true},
    });
  });

  test('a socket others may open is refused', () async {
    final server = await ServerSocket.bind(
      InternetAddress(
        runtime.enclaveStatusSocket,
        type: InternetAddressType.unix,
      ),
      0,
    );
    addTearDown(server.close);
    Process.runSync('chmod', ['666', runtime.enclaveStatusSocket]);
    await expectLater(
      tomSecretsReadEnclaveStatus(runtime),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.serviceUntrusted,
        ),
      ),
    );
  });
}
