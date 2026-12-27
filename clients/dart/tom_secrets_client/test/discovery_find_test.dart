// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A client or admin looking for the service among the candidate runtime
/// directories (protocol.md 3.1): the first holding its endpoint, else the
/// first, which is where a service binds. Demo folders only.
@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart' show TomSecretsRuntime;
import 'package:tom_secrets_client/tom_secrets_client.dart';

void main() {
  final windows = Platform.isWindows;
  final os = windows ? 'windows' : 'linux';
  final list = windows ? ';' : ':';
  final sep = Platform.pathSeparator;
  final client = windows ? 'client.port' : 'client.sock';
  final admin = windows ? 'admin.port' : 'admin.sock';

  late String a;
  late String b;
  setUp(() {
    final dir = Directory.systemTemp.createTempSync('tsm_find_');
    addTearDown(() => dir.deleteSync(recursive: true));
    a = '${dir.path}${sep}a';
    b = '${dir.path}${sep}b';
    Directory(a).createSync();
    Directory(b).createSync();
  });

  String? found(TomSecretsEndpointKind? lookFor) {
    final location = discoverTomSecrets(
      operatingSystem: os,
      environment: {'TSM_RUNTIME_DIR': '$a$list$b'},
      lookFor: lookFor,
    );
    return (location as TomSecretsEndpoints).directory;
  }

  test('no endpoint anywhere: the first, where a service binds', () {
    expect(found(null), a);
    expect(found(TomSecretsEndpointKind.client), a);
    expect(found(TomSecretsEndpointKind.admin), a);
  });

  test('a client and an admin each take the first candidate holding their '
      'endpoint; a service still binds in the first', () {
    File('$b$sep$client').writeAsStringSync('');
    expect(found(TomSecretsEndpointKind.client), b);
    expect(found(TomSecretsEndpointKind.admin), a, reason: 'no admin there');
    File('$b$sep$admin').writeAsStringSync('');
    expect(found(TomSecretsEndpointKind.admin), b);
    expect(found(null), a);
    expect(
      TomSecretsRuntime.current(
        environment: {'TSM_RUNTIME_DIR': '$a$list$b'},
        operatingSystem: os,
        lookFor: TomSecretsEndpointKind.admin,
      ).directory,
      b,
    );
    // The first holding it wins.
    File('$a$sep$client').writeAsStringSync('');
    expect(found(TomSecretsEndpointKind.client), a);
  });
}
