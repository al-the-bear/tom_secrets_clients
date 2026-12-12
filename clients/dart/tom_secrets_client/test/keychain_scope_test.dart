// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The OS keychain's service name per data directory (Windows Credential
/// Manager, libsecret): the user's own data directory keeps the product's
/// name, every other one (a test's, the release smoke run's demo
/// installation) a name of its own, so it never reads, writes or deletes the
/// user's items (tsm_do16b).
@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  final home = Directory.systemTemp.createTempSync('tsm_scope_home');
  tearDownAll(() => home.deleteSync(recursive: true));
  final env = {
    'HOME': home.path,
    'LOCALAPPDATA': home.path,
    'XDG_DATA_HOME': '${home.path}/share',
  };
  final own = tomSecretsDataDirectory(environment: env);

  test('the user\'s own data directory keeps the product\'s name', () {
    expect(
      tomSecretsOsKeychainService(dataDirectory: own, environment: env),
      tomSecretsKeychainService,
    );
    // Named explicitly as TSM_DATA_DIR, it is still the user's own.
    expect(
      tomSecretsOsKeychainService(
        dataDirectory: own,
        environment: {...env, 'TSM_DATA_DIR': own},
      ),
      tomSecretsKeychainService,
    );
  });

  test('any other data directory has a name of its own, the same each '
      'time', () {
    final a = Directory.systemTemp.createTempSync('tsm_scope_a').path;
    final b = Directory.systemTemp.createTempSync('tsm_scope_b').path;
    addTearDown(() {
      Directory(a).deleteSync(recursive: true);
      Directory(b).deleteSync(recursive: true);
    });
    final nameA = tomSecretsOsKeychainService(
      dataDirectory: a,
      environment: env,
    );
    final nameB = tomSecretsOsKeychainService(
      dataDirectory: b,
      environment: env,
    );
    expect(nameA, startsWith('$tomSecretsKeychainService.'));
    expect(nameA, matches(RegExp(r'^tom-secrets-manager\.[0-9a-f]{16}$')));
    expect(nameA, isNot(nameB));
    expect(
      tomSecretsOsKeychainService(dataDirectory: a, environment: env),
      nameA,
    );
  });
}
