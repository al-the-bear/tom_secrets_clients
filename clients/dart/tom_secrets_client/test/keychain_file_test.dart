// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `TSM_KEYCHAIN` (configuration.md, Environment variables): the keychain
/// file a scratch installation keeps its items in, honoured only for a data
/// directory other than this user's default one, so it never moves the
/// user's own items. Demo paths only.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  late Directory home;
  setUp(() {
    home = Directory.systemTemp.createTempSync('tsm_keychain_file');
    addTearDown(() => home.deleteSync(recursive: true));
  });

  Map<String, String> env({String? keychain, String? dataDir}) => {
    'HOME': home.path,
    'LOCALAPPDATA': '${home.path}/AppData/Local',
    'XDG_DATA_HOME': '${home.path}/.local/share',
    'TSM_KEYCHAIN': ?keychain,
    'TSM_DATA_DIR': ?dataDir,
  };

  test('a scratch data directory takes the keychain file TSM_KEYCHAIN '
      'names; the default data directory never does; without it, none', () {
    final scratch = '${home.path}/scratch/data';
    const file = '/tmp/demo/smoke.keychain-db';
    expect(
      tomSecretsKeychainFileFor(
        scratch,
        environment: env(keychain: file, dataDir: scratch),
      ),
      file,
    );
    // The user's own data directory, named by TSM_DATA_DIR or not: never.
    final own = tomSecretsDataDirectory(environment: env());
    expect(
      tomSecretsKeychainFileFor(own, environment: env(keychain: file)),
      isNull,
    );
    expect(
      tomSecretsKeychainFileFor(
        own,
        environment: env(keychain: file, dataDir: own),
      ),
      isNull,
    );
    expect(
      tomSecretsKeychainFileFor(scratch, environment: env(dataDir: scratch)),
      isNull,
    );
    expect(tomSecretsKeychainVariable, 'TSM_KEYCHAIN');
  });
}
