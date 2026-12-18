// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The names the product's items have in the OS keychain, shared by the
/// manager app, the service and `tsm` (part-service, DP-22), and which of
/// them each program keeps (configuration.md, The keychain).
///
/// On macOS every program keeps its secrets in **one** generic-password
/// item it makes itself, so the item's access list trusts that program
/// alone: the service `tsm.keys.service.<data directory>`, the manager app
/// `tsm.keys.app`, `tsm` `tsm.keys.tsm`. The item, the items an older
/// version made with the `security` command line and the calls are
/// `tom_core_storage`'s (`TomMacKeychainItem`, `TomMacLegacyKeychain`,
/// `TomMacKeychain`); this library names them only, so the client links no
/// keychain code.
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

import 'data_directory.dart';

/// The service name of the product's items in the OS keychain.
const String tomSecretsKeychainService = 'tom-secrets-manager';

/// The service name the OS keychain (Windows Credential Manager, libsecret)
/// keeps the items of [dataDirectory] under: [tomSecretsKeychainService]
/// for the user's own data directory (the default one, also when named by
/// `TSM_DATA_DIR`), else `tom-secrets-manager.<16 hex digits>` from the
/// directory's real path. A test's or the release smoke run's installation
/// then never reads, writes or deletes the user's own items, whose handles
/// (`tsm.slot-key.<host>`, `tsm.device-settings.<host>`, ...) are not named
/// by the directory; on macOS the accounts name it (tsm_do16b).
/// [environment] and [operatingSystem] default to this process's.
String tomSecretsOsKeychainService({
  required String dataDirectory,
  Map<String, String>? environment,
  String? operatingSystem,
}) {
  final os = operatingSystem ?? Platform.operatingSystem;
  String real(String path) {
    final d = Directory(path);
    final resolved = d.existsSync()
        ? d.resolveSymbolicLinksSync()
        : d.absolute.path;
    final trimmed = resolved.replaceFirst(RegExp(r'[/\\]+$'), '');
    // Windows compares paths without case.
    return os == 'windows' ? trimmed.toLowerCase() : trimmed;
  }

  final env = {...(environment ?? Platform.environment)}
    ..remove('TSM_DATA_DIR');
  String? own;
  try {
    own = tomSecretsDataDirectory(environment: env, operatingSystem: os);
  } on StateError {
    own = null;
  }
  final path = real(dataDirectory);
  if (own != null && real(own) == path) return tomSecretsKeychainService;
  final id = sha256.convert(utf8.encode(path)).toString().substring(0, 16);
  return '$tomSecretsKeychainService.$id';
}

/// The handle of the admin key of the service started at [serviceStart]
/// (`service.json`'s `start`, milliseconds since the epoch): the app and
/// `tsm` keep the key there between invocations; a new start has a new key.
String tomSecretsAdminKeyHandle(int serviceStart) => 'tsm.admin.$serviceStart';

/// The account of the service's own item for the data directory
/// [dataDirectory]: one per data directory, so services with other data
/// directories keep their own.
String tomSecretsServiceKeychainAccount(String dataDirectory) =>
    'tsm.keys.service.'
    '${sha256.convert(utf8.encode(Directory(dataDirectory).absolute.path)).toString().substring(0, 16)}';

/// The keychain account of the service's identity key kept for the key
/// file [file] (`service-identity.json` in its data directory): one per key
/// file, so services with other data directories keep their own.
String tomSecretsServiceIdentityKeychainAccount(File file) =>
    'tsm.service-identity.'
    '${sha256.convert(utf8.encode(file.absolute.path)).toString().substring(0, 16)}';

/// The accounts the service keeps in the keychain for the data directory
/// [dataDirectory]: its identity key's item and its own item.
Set<String> tomSecretsDataDirectoryKeychainAccounts(String dataDirectory) => {
  tomSecretsServiceIdentityKeychainAccount(
    File(
      '$dataDirectory${Platform.pathSeparator}'
      '$tomSecretsServiceIdentityFileName',
    ),
  ),
  tomSecretsServiceKeychainAccount(dataDirectory),
};

/// The name of the service's identity key file in its data directory.
const String tomSecretsServiceIdentityFileName = 'service-identity.json';

/// The environment variable naming a keychain file the product's programs
/// keep their items in instead of the login keychain: for the build's and
/// the tests' scratch installations, so they never read or write the
/// user's own items (configuration.md, Environment variables).
const String tomSecretsKeychainVariable = 'TSM_KEYCHAIN';

/// The keychain file `TSM_KEYCHAIN` names for a program working on the data
/// directory [dataDirectory], or null for the login keychain.
///
/// Honoured only for a data directory other than this user's default one
/// (the one without `TSM_DATA_DIR`): a scratch installation. So the
/// variable never moves the items of the user's own installation into a
/// file of someone's choosing.
String? tomSecretsKeychainFileFor(
  String dataDirectory, {
  Map<String, String>? environment,
}) {
  final env = environment ?? Platform.environment;
  final file = env[tomSecretsKeychainVariable];
  if (file == null || file.isEmpty) return null;
  final withoutOverride = {...env}..remove('TSM_DATA_DIR');
  String real(String path) {
    final d = Directory(path);
    return d.existsSync() ? d.resolveSymbolicLinksSync() : d.absolute.path;
  }

  try {
    final own = tomSecretsDataDirectory(environment: withoutOverride);
    if (real(own) == real(dataDirectory)) return null;
  } on StateError {
    // No default data directory here: any data directory is a scratch one.
  }
  return file;
}

/// The account of the manager app's item.
const String tomSecretsAppKeychainAccount = 'tsm.keys.app';

/// The account of `tsm`'s item.
const String tomSecretsTsmKeychainAccount = 'tsm.keys.tsm';

/// Whether [account] is one of the items the product makes itself
/// (`SecItemAdd`): the programs' items and the service's identity key. The
/// migration never touches them.
bool tomSecretsIsOwnKeychainAccount(String account) =>
    account.startsWith('tsm.keys.') ||
    account.startsWith('tsm.service-identity.');

/// Whether the legacy item [handle] is the manager app's or `tsm`'s (an
/// admin key, the index of the starts, the remote-admin link key); every
/// other one is the service's.
bool tomSecretsIsAdminProgramHandle(String handle) =>
    handle.startsWith('tsm.admin.') || handle == 'tsm.remote-admin.link-key';
