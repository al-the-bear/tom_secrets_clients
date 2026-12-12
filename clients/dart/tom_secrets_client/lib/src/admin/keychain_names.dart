// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The names the product's items have in the OS keychain, shared by the
/// manager app, the service and `tsm` (part-service, DP-22).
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
