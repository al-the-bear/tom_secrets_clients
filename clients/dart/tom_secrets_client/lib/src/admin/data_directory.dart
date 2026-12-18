// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Where the Tom Secrets Manager keeps its data for one OS user: the
/// bootstrap file `bootstrap.yaml`, and by default the offline cache, the
/// device settings container, the audit log and the service's log. The app,
/// the service and `tsm` find the bootstrap file here unless told otherwise.
///
/// The folder by the OS's convention and making it the user's alone are
/// `tom_local_service`'s (`tomLocalDataDirectory`,
/// `tomLocalPrepareDataDirectory`); tsm names it and admits its
/// system-installed service's account on Windows.
library;

import 'dart:io';

import 'package:tom_local_service/tom_local_service.dart';

import 'windows_acl.dart' show tomSecretsWindowsAlso;

/// The data directory: `TSM_DATA_DIR` when set; on macOS
/// `~/Library/Application Support/TomSecretsManager`; on Windows
/// `%LOCALAPPDATA%\TomSecretsManager` (the runtime directory is its `run\`);
/// elsewhere `$XDG_DATA_HOME/tom-secrets-manager`, else
/// `~/.local/share/tom-secrets-manager`. [environment] and
/// [operatingSystem] default to this process's.
///
/// Throws [StateError] when the variables it is built from are not set.
String tomSecretsDataDirectory({
  Map<String, String>? environment,
  String? operatingSystem,
}) => tomLocalDataDirectory(
  name: 'TomSecretsManager',
  xdgName: 'tom-secrets-manager',
  overrideVariable: 'TSM_DATA_DIR',
  environment: environment,
  operatingSystem: operatingSystem,
);

/// The default bootstrap file: `bootstrap.yaml` in [tomSecretsDataDirectory].
String tomSecretsBootstrapPath({
  Map<String, String>? environment,
  String? operatingSystem,
}) {
  final os = operatingSystem ?? Platform.operatingSystem;
  final separator = os == 'windows' ? '\\' : '/';
  return '${tomSecretsDataDirectory(environment: environment, operatingSystem: os)}'
      '${separator}bootstrap.yaml';
}

/// A data directory that is not the user's alone and cannot be made so
/// (its `message` says what is wrong).
typedef TomSecretsDataDirectoryException = TomLocalDataDirectoryException;

/// What [tomSecretsPrepareDataDirectory] did: `created` when it made the
/// folder; `tightened` the entries (the folder included) others could reach
/// before, 0 when it already was the user's alone.
typedef TomSecretsDataDirectoryState = TomLocalDataDirectoryState;

/// Makes the data directory [path] the user's alone, as the runtime
/// directory is: a missing one is created with no access for anyone else
/// (POSIX: mode 0700; Windows: the inheritance cut, only the user and
/// SYSTEM granted, inherited by what is inside). An existing one that
/// others can reach is tightened: on POSIX group and others lose every bit
/// on the folder and on everything inside (`chmod -R go=`, so files are
/// 0600, folders 0700, the user's own bits kept); on Windows the ACL is
/// replaced as for a new one. The data directory holds the offline cache,
/// the audit log, the device settings, the service's log and the agent's
/// keys, none of them for another user.
///
/// Throws [TomSecretsDataDirectoryException] for a path that is not a
/// folder, a folder another user owns (POSIX), or one that cannot be
/// tightened.
Future<TomSecretsDataDirectoryState> tomSecretsPrepareDataDirectory(
  String path,
) => tomLocalPrepareDataDirectory(path, windowsAlso: tomSecretsWindowsAlso());
