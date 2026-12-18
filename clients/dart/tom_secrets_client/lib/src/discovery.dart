// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Finding the service (protocol.md section 3). Where the runtime directory
/// is and how a port file reads are `tom_local_service`'s
/// (`tomLocalRuntimeDirectory`, `tomLocalReadPortFile`); tsm names the
/// directory (`tsm`, `TomSecretsManager` on Windows, `TSM_RUNTIME_DIR`) and
/// its endpoint files.
library;

import 'package:tom_local_service/tom_local_service.dart';

/// Where the service's endpoints are, by the rules of protocol.md 3.1.
sealed class TomSecretsLocation {
  const TomSecretsLocation();
}

/// The runtime directory and its endpoint files.
final class TomSecretsEndpoints extends TomSecretsLocation {
  /// The directory and the files of its OS.
  const TomSecretsEndpoints({
    required this.directory,
    this.clientSocket,
    this.adminSocket,
    this.clientPortFile,
    this.clientTokenFile,
    this.adminPortFile,
  });

  /// The runtime directory.
  final String directory;

  /// Linux and macOS: the client endpoint's Unix domain socket.
  final String? clientSocket;

  /// Linux and macOS: the admin endpoint's Unix domain socket.
  final String? adminSocket;

  /// Windows: the client endpoint's port file.
  final String? clientPortFile;

  /// Windows: the client token of this service start.
  final String? clientTokenFile;

  /// Windows: the admin endpoint's port file.
  final String? adminPortFile;
}

/// No runtime directory can be named (Windows without `LOCALAPPDATA` and
/// `USERPROFILE`): the service is `not_running`.
final class TomSecretsNoRuntimeDirectory extends TomSecretsLocation {
  /// Why: `no_runtime_directory`.
  const TomSecretsNoRuntimeDirectory(this.reason);

  /// `no_runtime_directory`.
  final String reason;
}

/// The location of the service for [operatingSystem] (`linux`, `macos`,
/// `windows`; others are treated as `linux`), [environment] and the numeric
/// user id [uid] (needed only for the `/tmp/tsm-<uid>` fallback).
TomSecretsLocation discoverTomSecrets({
  required String operatingSystem,
  required Map<String, String> environment,
  int? Function()? uid,
}) {
  final windows = operatingSystem == 'windows';
  final directory = tomLocalRuntimeDirectory(
    name: 'tsm',
    windowsName: 'TomSecretsManager',
    overrideVariable: 'TSM_RUNTIME_DIR',
    environment: environment,
    operatingSystem: operatingSystem,
    uid: uid ?? currentUid,
  );
  if (directory == null) {
    return const TomSecretsNoRuntimeDirectory('no_runtime_directory');
  }
  if (windows) {
    return TomSecretsEndpoints(
      directory: directory,
      clientPortFile: '$directory\\client.port',
      clientTokenFile: '$directory\\client.token',
      adminPortFile: '$directory\\admin.port',
    );
  }
  return TomSecretsEndpoints(
    directory: directory,
    clientSocket: '$directory/client.sock',
    adminSocket: '$directory/admin.sock',
  );
}

/// The port of a port file's [text] (decimal 1-65535, no sign or leading
/// zero, at most one trailing LF or CR LF), or null when it is unreadable.
int? readTomSecretsPortFile(String text) => tomLocalReadPortFile(text);

/// The numeric id of the process's user (POSIX `getuid`); null on Windows.
int? currentUid() => tomLocalCurrentUid();
