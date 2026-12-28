// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The runtime directory (part-service, protocol.md 3): per OS user, the
/// user's alone (mode 0700; on Windows an ACL of the user and SYSTEM),
/// checked for owner and mode at every start; the single-instance lock
/// `service.lock`, `service.json`, and the endpoint files.
///
/// Making and checking the directory, the locks and the atomic files are
/// `tom_local_service`'s `TomLocalRuntime`; tsm names the directory
/// (protocol.md 3.1), its endpoint files, `service.json` and the in-app
/// lock, and admits its system-installed service's account on Windows.
library;

import 'dart:io';

import 'package:tom_local_service/tom_local_service.dart';

import '../../tom_secrets_client.dart';
import 'enclave_status.dart' show tomSecretsEnclaveStatusSocketName;
import 'windows_acl.dart' show tomSecretsWindowsAlso;

export '../discovery.dart' show TomSecretsEndpointKind;

/// A runtime directory that is not the user's alone, or cannot be made (its
/// `message` says what is wrong).
typedef TomSecretsRuntimeException = TomLocalRuntimeException;

/// Another service already holds the lock: the starter attaches to it (its
/// `info` is the running service's `service.json`, when it could be read).
typedef TomSecretsAlreadyRunning = TomLocalAlreadyRunning;

/// How the endpoints are offered: Unix domain sockets (`unix`:
/// `client.sock`, `admin.sock`; Linux, macOS) or localhost TCP ports with a
/// client token (`tcp`: `client.port` + `client.token`, `admin.port`;
/// Windows).
typedef TomSecretsTransport = TomLocalTransport;

/// The runtime directory of this OS user.
final class TomSecretsRuntime {
  /// The runtime directory at [directory], its endpoints offered over
  /// [transport]; its files joined with [separator] (default this
  /// platform's).
  TomSecretsRuntime(
    this.directory, {
    required this.transport,
    String? separator,
    this.windowsGrantees,
  }) : separator = separator ?? Platform.pathSeparator,
       _local = TomLocalRuntime(
         directory,
         transport: transport,
         separator: separator,
         windowsGrantees: windowsGrantees,
         windowsAlso: tomSecretsWindowsAlso(),
       );

  final TomLocalRuntime _local;

  /// Windows system install: the SIDs the directory may grant (the user,
  /// SYSTEM and the account of the user's service), checked by SID; the
  /// install made the directory. Null: the directory is this process's
  /// user's alone.
  final Set<String>? windowsGrantees;

  /// The runtime directory protocol.md 3.1 names for this process (or
  /// [environment] and [operatingSystem]); Unix sockets except on Windows.
  /// Without [lookFor] the one a service binds in (the first candidate);
  /// with it the first candidate holding that endpoint, else the first: how
  /// an admin or client finds a service whose environment named another
  /// candidate (a system service, an SSH session without
  /// `XDG_RUNTIME_DIR`).
  factory TomSecretsRuntime.current({
    Map<String, String>? environment,
    String? operatingSystem,
    TomSecretsEndpointKind? lookFor,
  }) {
    final os = operatingSystem ?? Platform.operatingSystem;
    final location = discoverTomSecrets(
      operatingSystem: os,
      environment: environment ?? Platform.environment,
      lookFor: lookFor,
    );
    if (location is! TomSecretsEndpoints) {
      throw TomSecretsRuntimeException(
        'no runtime directory: neither LOCALAPPDATA nor USERPROFILE is set',
      );
    }
    return TomSecretsRuntime(
      location.directory,
      transport: os == 'windows'
          ? TomSecretsTransport.tcp
          : TomSecretsTransport.unix,
      // The paths of the OS asked for, not of the one this runs on.
      separator: os == 'windows' ? r'\' : '/',
    );
  }

  /// The directory.
  final String directory;

  /// How the endpoints are offered.
  final TomSecretsTransport transport;

  /// The path separator its files are joined with.
  final String separator;

  String _path(String name) => _local.path(name);

  /// `client.sock`.
  String get clientSocket => _path(_clientSocket);

  /// `admin.sock`.
  String get adminSocket => _path(_adminSocket);

  /// `agent.sock`, the ssh-agent's Unix domain socket (Linux, macOS; phase
  /// B): what `SSH_AUTH_SOCK` or `IdentityAgent` names.
  String get agentSocket => _path(_agentSocket);

  /// The ssh-agent's named pipe on Windows (phase B), the same for every
  /// user (the pipe's ACL admits only the service's user).
  static const String agentPipe = r'\\.\pipe\tsm-ssh-agent';

  /// Where `ssh` finds the agent on this runtime's OS: [agentPipe] on
  /// Windows, else [agentSocket].
  String get agentEndpoint =>
      transport == TomSecretsTransport.tcp ? agentPipe : agentSocket;

  /// `client.port`.
  String get clientPortFile => _path(_clientPort);

  /// `client.token`.
  String get clientTokenFile => _path(_clientToken);

  /// `admin.port`.
  String get adminPortFile => _path(_adminPort);

  /// **[D]** `enclave-status.sock`: where a Nitro enclave's parent answers
  /// the enclave's status (protocol.md 6.11, `tsm status` on the parent
  /// instance). Linux, macOS.
  String get enclaveStatusSocket => _path(tomSecretsEnclaveStatusSocketName);

  /// `service.lock`.
  String get lockFile => _local.lockFile;

  /// `service.json`.
  String get infoFile => _local.infoFile;

  /// The lock an in-app service holds while it runs (protocol.md 6.7): it
  /// opens no endpoint, so this file is how `tsm` and the app know it runs.
  String get inAppLockFile => _path(_inAppLock);

  static const String _clientSocket = 'client.sock';
  static const String _adminSocket = 'admin.sock';
  static const String _agentSocket = 'agent.sock';
  static const String _clientPort = 'client.port';
  static const String _clientToken = 'client.token';
  static const String _adminPort = 'admin.port';
  static const String _inAppLock = 'in-app.lock';

  List<String> get _endpointNames => switch (transport) {
    TomSecretsTransport.unix => [_clientSocket, _adminSocket, _agentSocket],
    TomSecretsTransport.tcp => [_clientPort, _clientToken, _adminPort],
  };

  /// The endpoint files of [transport], every one a start writes.
  List<String> get endpointFiles => [for (final n in _endpointNames) _path(n)];

  /// Makes the directory the user's alone when missing, then checks it:
  /// owned by this user with no access for anyone else (POSIX: mode 0700;
  /// Windows: the inheritance cut and only the user and SYSTEM granted).
  /// A directory of someone else, or one others can read, is refused.
  Future<void> prepare() async {
    if (windowsGrantees != null && !await Directory(directory).exists()) {
      throw TomSecretsRuntimeException(
        'the runtime directory $directory is missing: the system install '
        'makes it (tsm install --system)',
      );
    }
    await _local.prepare();
  }

  /// Checks owner and mode (see [prepare]): a directory that exists but is
  /// not this user's own is refused, never used or changed.
  Future<void> check() => _local.check();

  /// Takes the exclusive single-instance lock on `service.lock`; the OS
  /// releases it when the process dies. Throws [TomSecretsAlreadyRunning]
  /// when another service (another process, or this one) holds it.
  Future<void> acquire() => _local.acquire();

  /// Takes the exclusive lock on [inAppLockFile] (an in-app service, which
  /// holds no `service.lock`, so a standalone service runs beside it); the
  /// OS releases it when the process dies. Throws [TomSecretsAlreadyRunning]
  /// when another in-app service holds it.
  Future<void> acquireInApp() => _local.acquire(_inAppLock);

  /// Releases the in-app lock.
  Future<void> releaseInApp() => _local.release(_inAppLock);

  /// Whether an in-app service of this user runs now: its lock on
  /// [inAppLockFile] is held by another process.
  Future<bool> inAppRunning() => _local.isLocked(_inAppLock);

  /// Releases the lock.
  Future<void> release() => _local.release();

  /// Deletes the endpoint files a dead instance left (only after [acquire]).
  Future<void> removeStaleEndpoints() => _local.removeFiles(_endpointNames);

  /// Deletes the endpoint files and `service.json` (a stop).
  Future<void> removeEndpoints() async {
    await removeStaleEndpoints();
    final info = File(infoFile);
    if (await info.exists()) await info.delete();
  }

  /// Writes `service.json`: PID, start, protocol, the endpoints (the
  /// ssh-agent's [agent] `{socket}` or `{pipe}` when it runs); no secret.
  Future<void> writeInfo({
    required int start,
    required Map<String, Object?> client,
    required Map<String, Object?> admin,
    Map<String, Object?>? agent,
  }) => _local.writeInfo({
    'start': start,
    'protocol': 1,
    'client': client,
    'admin': admin,
    'agent': ?agent,
  });

  /// `service.json`, or null.
  Future<Map<String, Object?>?> readInfo() => _local.readInfo();

  /// Writes a port file.
  Future<void> writePort(String path, int port) =>
      _local.writeFile(path, '$port\n');

  /// Writes the client token.
  Future<void> writeToken(String token) =>
      _local.writeFile(clientTokenFile, '$token\n');
}
