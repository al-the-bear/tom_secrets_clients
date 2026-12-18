// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Who answers on the admin endpoint (protocol.md 6.0): before an admin
/// sends anything (the `auth`, and above all the `claim` with the master
/// password), it checks that the endpoint is this user's service:
///
/// - the runtime directory and the admin socket belong to this user and are
///   closed to everyone else (0700 / 0600; on Windows the directory's ACL
///   grants only the user and SYSTEM);
/// - the process at the other end runs as this user (`SO_PEERCRED` on
///   Linux, `LOCAL_PEERPID` and `LOCAL_PEERCRED` on macOS, on Windows the
///   owner of the TCP connection's other end, `GetExtendedTcpTable`, and
///   its token's SID);
/// - that process is the service executable expected here.
///
/// A check that fails ends the connection with `service_untrusted` before a
/// byte is sent. What is measured ([TomSecretsEndpointFacts]) is kept apart
/// from the decision ([tomSecretsJudgeService]), which is tested with
/// recorded facts.
///
/// The measurements and the judgements are `tom_local_service`'s
/// (`TomLocalSystemEndpointInspector`, `tomLocalJudgeEndpointFiles`,
/// `tomLocalJudgeServicePeer`); tsm keeps which executables it expects, its
/// advice, its system-installed service's account and the identity check.
library;

export '../peer_check.dart'
    hide
        TomSecretsClientInspector,
        TomSecretsSystemClientInspector,
        tomSecretsCheckClientFiles,
        tomSecretsCheckClientPeer,
        tomSecretsUntrustedError;

import 'dart:io';

import 'package:tom_local_service/tom_local_service.dart';

import '../peer_check.dart';
import 'distribution.dart';
import 'runtime.dart';
import 'system_install.dart';
import 'user_install.dart';
import 'service_identity.dart';
import 'windows_acl.dart';

/// What the user can do about an endpoint refused for [reason] (a
/// `details.reason` of `service_untrusted`), in a sentence or two; the
/// refusal's message says what is wrong.
String tomSecretsUntrustedAdvice(String? reason) => switch (reason) {
  'owner' =>
    'Another user\'s directory or file is where this user\'s service '
        'would be. Nothing was sent. Do not enter the master password. '
        'Point XDG_RUNTIME_DIR (or TSM_RUNTIME_DIR) at a directory of your '
        'own, or have the one named removed, then start the service again.',
  'mode' =>
    'Others can reach the service\'s directory or socket. Nothing was '
        'sent. Close them to others and run this again: chmod 700 on the '
        'runtime directory and chmod 600 on its sockets; on Windows only '
        'you and SYSTEM in the directory\'s access list.',
  'peer_user' =>
    'A process of another user answers where this user\'s service would. '
        'Nothing was sent. Do not enter the master password. Find out what '
        'runs there (the process id named, or `ss -xp` on Linux, `lsof -U` '
        'on macOS, `netstat -ano` on Windows) and start your own service '
        'once it is gone.',
  'unpinned' =>
    'This program has not met this service before. Compare the words above '
        'with the ones the service\'s machine shows in the manager app '
        '(Pairing, the device list) or in `tsm status` there; when they '
        'are the same, trust it: `tsm trust <the words>`.',
  'no_identity' =>
    'The service running is older than this program and cannot prove who '
        'it is. Stop it (end its process, named in service.json) and start '
        'the one that came with this program.',
  'peer_executable' =>
    'Something other than the service that belongs to this program '
        'answers. If it is a service you installed elsewhere, name its '
        'executable in TSM_SERVICE; else stop that process and start the '
        'service again.',
  _ => 'Nothing was sent. Stop whatever answers there and start the service.',
};

/// What the user can do about a service whose identity key is not the one
/// pinned (`service_key_changed`).
const String tomSecretsKeyChangedAdvice =
    'The service presents another identity key than the one this program '
    'pinned. Nothing was sent. If you set this service up anew, or moved '
    'its data directory, remove the old pin (`tsm trust --remove`) and '
    'compare the new words; if you did not, something else answers in its '
    'place: do not enter the master password.';

/// The process at the other end of the admin connection: its `pid`, its
/// OS `user` (a number on Linux and macOS, a SID string on Windows, or null
/// when it could not be read), its `executable`'s real path (or null), and
/// `executableHidden` when the OS refuses to show the executable to its own
/// user (Linux, for a process that made itself not dumpable, as the service
/// does at its start): such a peer's executable cannot be checked.
typedef TomSecretsServicePeer = TomLocalServicePeer;

/// What was measured of an endpoint: the `operatingSystem`, this process's
/// `ownUser` and `ownPid`, on Linux and macOS the runtime `directory` and
/// the admin `socket` themselves, on Windows the `directoryGrantees`, and
/// the `peer` at the other end (each null when it could not be read).
typedef TomSecretsEndpointFacts = TomLocalEndpointFacts;

/// Why the endpoint of [facts] is not this user's service, or null when it
/// is: its files ([tomSecretsJudgeEndpointFiles]), then the process
/// answering ([tomSecretsJudgeServicePeer]).
TomSecretsUntrusted? tomSecretsJudgeService(
  TomSecretsEndpointFacts facts, {
  required Set<String> executables,
  bool Function(Set<String> grantees) userOnly = tomSecretsWindowsUserOnly,
}) =>
    tomSecretsJudgeEndpointFiles(facts, userOnly: userOnly) ??
    tomSecretsJudgeServicePeer(facts, executables: executables);

/// Why the files of [facts]' endpoint are not this user's alone (the
/// runtime directory and the admin socket; on Windows the directory's
/// ACL, [userOnly] saying whether its grantees are only this user and
/// SYSTEM), or null when they are. Judged before the connection is opened.
TomSecretsUntrusted? tomSecretsJudgeEndpointFiles(
  TomSecretsEndpointFacts facts, {
  bool Function(Set<String> grantees) userOnly = tomSecretsWindowsUserOnly,
}) => tomLocalJudgeEndpointFiles(
  facts,
  userOnly: userOnly,
  socketName: 'admin socket',
);

/// Why the process answering on [facts]' endpoint is not the service
/// expected, or null when it is: it runs as this user (or on Windows as the
/// service a system install made for the user) and is one of
/// [executables] (real paths). Judged once connected, before anything is
/// sent.
TomSecretsUntrusted? tomSecretsJudgeServicePeer(
  TomSecretsEndpointFacts facts, {
  required Set<String> executables,
}) {
  if (facts.peer == null) {
    return (
      reason: TomSecretsUntrustedReason.peerUser,
      message: 'the process answering on the admin endpoint cannot be read',
    );
  }
  return tomLocalJudgeServicePeer(
    facts,
    executables: executables,
    windowsServiceName: tomSecretsWindowsServiceName,
    hint: 'If that is your service, name it in TSM_SERVICE',
  );
}

/// The service executables an admin whose own executable is
/// [ownExecutable] expects, as real paths: `tom_secrets_service` beside it
/// and in its distribution's tools folder ([tomSecretsServiceCandidates]),
/// the one `TSM_SERVICE` names in [environment], and [configured] (a
/// `--service` option).
Set<String> tomSecretsExpectedServiceExecutables({
  String? ownExecutable,
  Map<String, String>? environment,
  Iterable<String> configured = const [],
  String? operatingSystem,
  TomSecretsSystemInstall? Function() systemInstall =
      TomSecretsSystemInstall.read,
  TomSecretsUserInstall? Function()? userInstall,
}) {
  final os = operatingSystem ?? Platform.operatingSystem;
  final own = ownExecutable ?? Platform.resolvedExecutable;
  final named = (environment ?? Platform.environment)['TSM_SERVICE'];
  // The system-installed service (a record root owns), which every user's
  // programs expect beside their own.
  final system = systemInstall();
  // The service installed on its own for this user (`tsm install`).
  final user =
      (userInstall ??
      () => TomSecretsUserInstall.read(
        environment: environment,
        operatingSystem: os,
      ))();
  return {
    for (final path in [
      ...tomSecretsServiceCandidates(
        File(own).parent.path,
        operatingSystem: os,
      ),
      if (named != null && named.isNotEmpty) named,
      ?system?.serviceExecutable,
      ?user?.serviceExecutable,
      ...configured,
    ])
      tomSecretsRealExecutable(path),
  };
}

/// [path] with its links resolved, or as it is when it does not exist.
String tomSecretsRealExecutable(String path) => tomLocalRealExecutable(path);

/// Reads the facts of an endpoint.
abstract interface class TomSecretsEndpointInspector {
  /// The facts of [runtime]'s files before the connection is opened.
  TomSecretsEndpointFacts files(TomSecretsRuntime runtime);

  /// [facts] with the process at the other end of [socket].
  TomSecretsEndpointFacts withPeer(
    TomSecretsEndpointFacts facts,
    Socket socket,
  );
}

/// The inspector of this OS: `tom_local_service`'s, over the runtime
/// directory and its admin socket.
final class TomSecretsSystemEndpointInspector
    implements TomSecretsEndpointInspector {
  /// The inspector.
  const TomSecretsSystemEndpointInspector();

  static const TomLocalSystemEndpointInspector _local =
      TomLocalSystemEndpointInspector();

  @override
  TomSecretsEndpointFacts files(TomSecretsRuntime runtime) =>
      _local.files(runtime.directory, socket: runtime.adminSocket);

  @override
  TomSecretsEndpointFacts withPeer(
    TomSecretsEndpointFacts facts,
    Socket socket,
  ) => _local.withPeer(facts, socket);
}

/// The check an admin connection runs before it sends anything.
final class TomSecretsServiceTrust {
  /// A check expecting [executables] (default:
  /// [tomSecretsExpectedServiceExecutables] of this process), reading the
  /// endpoint through [inspector].
  const TomSecretsServiceTrust({
    this.executables,
    this.inspector = const TomSecretsSystemEndpointInspector(),
    this.identity,
  });

  /// What the service's identity key is checked with (protocol.md 6.1):
  /// the pins and the primitives. Null: [fallbackIdentity].
  final TomSecretsIdentityTrust? identity;

  /// The identity check of a process that sets its admin connections up in
  /// one place (the app, `tsm`, a test's set-up), used where a check names
  /// none. Without either, an admin connection is refused
  /// (`service_untrusted`, `unpinned`): no service is trusted unchecked.
  static TomSecretsIdentityTrust? fallbackIdentity;

  /// The identity check that holds.
  TomSecretsIdentityTrust? get identityTrust => identity ?? fallbackIdentity;

  /// The service executables expected, as real paths; null: those of this
  /// process.
  final Set<String>? executables;

  /// Reads the endpoint.
  final TomSecretsEndpointInspector inspector;

  /// The executables expected.
  Set<String> get expected =>
      executables ?? tomSecretsExpectedServiceExecutables();

  /// Why the files of [facts]' endpoint are not trusted, or null.
  TomSecretsUntrusted? judgeFiles(TomSecretsEndpointFacts facts) =>
      tomSecretsJudgeEndpointFiles(facts);

  /// Why the process answering on [facts]' endpoint is not trusted, or
  /// null.
  TomSecretsUntrusted? judgePeer(TomSecretsEndpointFacts facts) =>
      tomSecretsJudgeServicePeer(facts, executables: expected);
}

/// The process at the other end of [socket], a connection this process
/// opened; null when the OS names none.
TomSecretsServicePeer? tomSecretsServicePeerOf(Socket socket) =>
    tomLocalServicePeerOf(socket);
