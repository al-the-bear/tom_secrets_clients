// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Who answers (protocol.md 3.3 and 6.0): what a client and an admin
/// measure of the endpoint before they send anything, and the judgement of
/// its files. A client checks that the runtime directory and `client.sock`
/// are its user's alone, and that the process answering runs as its user;
/// an admin also checks the executable (`admin/service_trust.dart`).
///
/// The measurements and judgements are `tom_local_service`'s
/// (`tomLocalCheckFiles`, `tomLocalCheckPeer`, `tomLocalJudgeFile`, ...);
/// this library keeps tsm's names, the Windows service a system install
/// makes for each user, and its errors (`not_running`, `service_untrusted`).
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:tom_local_service/tom_local_service.dart';

import 'discovery.dart';
import 'errors.dart';

/// The error kind of an endpoint that is not this user's service (protocol.md
/// 3.3 and 6.0).
const String tomSecretsServiceUntrusted = 'service_untrusted';

/// Why an endpoint is not trusted (`details.reason`: its `wireName`):
/// `owner`, `mode`, `peer_user` or `peer_executable`.
typedef TomSecretsUntrustedReason = TomLocalUntrustedReason;

/// A file as the check reads it: its owner's numeric id, its permission
/// bits and what it is.
typedef TomSecretsFileFacts = TomLocalFileFacts;

/// A verdict against an endpoint: the reason and a sentence for the user.
typedef TomSecretsUntrusted = TomLocalUntrusted;

/// Why [file] (the [what], on Linux or macOS) is not [ownUser]'s alone, or
/// null when it is: it is a [type] itself (no link to one), belongs to the
/// user and gives group and others nothing.
TomSecretsUntrusted? tomSecretsJudgeFile(
  String what,
  TomSecretsFileFacts? file,
  String type,
  Object? ownUser,
) => tomLocalJudgeFile(what, file, type, ownUser);

/// This process's OS user: a number on Linux and macOS, a SID string on
/// Windows; null when it cannot be read.
Object? tomSecretsOwnUser() => tomLocalOwnUser();

/// The facts of [path] itself (a link is not followed), read with
/// `lstat`, or null when it cannot be read (also when it does not exist).
TomSecretsFileFacts? tomSecretsLstat(String path) => tomLocalLstat(path);

/// The facts (owner, permission bits and type: `directory`, `socket`,
/// `other`) of each of [paths] itself (a link is not followed,
/// [tomSecretsLstat]); a path that cannot be read is left out.
Map<String, TomSecretsFileFacts> tomSecretsStatFiles(List<String> paths) =>
    tomLocalStatFiles(paths);

/// A line `<uid> <raw mode in hex>` of `stat` (`st_mode`: the file type
/// and the permission bits) as the facts, or null.
TomSecretsFileFacts? tomSecretsParseStat(String line) =>
    tomLocalParseStat(line);

/// The OS user of the process at the other end of [socket], a connection
/// this process opened: a number on Linux and macOS (a Unix domain socket:
/// `SO_PEERCRED`, `LOCAL_PEERCRED`), a SID string on Windows (a localhost
/// TCP connection: the owner of its other end, `GetExtendedTcpTable`, and
/// its token's user); null when the OS names none.
Object? tomSecretsPeerUser(Socket socket) => tomLocalPeerUser(socket);

/// The name of the Windows service a system install makes for the user
/// with the SID [userSid] (`tsm install --system`, protocol.md 3.3): one
/// per user, which only an administrator can create.
String tomSecretsWindowsServiceName(String userSid) => 'TomSecrets-$userSid';

/// The SID of the virtual account `NT SERVICE\<serviceName>` a Windows
/// service runs as: `S-1-5-80` and the SHA-1 of the upper-cased name in
/// UTF-16LE, read as five little-endian 32-bit numbers (what `sc showsid`
/// shows).
String tomSecretsWindowsServiceSid(String serviceName) =>
    tomLocalWindowsServiceSid(serviceName);

/// Whether a peer running as [peer] answers for this process's user [own]
/// (protocol.md 3.3): the same user, or on Windows the account of the
/// service a system install made for that user
/// ([tomSecretsWindowsServiceName]).
bool tomSecretsPeerIsOwn(Object? peer, Object? own) => tomLocalPeerIsOwn(
  peer,
  own,
  windowsServiceName: tomSecretsWindowsServiceName,
);

/// What a client measures of the endpoint it is about to use (protocol.md
/// 3.3): `exists`, `lstat`, `ownUser`, `peerUser`. The system's,
/// [TomSecretsSystemClientInspector], is the default; a test replaces it.
typedef TomSecretsClientInspector = TomLocalClientInspector;

/// The inspector of this OS.
typedef TomSecretsSystemClientInspector = TomLocalSystemClientInspector;

/// Check 1 of protocol.md 3.3, before a client connects on Linux or macOS:
/// the runtime directory and its `client.sock` are the user's alone. Throws
/// `not_running` when either is missing, `service_untrusted` when either is
/// not the user's own.
void tomSecretsCheckClientFiles(
  TomSecretsEndpoints endpoints,
  TomSecretsClientInspector inspector,
) {
  try {
    tomLocalCheckFiles([
      ('runtime directory', endpoints.directory, 'directory'),
      ('client socket', endpoints.clientSocket!, 'socket'),
    ], inspector: inspector);
  } on TomLocalEndpointMissing catch (missing) {
    throw TomSecretsClientException(
      TomSecretsErrorKind.notRunning,
      'the secrets service is not running: no ${missing.what} '
      '${missing.path}',
    );
  } on TomLocalUntrustedException catch (untrusted) {
    throw tomSecretsUntrustedError((
      reason: untrusted.reason,
      message: untrusted.message,
    ), untrusted.path);
  }
}

/// Check 2 of protocol.md 3.3, once connected and before `hello`: the
/// process answering on [socket] runs as this process's user. Throws
/// `service_untrusted` (`peer_user`) when it does not or cannot be read.
void tomSecretsCheckClientPeer(
  Socket socket,
  TomSecretsClientInspector inspector,
) {
  try {
    tomLocalCheckPeer(
      socket,
      inspector: inspector,
      windowsServiceName: tomSecretsWindowsServiceName,
    );
  } on TomLocalUntrustedException catch (untrusted) {
    throw tomSecretsUntrustedError((
      reason: untrusted.reason,
      message: untrusted.message,
    ), null);
  }
}

// ── The node service (K-A, protocol.md 3.3, 6.29) ───────────────────────

/// **[D]** Whether [environment] names a node service: `TSM_NODE_SERVICE=1`,
/// the service a Kubernetes node runs for its pods, found in the folder
/// `TSM_RUNTIME_DIR` names (`/run/tsm`, a hostPath mounted into the pod).
/// Its folder and socket are root's, and it runs as root.
bool tomSecretsNodeService(Map<String, String> environment) =>
    environment['TSM_NODE_SERVICE'] == '1';

/// **[D]** Check 1 for a node service: the runtime directory is a directory
/// of root's that only root writes, and `client.sock` a socket of root's
/// (open to every user: a pod's program runs as any user). Throws
/// `not_running` when either is missing, `service_untrusted` otherwise.
void tomSecretsCheckNodeFiles(
  TomSecretsEndpoints endpoints,
  TomSecretsClientInspector inspector,
) {
  for (final (what, path, type) in [
    ('runtime directory', endpoints.directory, 'directory'),
    ('client socket', endpoints.clientSocket!, 'socket'),
  ]) {
    if (!inspector.exists(path)) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.notRunning,
        'the node\'s secrets service is not running: no $what $path',
      );
    }
    final facts = inspector.lstat(path);
    final TomSecretsUntrusted? why = facts == null
        ? (
            reason: TomSecretsUntrustedReason.owner,
            message: 'the $what cannot be read',
          )
        : facts.type != type
        ? (
            reason: TomSecretsUntrustedReason.owner,
            message: 'the $what is no $type (${facts.type})',
          )
        : facts.owner != 0
        ? (
            reason: TomSecretsUntrustedReason.owner,
            message: 'the $what belongs to user ${facts.owner}, not to root',
          )
        : type == 'directory' && facts.mode & 0x12 != 0
        ? (
            reason: TomSecretsUntrustedReason.mode,
            message:
                'the $what is writable by others (mode '
                '${(facts.mode & 0x1FF).toRadixString(8)})',
          )
        : null;
    if (why != null) throw tomSecretsUntrustedError(why, path);
  }
}

/// **[D]** Check 2 for a node service: the process answering runs as root.
void tomSecretsCheckNodePeer(
  Socket socket,
  TomSecretsClientInspector inspector,
) {
  final peer =
      inspector.peerUser(socket) ??
      (inspector is TomLocalSystemClientInspector
          ? tomSecretsLinuxPeerUidAcrossPidNamespaces(socket)
          : null);
  if (peer == 0) return;
  throw tomSecretsUntrustedError((
    reason: TomSecretsUntrustedReason.peerUser,
    message: peer == null
        ? 'the user of the process answering cannot be read'
        : 'the process answering runs as user $peer, not as root',
  ), null);
}

/// **[D]** The user the process answering on [socket] runs as, on Linux,
/// also when it runs in another PID namespace: a pod's program asking the
/// node service, which runs in the node's. `SO_PEERCRED` then names no pid
/// (0) but still the user, mapped into this process's user namespace; null
/// elsewhere or when it cannot be read.
int? tomSecretsLinuxPeerUidAcrossPidNamespaces(Socket socket) {
  if (!Platform.isLinux) return null;
  try {
    // SO_PEERCRED (SOL_SOCKET 1, option 17): struct ucred {pid, uid, gid}.
    final raw = socket.getRawOption(RawSocketOption(1, 17, Uint8List(12)));
    return ByteData.sublistView(raw).getUint32(4, Endian.host);
  } on Object {
    return null;
  }
}

/// The client error of [why] (`service_untrusted`, `details.reason`).
TomSecretsClientException tomSecretsUntrustedError(
  TomSecretsUntrusted why,
  String? path,
) => TomSecretsClientException(
  TomSecretsErrorKind.serviceUntrusted,
  'not this user\'s secrets service: ${why.message}'
  '${path == null ? '' : ' ($path)'}; nothing was sent',
  details: {'reason': why.reason.wireName},
);

// ── Windows ──────────────────────────────────────────────────────────────

/// Windows: the PID owning the localhost TCP connection end whose local
/// port is [localPort] and whose remote port is [remotePort]
/// (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_CONNECTIONS`), or null.
int? tomSecretsWindowsTcpOwner({
  required int localPort,
  required int remotePort,
}) => tomLocalWindowsTcpOwner(localPort: localPort, remotePort: remotePort);

/// Windows: the user SID of process [pid]'s token, as a string, or null.
String? tomSecretsWindowsProcessSid(int pid) => tomLocalWindowsProcessSid(pid);

/// Windows: the image path of process [pid], or null.
String? tomSecretsWindowsProcessImage(int pid) =>
    tomLocalWindowsProcessImage(pid);
