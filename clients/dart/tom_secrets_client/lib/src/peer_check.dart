// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Who answers (protocol.md 3.3 and 6.0): what a client and an admin
/// measure of the endpoint before they send anything, and the judgement of
/// its files. A client checks that the runtime directory and `client.sock`
/// are its user's alone, and that the process answering runs as its user;
/// an admin also checks the executable (`admin/service_trust.dart`).
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha1;
import 'package:ffi/ffi.dart';

import 'discovery.dart';
import 'errors.dart';

/// The error kind of an endpoint that is not this user's service (protocol.md
/// 3.3 and 6.0).
const String tomSecretsServiceUntrusted = 'service_untrusted';

/// Why an endpoint is not trusted (`details.reason`).
enum TomSecretsUntrustedReason {
  /// The runtime directory or the socket belongs to another user, or is no
  /// directory / socket.
  owner('owner'),

  /// The runtime directory or the socket is open to others.
  mode('mode'),

  /// The process answering runs as another user, or cannot be measured.
  peerUser('peer_user'),

  /// The process answering is not the service executable expected here.
  peerExecutable('peer_executable');

  const TomSecretsUntrustedReason(this.wireName);

  /// The reason as `details.reason` carries it.
  final String wireName;
}

/// A file as the check reads it: its owner's numeric id, its permission
/// bits and what it is.
typedef TomSecretsFileFacts = ({int owner, int mode, String type});

/// A verdict against an endpoint: the reason and a sentence for the user.
typedef TomSecretsUntrusted = ({
  TomSecretsUntrustedReason reason,
  String message,
});

/// Why [file] (the [what], on Linux or macOS) is not [ownUser]'s alone, or
/// null when it is: it is a [type] itself (no link to one), belongs to the
/// user and gives group and others nothing.
TomSecretsUntrusted? tomSecretsJudgeFile(
  String what,
  TomSecretsFileFacts? file,
  String type,
  Object? ownUser,
) {
  if (file == null) {
    return (
      reason: TomSecretsUntrustedReason.owner,
      message: 'the $what cannot be read',
    );
  }
  if (file.type != type) {
    return (
      reason: TomSecretsUntrustedReason.owner,
      message: 'the $what is no $type (${file.type})',
    );
  }
  if (ownUser == null || file.owner != ownUser) {
    return (
      reason: TomSecretsUntrustedReason.owner,
      message:
          'the $what belongs to user ${file.owner}, not to this user '
          '($ownUser)',
    );
  }
  if (file.mode & 0x3F != 0) {
    return (
      reason: TomSecretsUntrustedReason.mode,
      message:
          'the $what is open to others (mode '
          '${(file.mode & 0x1FF).toRadixString(8)})',
    );
  }
  return null;
}

/// This process's OS user: a number on Linux and macOS, a SID string on
/// Windows; null when it cannot be read.
Object? tomSecretsOwnUser() {
  try {
    return Platform.isWindows ? tomSecretsWindowsProcessSid(pid) : currentUid();
  } on Object {
    return null;
  }
}

/// The facts of [path] itself (a link is not followed), read with
/// `lstat`, or null when it cannot be read (also when it does not exist).
TomSecretsFileFacts? tomSecretsLstat(String path) {
  final viaCall = _lstatCall(path);
  if (viaCall != _unavailable) return viaCall as TomSecretsFileFacts?;
  return _statCommand(path);
}

const Object _unavailable = Object();

/// `lstat` through the C library: the facts, null when it fails, or
/// [_unavailable] when this platform's layout of `struct stat` is not known
/// here (then the `stat` command reads it).
Object? _lstatCall(String path) {
  if (Platform.isMacOS) {
    // struct stat (64-bit inodes): st_dev i32 @0, st_mode u16 @4,
    // st_nlink u16 @6, st_ino u64 @8, st_uid u32 @16.
    final call = _lookupLstat(['lstat\$INODE64', 'lstat']);
    if (call == null) return _unavailable;
    return _lstatWith(
      path,
      (p, b) => call(p, b),
      modeAt: 4,
      modeBytes: 2,
      uidAt: 16,
    );
  }
  if (Platform.isLinux) {
    final ({int modeAt, int uidAt, int version})? layout =
        switch (Abi.current()) {
          // x86_64: st_dev u64, st_ino u64, st_nlink u64, st_mode u32 @24,
          // st_uid u32 @28.
          Abi.linuxX64 => (modeAt: 24, uidAt: 28, version: 1),
          // The generic layout (aarch64, riscv64): st_dev u64, st_ino u64,
          // st_mode u32 @16, st_nlink u32, st_uid u32 @24.
          Abi.linuxArm64 ||
          Abi.linuxRiscv64 => (modeAt: 16, uidAt: 24, version: 0),
          _ => null,
        };
    if (layout == null) return _unavailable;
    final call = _lookupLstat(['lstat']);
    if (call != null) {
      return _lstatWith(
        path,
        (p, b) => call(p, b),
        modeAt: layout.modeAt,
        modeBytes: 4,
        uidAt: layout.uidAt,
      );
    }
    // glibc before 2.33 exports only __lxstat(version, path, buf).
    final DynamicLibrary libc = DynamicLibrary.process();
    if (!libc.providesSymbol('__lxstat')) return _unavailable;
    final lxstat = libc
        .lookupFunction<
          Int32 Function(Int32, Pointer<Utf8>, Pointer<Uint8>),
          int Function(int, Pointer<Utf8>, Pointer<Uint8>)
        >('__lxstat');
    return _lstatWith(
      path,
      (p, b) => lxstat(layout.version, p, b),
      modeAt: layout.modeAt,
      modeBytes: 4,
      uidAt: layout.uidAt,
    );
  }
  return _unavailable;
}

int Function(Pointer<Utf8>, Pointer<Uint8>)? _lookupLstat(List<String> names) {
  final libc = DynamicLibrary.process();
  for (final name in names) {
    if (libc.providesSymbol(name)) {
      return libc.lookupFunction<
        Int32 Function(Pointer<Utf8>, Pointer<Uint8>),
        int Function(Pointer<Utf8>, Pointer<Uint8>)
      >(name);
    }
  }
  return null;
}

TomSecretsFileFacts? _lstatWith(
  String path,
  int Function(Pointer<Utf8>, Pointer<Uint8>) call, {
  required int modeAt,
  required int modeBytes,
  required int uidAt,
}) {
  final name = path.toNativeUtf8();
  final buf = calloc<Uint8>(512);
  try {
    if (call(name, buf) != 0) return null;
    final data = ByteData.sublistView(buf.asTypedList(512));
    final raw = modeBytes == 2
        ? data.getUint16(modeAt, Endian.host)
        : data.getUint32(modeAt, Endian.host);
    return (
      owner: data.getUint32(uidAt, Endian.host),
      mode: raw & 0xFFF,
      type: _typeOf(raw),
    );
  } finally {
    calloc
      ..free(name)
      ..free(buf);
  }
}

String _typeOf(int raw) => switch (raw & 0xF000) {
  // S_IFMT: S_IFDIR 0x4000, S_IFSOCK 0xC000, S_IFLNK 0xA000, S_IFREG 0x8000.
  0x4000 => 'directory',
  0xC000 => 'socket',
  0xA000 => 'link',
  0x8000 => 'file',
  _ => 'other',
};

/// Owner, permission bits and type (`directory`, `socket`, `link`, `file`,
/// `other`) of each of [paths] itself (a link is not followed,
/// [tomSecretsLstat]); a path that cannot be read is left out.
Map<String, TomSecretsFileFacts> tomSecretsStatFiles(List<String> paths) => {
  for (final path in paths) path: ?tomSecretsLstat(path),
};

/// [path] read with the `stat` command, where `lstat` cannot be called
/// here; null when it cannot be read.
TomSecretsFileFacts? _statCommand(String path) {
  // Why synchronous: see data_directory.dart. The raw mode in hex, not the
  // type in words: those follow the user's language.
  final result = Process.runSync(
    'stat',
    Platform.isMacOS ? ['-f', '%u %Xp', path] : ['-c', '%u %f', path],
  );
  if (result.exitCode != 0) return null;
  return tomSecretsParseStat((result.stdout as String).trim());
}

/// A line `<uid> <raw mode in hex>` of `stat` (`st_mode`: the file type
/// and the permission bits) as the facts, or null.
TomSecretsFileFacts? tomSecretsParseStat(String line) {
  final parts = line.split(RegExp(r'\s+'));
  if (parts.length != 2) return null;
  final owner = int.tryParse(parts[0]);
  final raw = int.tryParse(parts[1], radix: 16);
  if (owner == null || raw == null) return null;
  return (owner: owner, mode: raw & 0xFFF, type: _typeOf(raw));
}

/// The OS user of the process at the other end of [socket], a connection
/// this process opened: a number on Linux and macOS (a Unix domain socket:
/// `SO_PEERCRED`, `LOCAL_PEERCRED`), a SID string on Windows (a localhost
/// TCP connection: the owner of its other end, `GetExtendedTcpTable`, and
/// its token's user); null when the OS names none.
Object? tomSecretsPeerUser(Socket socket) {
  try {
    if (Platform.isLinux) {
      // SO_PEERCRED (SOL_SOCKET 1, option 17): struct ucred {pid, uid, gid}.
      final raw = socket.getRawOption(RawSocketOption(1, 17, Uint8List(12)));
      final data = ByteData.sublistView(raw);
      if (data.getInt32(0, Endian.host) <= 0) return null;
      return data.getUint32(4, Endian.host);
    }
    if (Platform.isMacOS) {
      // LOCAL_PEERCRED (SOL_LOCAL 0, option 1): struct xucred {cr_version,
      // cr_uid, ...}.
      final cred = socket.getRawOption(RawSocketOption(0, 1, Uint8List(76)));
      return ByteData.sublistView(cred).getUint32(4, Endian.host);
    }
    if (Platform.isWindows) {
      final owner = tomSecretsWindowsTcpOwner(
        localPort: socket.remotePort,
        remotePort: socket.port,
      );
      return owner == null ? null : tomSecretsWindowsProcessSid(owner);
    }
  } on Object {
    return null;
  }
  return null;
}

/// The name of the Windows service a system install makes for the user
/// with the SID [userSid] (`tsm install --system`, protocol.md 3.3): one
/// per user, which only an administrator can create.
String tomSecretsWindowsServiceName(String userSid) => 'TomSecrets-$userSid';

/// The SID of the virtual account `NT SERVICE\<serviceName>` a Windows
/// service runs as: `S-1-5-80` and the SHA-1 of the upper-cased name in
/// UTF-16LE, read as five little-endian 32-bit numbers (what `sc showsid`
/// shows).
String tomSecretsWindowsServiceSid(String serviceName) {
  final units = serviceName.toUpperCase().codeUnits;
  final bytes = Uint8List(units.length * 2);
  for (var i = 0; i < units.length; i++) {
    bytes[2 * i] = units[i] & 0xff;
    bytes[2 * i + 1] = units[i] >> 8;
  }
  final digest = ByteData.sublistView(
    Uint8List.fromList(sha1.convert(bytes).bytes),
  );
  return 'S-1-5-80-${[for (var i = 0; i < 5; i++) digest.getUint32(4 * i, Endian.little)].join('-')}';
}

/// Whether a peer running as [peer] answers for this process's user [own]
/// (protocol.md 3.3): the same user, or on Windows the account of the
/// service a system install made for that user
/// ([tomSecretsWindowsServiceName]).
bool tomSecretsPeerIsOwn(Object? peer, Object? own) {
  if (peer == null || own == null) return false;
  if (peer == own) return true;
  return own is String &&
      peer is String &&
      own.startsWith('S-1-5-') &&
      peer == tomSecretsWindowsServiceSid(tomSecretsWindowsServiceName(own));
}

/// What a client measures of the endpoint it is about to use (protocol.md
/// 3.3). The system's, [TomSecretsSystemClientInspector], is the default;
/// a test replaces it.
abstract interface class TomSecretsClientInspector {
  /// Whether [path] exists (a link counts, whatever it points to).
  bool exists(String path);

  /// The facts of [path] itself, or null when it cannot be read.
  TomSecretsFileFacts? lstat(String path);

  /// This process's OS user (a number, or a SID string on Windows).
  Object? ownUser();

  /// The OS user of the process at the other end of [socket], or null.
  Object? peerUser(Socket socket);
}

/// The inspector of this OS.
final class TomSecretsSystemClientInspector
    implements TomSecretsClientInspector {
  /// The inspector.
  const TomSecretsSystemClientInspector();

  @override
  bool exists(String path) =>
      FileSystemEntity.typeSync(path, followLinks: false) !=
      FileSystemEntityType.notFound;

  @override
  TomSecretsFileFacts? lstat(String path) => tomSecretsLstat(path);

  @override
  Object? ownUser() => tomSecretsOwnUser();

  @override
  Object? peerUser(Socket socket) => tomSecretsPeerUser(socket);
}

/// Check 1 of protocol.md 3.3, before a client connects on Linux or macOS:
/// the runtime directory and its `client.sock` are the user's alone. Throws
/// `not_running` when either is missing, `service_untrusted` when either is
/// not the user's own.
void tomSecretsCheckClientFiles(
  TomSecretsEndpoints endpoints,
  TomSecretsClientInspector inspector,
) {
  final own = inspector.ownUser();
  for (final (what, path, type) in [
    ('runtime directory', endpoints.directory, 'directory'),
    ('client socket', endpoints.clientSocket!, 'socket'),
  ]) {
    if (!inspector.exists(path)) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.notRunning,
        'the secrets service is not running: no $what $path',
      );
    }
    final why = tomSecretsJudgeFile(what, inspector.lstat(path), type, own);
    if (why != null) throw tomSecretsUntrustedError(why, path);
  }
}

/// Check 2 of protocol.md 3.3, once connected and before `hello`: the
/// process answering on [socket] runs as this process's user. Throws
/// `service_untrusted` (`peer_user`) when it does not or cannot be read.
void tomSecretsCheckClientPeer(
  Socket socket,
  TomSecretsClientInspector inspector,
) {
  final own = inspector.ownUser();
  final peer = inspector.peerUser(socket);
  if (tomSecretsPeerIsOwn(peer, own)) return;
  throw tomSecretsUntrustedError((
    reason: TomSecretsUntrustedReason.peerUser,
    message: peer == null
        ? 'the user of the process answering cannot be read'
        : 'the process answering runs as user $peer, not as this user '
              '($own)',
  ), null);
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

const int _processQueryLimitedInformation = 0x1000;

DynamicLibrary get _kernel32 => DynamicLibrary.open('kernel32.dll');
DynamicLibrary get _advapi32 => DynamicLibrary.open('advapi32.dll');

int _openProcess(int access, int pid) =>
    _kernel32.lookupFunction<
      IntPtr Function(Uint32, Int32, Uint32),
      int Function(int, int, int)
    >('OpenProcess')(access, 0, pid);

void _closeHandle(int handle) =>
    _kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
      'CloseHandle',
    )(handle);

/// Windows: the PID owning the localhost TCP connection end whose local
/// port is [localPort] and whose remote port is [remotePort]
/// (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_CONNECTIONS`), or null.
int? tomSecretsWindowsTcpOwner({
  required int localPort,
  required int remotePort,
}) {
  final getTable = DynamicLibrary.open('iphlpapi.dll')
      .lookupFunction<
        Uint32 Function(
          Pointer<Void>,
          Pointer<Uint32>,
          Int32,
          Uint32,
          Uint32,
          Uint32,
        ),
        int Function(Pointer<Void>, Pointer<Uint32>, int, int, int, int)
      >('GetExtendedTcpTable');
  const afInet = 2;
  const ownerPidConnections = 4;
  final size = calloc<Uint32>();
  try {
    getTable(nullptr, size, 0, afInet, ownerPidConnections, 0);
    final buf = calloc<Uint8>(size.value + 1024);
    try {
      size.value += 1024;
      if (getTable(buf.cast(), size, 0, afInet, ownerPidConnections, 0) != 0) {
        return null;
      }
      final data = ByteData.sublistView(buf.asTypedList(size.value));
      final count = data.getUint32(0, Endian.little);
      int port(int dw) => ((dw & 0xff) << 8) | ((dw >> 8) & 0xff);
      for (var r = 0; r < count; r++) {
        // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr,
        // remotePort, owningPid; 24 bytes.
        final o = 4 + r * 24;
        if (port(data.getUint32(o + 8, Endian.little)) == localPort &&
            port(data.getUint32(o + 16, Endian.little)) == remotePort) {
          return data.getUint32(o + 20, Endian.little);
        }
      }
      return null;
    } finally {
      calloc.free(buf);
    }
  } finally {
    calloc.free(size);
  }
}

/// Windows: the user SID of process [pid]'s token, as a string, or null.
String? tomSecretsWindowsProcessSid(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return null;
  final openToken = _advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
        int Function(int, int, Pointer<IntPtr>)
      >('OpenProcessToken');
  final getInfo = _advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Int32, Pointer<Void>, Uint32, Pointer<Uint32>),
        int Function(int, int, Pointer<Void>, int, Pointer<Uint32>)
      >('GetTokenInformation');
  final toString = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Utf16>>),
        int Function(Pointer<Void>, Pointer<Pointer<Utf16>>)
      >('ConvertSidToStringSidW');
  final localFree = _kernel32
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  final token = calloc<IntPtr>();
  final buf = calloc<Uint8>(256);
  final length = calloc<Uint32>();
  final text = calloc<Pointer<Utf16>>();
  try {
    if (openToken(handle, 0x0008, token) == 0) return null; // TOKEN_QUERY
    try {
      // TokenUser (1): TOKEN_USER {SID_AND_ATTRIBUTES {PSID, attributes}}.
      if (getInfo(token.value, 1, buf.cast(), 256, length) == 0) return null;
      final sid = buf.cast<Pointer<Void>>().value;
      if (toString(sid, text) == 0) return null;
      final result = text.value.toDartString();
      localFree(text.value.cast());
      return result;
    } finally {
      _closeHandle(token.value);
    }
  } finally {
    _closeHandle(handle);
    calloc
      ..free(token)
      ..free(buf)
      ..free(length)
      ..free(text);
  }
}

/// Windows: the image path of process [pid], or null.
String? tomSecretsWindowsProcessImage(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return null;
  final query = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<Utf16>, Pointer<Uint32>),
        int Function(int, int, Pointer<Utf16>, Pointer<Uint32>)
      >('QueryFullProcessImageNameW');
  final buf = calloc<Uint16>(32768);
  final size = calloc<Uint32>()..value = 32768;
  try {
    if (query(handle, 0, buf.cast(), size) == 0) return null;
    return buf.cast<Utf16>().toDartString(length: size.value);
  } finally {
    _closeHandle(handle);
    calloc
      ..free(buf)
      ..free(size);
  }
}
