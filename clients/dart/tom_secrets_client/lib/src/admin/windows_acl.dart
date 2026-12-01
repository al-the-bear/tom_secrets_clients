// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A folder only the user (and SYSTEM) may reach on Windows, through
/// `icacls`: the runtime and the data directory.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import '../peer_check.dart'
    show tomSecretsOwnUser, tomSecretsWindowsServiceName;

/// Who [path]'s ACL grants, each account in lower case without its domain
/// (`alice`, `system`, `administrators`).
Future<Set<String>> tomSecretsWindowsGrantees(String path) async =>
    tomSecretsWindowsGranteesSync(path);

/// [tomSecretsWindowsGrantees], at once. Throws [FileSystemException] when
/// the ACL cannot be read.
Set<String> tomSecretsWindowsGranteesSync(String path) {
  final out = _icaclsSync([path]);
  return {
    for (final line in out.split(RegExp(r'\r?\n')))
      if (line.replaceFirst(path, '').trim().contains(':('))
        line
            .replaceFirst(path, '')
            .trim()
            .split(':(')
            .first
            .split(r'\')
            .last
            .toLowerCase(),
  };
}

/// Whether [grantees] are only this user and SYSTEM, and the account of
/// the service a system install made for this user
/// (`NT SERVICE\TomSecrets-<SID>`), which only an administrator creates
/// and grants the user's runtime directory (protocol.md 3.3).
bool tomSecretsWindowsUserOnly(Set<String> grantees) {
  final user = (Platform.environment['USERNAME'] ?? '').toLowerCase();
  final own = tomSecretsOwnUser();
  final service = own is String
      ? tomSecretsWindowsServiceName(own).toLowerCase()
      : null;
  return grantees.every(
    (g) => g == user || g == 'system' || g == 'system-' || g == service,
  );
}

/// Whether [grantees] are only those [allowed] (lower case, as
/// [tomSecretsWindowsGrantees] answers them).
bool tomSecretsWindowsOnly(Set<String> grantees, Set<String> allowed) =>
    grantees.every(allowed.contains);

/// Cuts [path]'s inheritance and grants only this user and SYSTEM, both
/// inherited by what is inside; then removes every other account granted
/// explicitly. What is inside, holding inherited grants, follows.
Future<void> tomSecretsRestrictWindowsDirectory(String path) async {
  final user = Platform.environment['USERNAME'] ?? '';
  await _icacls([
    path,
    '/inheritance:r',
    '/grant:r',
    '$user:(OI)(CI)F',
    '/grant:r',
    'SYSTEM:(OI)(CI)F',
  ]);
  for (final other in await tomSecretsWindowsGrantees(path)) {
    if (!tomSecretsWindowsUserOnly({other})) {
      await _icacls([path, '/remove:g', other]);
    }
  }
}

// Synchronous for the reason data_directory.dart's commands are.
Future<String> _icacls(List<String> args) async => _icaclsSync(args);

String _icaclsSync(List<String> args) {
  final result = Process.runSync('icacls', args);
  if (result.exitCode != 0) {
    throw FileSystemException(
      'icacls ${args.skip(1).join(' ')} failed: ${result.stderr}',
      args.first,
    );
  }
  return result.stdout as String;
}

/// One entry of a Windows access list: [allow] or deny, the access [mask],
/// [inherited] or explicit, and the account's [sid].
typedef TomSecretsWindowsAce = ({
  bool allow,
  int mask,
  bool inherited,
  String sid,
});

/// A Windows file's or folder's owner and access list, read by SID (not by
/// the localized names `icacls` prints).
typedef TomSecretsWindowsAcl = ({
  String owner,
  List<TomSecretsWindowsAce> aces,
});

/// The SIDs that administer a Windows machine: Administrators, SYSTEM and
/// TrustedInstaller.
const Set<String> tomSecretsWindowsAdminSids = {
  'S-1-5-32-544',
  'S-1-5-18',
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
};

/// SYSTEM's SID.
const String tomSecretsWindowsSystemSid = 'S-1-5-18';

/// The access rights that change a file or folder or what is in it:
/// FILE_WRITE_DATA / ADD_FILE, FILE_APPEND_DATA / ADD_SUBDIRECTORY,
/// FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE,
/// WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const int tomSecretsWindowsWriteRights =
    0x2 |
    0x4 |
    0x10 |
    0x40 |
    0x100 |
    0x10000 |
    0x40000 |
    0x80000 |
    0x10000000 |
    0x40000000;

/// Whether only [writers] (SIDs) may change [acl]'s object: its owner is one
/// of them and no allowing entry grants anyone else a write right.
bool tomSecretsWindowsOnlyWriters(
  TomSecretsWindowsAcl acl,
  Set<String> writers,
) =>
    writers.contains(acl.owner) &&
    acl.aces.every(
      (e) =>
          !e.allow ||
          e.mask & tomSecretsWindowsWriteRights == 0 ||
          writers.contains(e.sid),
    );

/// Whether [acl] grants only [sids] anything (deny entries aside).
bool tomSecretsWindowsOnlyGranted(TomSecretsWindowsAcl acl, Set<String> sids) =>
    acl.aces.every((e) => !e.allow || sids.contains(e.sid));

/// [path]'s owner and access list (Windows), or null when it cannot be read.
TomSecretsWindowsAcl? tomSecretsWindowsAclOf(String path) {
  if (!Platform.isWindows) return null;
  final advapi32 = DynamicLibrary.open('advapi32.dll');
  final kernel32 = DynamicLibrary.open('kernel32.dll');
  final getInfo = advapi32
      .lookupFunction<
        Uint32 Function(
          Pointer<Utf16>,
          Int32,
          Uint32,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
        ),
        int Function(
          Pointer<Utf16>,
          int,
          int,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
        )
      >('GetNamedSecurityInfoW');
  final getAce = advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Uint32, Pointer<Pointer<Uint8>>),
        int Function(Pointer<Void>, int, Pointer<Pointer<Uint8>>)
      >('GetAce');
  final sidToString = advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Utf16>>),
        int Function(Pointer<Void>, Pointer<Pointer<Utf16>>)
      >('ConvertSidToStringSidW');
  final localFree = kernel32
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  String? sidText(Pointer<Void> sid) {
    final out = calloc<Pointer<Utf16>>();
    try {
      if (sidToString(sid, out) == 0) return null;
      final text = out.value.toDartString();
      localFree(out.value.cast());
      return text;
    } finally {
      calloc.free(out);
    }
  }

  final name = path.toNativeUtf16();
  final owner = calloc<Pointer<Void>>();
  final dacl = calloc<Pointer<Void>>();
  final descriptor = calloc<Pointer<Void>>();
  final ace = calloc<Pointer<Uint8>>();
  try {
    // SE_FILE_OBJECT 1; OWNER_SECURITY_INFORMATION 1 | DACL 4.
    if (getInfo(name, 1, 0x5, owner, nullptr, dacl, nullptr, descriptor) != 0) {
      return null;
    }
    try {
      final ownerSid = sidText(owner.value);
      if (ownerSid == null || dacl.value == nullptr) return null;
      // ACL: AclRevision u8, Sbz1 u8, AclSize u16, AceCount u16, Sbz2 u16.
      final count = dacl.value.cast<Uint16>()[2];
      final aces = <TomSecretsWindowsAce>[];
      for (var i = 0; i < count; i++) {
        if (getAce(dacl.value, i, ace) == 0) return null;
        // ACE_HEADER: AceType u8, AceFlags u8, AceSize u16; then for the
        // plain allowed (0) and denied (1) types: Mask u32, SidStart.
        final type = ace.value[0];
        if (type != 0 && type != 1) continue;
        final mask = ace.value.cast<Uint32>()[1];
        final sid = sidText((ace.value + 8).cast());
        if (sid == null) return null;
        aces.add((
          allow: type == 0,
          mask: mask,
          // INHERITED_ACE 0x10.
          inherited: ace.value[1] & 0x10 != 0,
          sid: sid,
        ));
      }
      return (owner: ownerSid, aces: aces);
    } finally {
      localFree(descriptor.value);
    }
  } finally {
    calloc
      ..free(name)
      ..free(owner)
      ..free(dacl)
      ..free(descriptor)
      ..free(ace);
  }
}
