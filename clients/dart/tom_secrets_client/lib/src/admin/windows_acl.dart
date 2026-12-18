// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A folder only the user (and SYSTEM) may reach on Windows, through
/// `icacls`: the runtime and the data directory. The calls are
/// `tom_local_service`'s; tsm adds the account of the Windows service its
/// system install makes for the user (`NT SERVICE\TomSecrets-<SID>`), which
/// only an administrator creates and which may be granted beside the user.
library;

import 'package:tom_local_service/tom_local_service.dart';

import '../peer_check.dart'
    show tomSecretsOwnUser, tomSecretsWindowsServiceName;

/// Who [path]'s ACL grants, each account in lower case without its domain
/// (`alice`, `system`, `administrators`).
Future<Set<String>> tomSecretsWindowsGrantees(String path) =>
    tomLocalWindowsGrantees(path);

/// [tomSecretsWindowsGrantees], at once. Throws `FileSystemException` when
/// the ACL cannot be read.
Set<String> tomSecretsWindowsGranteesSync(String path) =>
    tomLocalWindowsGranteesSync(path);

/// The accounts a directory of this user's may grant beside the user and
/// SYSTEM: the account of the service a system install made for this user
/// (`tomsecrets-<sid>`), when this process's user is a SID.
Set<String> tomSecretsWindowsAlso() {
  final own = tomSecretsOwnUser();
  return {if (own is String) tomSecretsWindowsServiceName(own).toLowerCase()};
}

/// Whether [grantees] are only this user and SYSTEM, and the account of
/// the service a system install made for this user
/// (`NT SERVICE\TomSecrets-<SID>`), which only an administrator creates
/// and grants the user's runtime directory (protocol.md 3.3).
bool tomSecretsWindowsUserOnly(Set<String> grantees) =>
    tomLocalWindowsUserOnly(grantees, also: tomSecretsWindowsAlso());

/// Whether [grantees] are only those [allowed] (lower case, as
/// [tomSecretsWindowsGrantees] answers them).
bool tomSecretsWindowsOnly(Set<String> grantees, Set<String> allowed) =>
    tomLocalWindowsOnly(grantees, allowed);

/// Cuts [path]'s inheritance and grants only this user and SYSTEM, both
/// inherited by what is inside; then removes every other account granted
/// explicitly but the account of this user's system-installed service.
/// What is inside, holding inherited grants, follows.
Future<void> tomSecretsRestrictWindowsDirectory(String path) =>
    tomLocalRestrictWindowsDirectory(path, also: tomSecretsWindowsAlso());

/// One entry of a Windows access list: `allow` or deny, the access `mask`,
/// `inherited` or explicit, and the account's `sid`.
typedef TomSecretsWindowsAce = TomLocalWindowsAce;

/// A Windows file's or folder's `owner` and access list (`aces`), read by
/// SID (not by the localized names `icacls` prints).
typedef TomSecretsWindowsAcl = TomLocalWindowsAcl;

/// The SIDs that administer a Windows machine: Administrators, SYSTEM and
/// TrustedInstaller.
const Set<String> tomSecretsWindowsAdminSids = tomLocalWindowsAdminSids;

/// SYSTEM's SID.
const String tomSecretsWindowsSystemSid = tomLocalWindowsSystemSid;

/// The access rights that change a file or folder or what is in it:
/// FILE_WRITE_DATA / ADD_FILE, FILE_APPEND_DATA / ADD_SUBDIRECTORY,
/// FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE,
/// WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const int tomSecretsWindowsWriteRights = tomLocalWindowsWriteRights;

/// Whether only [writers] (SIDs) may change [acl]'s object: its owner is one
/// of them and no allowing entry grants anyone else a write right.
bool tomSecretsWindowsOnlyWriters(
  TomSecretsWindowsAcl acl,
  Set<String> writers,
) => tomLocalWindowsOnlyWriters(acl, writers);

/// Whether [acl] grants only [sids] anything (deny entries aside).
bool tomSecretsWindowsOnlyGranted(TomSecretsWindowsAcl acl, Set<String> sids) =>
    tomLocalWindowsOnlyGranted(acl, sids);

/// [path]'s owner and access list (Windows), or null when it cannot be read.
TomSecretsWindowsAcl? tomSecretsWindowsAclOf(String path) =>
    tomLocalWindowsAclOf(path);
