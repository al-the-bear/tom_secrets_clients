// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The system install of the service on a shared server (`tsm install
/// --system`), and the record of the install the programs of every user
/// read to find and expect that service:
///
/// - Linux: the service installed root-owned and set-group-ID to
///   [tomSecretsSystemGroup], which alone reaches the directory of the
///   identity keys; it runs as the user who starts it;
/// - Windows: one Windows service per user, under a virtual account of its
///   own (`NT SERVICE\TomSecrets-<user SID>`), started by the service
///   control manager through the service host, with a setup of its own in
///   a folder only that account and SYSTEM reach.
library;

import 'dart:convert';
import 'dart:io';

import '../peer_check.dart'
    show tomSecretsWindowsServiceName, tomSecretsWindowsServiceSid;
import 'service_trust.dart' show tomSecretsStatFiles;
import 'windows_acl.dart';

/// The group the system-installed service runs with (set-group-ID): the
/// only one that reaches [tomSecretsSystemIdentityDirectory].
const String tomSecretsSystemGroup = 'tsm-identity';

/// Where a system install puts the service and `tsm` (`bin/`, `lib/`).
const String tomSecretsSystemPrefix = '/opt/tom-secrets-manager';

/// The directory of the system-installed service's identity keys, one per
/// user (`<uid>.json`): root's, of [tomSecretsSystemGroup], mode 2770, so
/// no user reaches it, the installed service does.
const String tomSecretsSystemIdentityDirectory =
    '/var/lib/tom-secrets-manager/identity';

/// The record of a system install, root's and readable by everyone.
const String tomSecretsSystemRecord = '/etc/tom-secrets-manager/system.json';

/// Where a system install links `tsm` for every user.
const String tomSecretsSystemTsmLink = '/usr/local/bin/tsm';

/// The folder of a Windows system install: its record ([tomSecretsWindowsSystemRecordName]) and
/// one folder per user, the data directory of that user's service
/// (`%ProgramData%\Tom Secrets Manager`).
String tomSecretsWindowsSystemFolder([Map<String, String>? environment]) =>
    '${_withoutSeparator((environment ?? Platform.environment)['ProgramData'] ?? r'C:\ProgramData')}'
    r'\Tom Secrets Manager';

/// Where a Windows system install puts the programs
/// (`%ProgramFiles%\Tom Secrets Manager`, the tools in `bin`).
String tomSecretsWindowsSystemPrefix([Map<String, String>? environment]) =>
    '${_withoutSeparator((environment ?? Platform.environment)['ProgramFiles'] ?? r'C:\Program Files')}'
    r'\Tom Secrets Manager';

/// The service host's log of the system-installed service of [user]
/// (`<folder>\\logs\\<service>.log`), readable by the user and the
/// administrators.
String tomSecretsWindowsServiceLog(
  TomSecretsSystemUser user, [
  Map<String, String>? environment,
]) =>
    '${tomSecretsWindowsSystemFolder(environment)}\\logs\\${user.service}.log';

/// The record's name in [tomSecretsWindowsSystemFolder].
const String tomSecretsWindowsSystemRecordName = 'system.json';

/// The Windows service host the service control manager starts
/// (`tom_secrets_service_host`), beside the service.
const String tomSecretsServiceHostExecutable = 'tom-secrets-service-host.exe';

String _withoutSeparator(String path) =>
    path.endsWith(r'\') ? path.substring(0, path.length - 1) : path;

/// A user a Windows system install serves: the Windows service made for
/// [sid], its account's SID, and where its data and the user's runtime
/// directory are.
final class TomSecretsSystemUser {
  /// The user [sid] ([name]) and the service's folders.
  TomSecretsSystemUser({
    required this.sid,
    required this.name,
    required this.dataDirectory,
    required this.runtimeDirectory,
  });

  /// From the record's JSON; null when it is not one.
  static TomSecretsSystemUser? fromJson(Object? json) {
    if (json is! Map ||
        json['sid'] is! String ||
        json['dataDirectory'] is! String ||
        json['runtimeDirectory'] is! String) {
      return null;
    }
    return TomSecretsSystemUser(
      sid: json['sid'] as String,
      name: '${json['name'] ?? ''}',
      dataDirectory: json['dataDirectory'] as String,
      runtimeDirectory: json['runtimeDirectory'] as String,
    );
  }

  /// The user's SID.
  final String sid;

  /// The user's account name, for people.
  final String name;

  /// The data directory of the user's service, its account's and SYSTEM's
  /// alone.
  final String dataDirectory;

  /// The user's runtime directory, which the service's account may write.
  final String runtimeDirectory;

  /// The Windows service's name.
  String get service => tomSecretsWindowsServiceName(sid);

  /// The service's account (`NT SERVICE\<service>`).
  String get account => 'NT SERVICE\\$service';

  /// The SID of the service's account.
  String get serviceSid => tomSecretsWindowsServiceSid(service);

  /// The service's bootstrap.
  String get bootstrapPath => '$dataDirectory\\bootstrap.yaml';

  /// The service's key store (`tsm pair --system` writes it, the service
  /// reads it): its own keys in place of the user's keychain.
  String get keyStorePath => '$dataDirectory\\keys.json';

  /// The record's JSON.
  Map<String, Object?> toJson() => {
    'sid': sid,
    'name': name,
    'service': service,
    'serviceSid': serviceSid,
    'dataDirectory': dataDirectory,
    'runtimeDirectory': runtimeDirectory,
  };
}

/// A system install as its record says.
final class TomSecretsSystemInstall {
  /// An install of [version] with [prefix] holding the service.
  const TomSecretsSystemInstall({
    required this.prefix,
    required this.version,
    required this.installed,
    this.group = tomSecretsSystemGroup,
    this.identityDirectory = tomSecretsSystemIdentityDirectory,
    this.windows = false,
    this.users = const [],
  });

  /// From the record's JSON; null when it is not one.
  static TomSecretsSystemInstall? fromJson(Object? json) {
    if (json is! Map || json['prefix'] is! String) return null;
    final users = json['users'];
    return TomSecretsSystemInstall(
      prefix: json['prefix'] as String,
      version: '${json['version'] ?? ''}',
      installed:
          DateTime.tryParse('${json['installed']}')?.toUtc() ??
          DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      group: json['group'] as String? ?? tomSecretsSystemGroup,
      identityDirectory:
          json['identityDirectory'] as String? ??
          tomSecretsSystemIdentityDirectory,
      windows: json['platform'] == 'windows',
      users: [
        if (users is List)
          for (final u in users) ?TomSecretsSystemUser.fromJson(u),
      ],
    );
  }

  /// The system install of this machine, or null: only from a record no one
  /// but the administrators may write (a record any user could write would
  /// let them name the service every program expects). Linux: root's, not
  /// writable by group or others. Windows: the record and its folder owned
  /// by and writable only by Administrators, SYSTEM or TrustedInstaller.
  static TomSecretsSystemInstall? read({
    String? path,
    bool requireRoot = true,
  }) {
    final windows = Platform.isWindows;
    if (!Platform.isLinux && !windows && requireRoot) return null;
    final record =
        path ??
        (windows
            ? '${tomSecretsWindowsSystemFolder()}\\'
                  '$tomSecretsWindowsSystemRecordName'
            : tomSecretsSystemRecord);
    final file = File(record);
    if (!file.existsSync()) return null;
    if (requireRoot) {
      if (windows) {
        for (final p in [record, file.parent.path]) {
          final acl = tomSecretsWindowsAclOf(p);
          if (acl == null ||
              !tomSecretsWindowsOnlyWriters(acl, tomSecretsWindowsAdminSids)) {
            return null;
          }
        }
      } else {
        final facts = tomSecretsStatFiles([record])[record];
        if (facts == null ||
            facts.owner != 0 ||
            facts.type != 'file' ||
            facts.mode & 0x12 != 0) {
          return null;
        }
      }
    }
    try {
      return fromJson(jsonDecode(file.readAsStringSync()));
    } on FormatException {
      return null;
    }
  }

  /// Windows: the install runs one service per user ([users]).
  final bool windows;

  /// Windows: the users served.
  final List<TomSecretsSystemUser> users;

  /// Windows: the entry of the user [sid], or null.
  TomSecretsSystemUser? userFor(Object? sid) {
    for (final u in users) {
      if (u.sid == sid) return u;
    }
    return null;
  }

  /// Windows: the entry whose service runs as the account [serviceSid], or
  /// null.
  TomSecretsSystemUser? userOfService(Object? serviceSid) {
    for (final u in users) {
      if (u.serviceSid == serviceSid) return u;
    }
    return null;
  }

  /// The folder of `bin/` and `lib/`.
  final String prefix;

  /// The version installed.
  final String version;

  /// When it was installed.
  final DateTime installed;

  /// The group of the service.
  final String group;

  /// The directory of the identity keys.
  final String identityDirectory;

  /// The service executable.
  String get serviceExecutable => windows
      ? '$prefix\\bin\\tom_secrets_service.exe'
      : '$prefix/bin/tom_secrets_service';

  /// `tsm` beside it.
  String get tsmExecutable =>
      windows ? '$prefix\\bin\\tsm.exe' : '$prefix/bin/tsm';

  /// Windows: the service host beside it.
  String get hostExecutable => '$prefix\\bin\\$tomSecretsServiceHostExecutable';

  /// The record's JSON.
  Map<String, Object?> toJson() => windows
      ? {
          'platform': 'windows',
          'version': version,
          'prefix': prefix,
          'installed': installed.toUtc().toIso8601String(),
          'users': [for (final u in users) u.toJson()],
        }
      : {
          'version': version,
          'prefix': prefix,
          'group': group,
          'identityDirectory': identityDirectory,
          'installed': installed.toUtc().toIso8601String(),
        };
}
