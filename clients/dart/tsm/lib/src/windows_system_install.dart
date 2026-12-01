// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm install --system`, `tsm uninstall --system` and `tsm pair --system`
/// on Windows (as an administrator): one Windows service per user, named
/// `TomSecrets-<user SID>`, running as its virtual account
/// `NT SERVICE\TomSecrets-<user SID>` through the service host, with a
/// setup of its own (bootstrap, key store, identity key) in
/// `%ProgramData%\Tom Secrets Manager\<user SID>`, which only that account
/// and SYSTEM reach: the user's own programs reach none of its secrets.
///
/// Every step is listed before it runs (`--plan` lists them and changes
/// nothing). The access lists are set by SID (`tsmWindowsSecure`), so the
/// names Windows shows in its own language never matter.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'system_install.dart' show TsmInstallStep;
import 'windows_security.dart';

/// The account rights the service's account needs beyond a virtual
/// account's: SeDebugPrivilege, so it can measure the programs of the user
/// it serves, which run as another account.
const List<String> tsmWindowsServiceRights = ['SeDebugPrivilege'];

/// The privileges an administrator enables to set owners and access lists
/// of folders that are not its own.
const List<String> tsmWindowsOwnerPrivileges = [
  'SeRestorePrivilege',
  'SeTakeOwnershipPrivilege',
];

/// The SDDL of the install's folder `%ProgramData%\Tom Secrets Manager`:
/// the administrators' (Administrators, SYSTEM full control), every user
/// may read; nobody else writes the record.
const String tsmWindowsSystemFolderSddl =
    'O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)';

/// The SDDL of a user's data folder: the service's account's and SYSTEM's
/// alone; with [administrators] the administrators may write too (while
/// `tsm pair --system` sets it up).
String tsmWindowsDataSddl(String accountSid, {bool administrators = false}) =>
    'O:${administrators ? 'BA' : accountSid}D:P(A;OICI;FA;;;$accountSid)'
    '(A;OICI;FA;;;SY)${administrators ? '(A;OICI;FA;;;BA)' : ''}';

/// The SDDL of the user's runtime directory with a system install: the
/// user's and SYSTEM's, and the service's account may write it (its port
/// files); without [accountSid], the user's and SYSTEM's alone.
String tsmWindowsRuntimeSddl(String userSid, String? accountSid) =>
    'O:${userSid}D:P(A;OICI;FA;;;$userSid)(A;OICI;FA;;;SY)'
    '${accountSid == null ? '' : '(A;OICI;0x1301bf;;;$accountSid)'}';

/// The SDDL of the service host's log of a user's service: the
/// administrators', the service's account writes it, the user reads it.
String tsmWindowsLogSddl(String userSid, String accountSid) =>
    'O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x12019f;;;$accountSid)'
    '(A;;0x120089;;;$userSid)';

/// The service's own access list (`sc.exe sdset`): Windows' default, and
/// the user it serves may query, start and stop it.
String tsmWindowsServiceSddl(String userSid) =>
    'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
    '(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
    '(A;;CCLCSWRPWPDTLOCRRC;;;$userSid)';

/// A Windows user the install serves, as the machine knows them.
typedef TsmWindowsUser = ({String sid, String name, String profile});

/// The entry of [user] in an install under [folder].
TomSecretsSystemUser tsmWindowsSystemUser(TsmWindowsUser user, String folder) =>
    TomSecretsSystemUser(
      sid: user.sid,
      name: user.name,
      dataDirectory: '$folder\\${user.sid}',
      runtimeDirectory:
          '${user.profile}\\AppData\\Local\\TomSecretsManager\\run',
    );

/// The `sc.exe` arguments that register [entry]'s service, run by the host
/// in [prefix].
List<String> tsmWindowsServiceCreate(
  TomSecretsSystemUser entry,
  String prefix,
  String log, {
  required bool exists,
}) => [
  'sc.exe',
  if (exists) 'config' else 'create',
  entry.service,
  'binPath=',
  '"$prefix\\bin\\$tomSecretsServiceHostExecutable" ${entry.service} '
      '"${entry.bootstrapPath}" "$log"',
  'obj=',
  entry.account,
  'start=',
  'auto',
  'DisplayName=',
  'Tom Secrets Manager (${entry.name})',
];

/// The steps that install, or update, the system service of [user] from
/// the tools in [tools] (`tsm.exe`, `tom_secrets_service.exe`, the service
/// host and what else the release's `tsm/bin` holds), as [version].
/// [existing] is the record there is, [serviceExists] whether the Windows
/// service is registered already; [environment] names `ProgramData` and
/// `ProgramFiles`. [apps] are the manager apps the installed service
/// admits (with the browser host and passkey plugin of their tools folder),
/// written to `install.json` above its `bin`, where the service reads them
/// (an app installed elsewhere, e.g. its MSIX package); none, no file.
List<TsmInstallStep> tsmWindowsSystemInstallPlan({
  required String tools,
  required String version,
  required DateTime now,
  required TsmWindowsUser user,
  required TomSecretsSystemInstall? existing,
  required bool serviceExists,
  Map<String, String>? environment,
  List<String> apps = const [],
}) {
  final folder = tomSecretsWindowsSystemFolder(environment);
  final prefix = tomSecretsWindowsSystemPrefix(environment);
  final entry = tsmWindowsSystemUser(user, folder);
  final account = entry.serviceSid;
  final log = tomSecretsWindowsServiceLog(entry, environment);
  final record = TomSecretsSystemInstall(
    prefix: prefix,
    version: version,
    installed: now,
    windows: true,
    users: [
      for (final u in existing?.users ?? const <TomSecretsSystemUser>[])
        if (u.sid != entry.sid) u,
      entry,
    ],
  );
  final recordPath = '$folder\\$tomSecretsWindowsSystemRecordName';
  return [
    if (serviceExists) ...[
      TsmInstallStep('stop the service', [
        'sc.exe',
        'stop',
        entry.service,
      ], optional: true),
      TsmInstallStep.action(
        'wait for it to stop',
        'wait until ${entry.service} has stopped',
        () => tsmWindowsWaitStopped(entry.service),
        optional: true,
      ),
    ],
    TsmInstallStep.action(
      'copy the programs',
      'copy $tools to $prefix\\bin',
      () async => tsmCopyTools(tools, '$prefix\\bin'),
    ),
    if (apps.isNotEmpty)
      TsmInstallStep.write(
        'name the manager apps it admits',
        '$prefix\\$tomSecretsUserInstallRecord',
        '${const JsonEncoder.withIndent('  ').convert({'apps': apps})}\n',
      ),
    TsmInstallStep.action(
      'make the install\'s folder the administrators\'',
      'secure $folder: $tsmWindowsSystemFolderSddl',
      () async {
        Directory('$folder\\logs').createSync(recursive: true);
        tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
        tsmWindowsSecure(folder, tsmWindowsSystemFolderSddl);
      },
    ),
    TsmInstallStep(
      'register the service under its own account',
      tsmWindowsServiceCreate(entry, prefix, log, exists: serviceExists),
    ),
    TsmInstallStep('describe it', [
      'sc.exe',
      'description',
      entry.service,
      'The Tom Secrets Manager\'s secrets service for ${entry.name}',
    ], optional: true),
    TsmInstallStep('let it restart after a failure', [
      'sc.exe',
      'failure',
      entry.service,
      'reset=',
      '86400',
      'actions=',
      'restart/60000/restart/60000//0',
    ], optional: true),
    TsmInstallStep('let it restart after a failure', [
      'sc.exe',
      'failureflag',
      entry.service,
      '1',
    ], optional: true),
    TsmInstallStep('let ${entry.name} start and stop it', [
      'sc.exe',
      'sdset',
      entry.service,
      tsmWindowsServiceSddl(entry.sid),
    ]),
    for (final right in tsmWindowsServiceRights)
      TsmInstallStep.action(
        'grant its account $right (it measures ${entry.name}\'s programs)',
        'grant ${entry.account} ($account) $right',
        () async => tsmWindowsAccountRight(account, right, add: true),
      ),
    TsmInstallStep.action(
      'make its data folder its account\'s and SYSTEM\'s alone',
      'secure ${entry.dataDirectory}: ${tsmWindowsDataSddl(account)}',
      () async {
        Directory(entry.dataDirectory).createSync(recursive: true);
        tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
        tsmWindowsSecure(
          entry.dataDirectory,
          tsmWindowsDataSddl(account),
          childrenOwner: true,
        );
      },
    ),
    TsmInstallStep.action(
      'let its account write ${entry.name}\'s runtime directory',
      'secure ${entry.runtimeDirectory}: '
          '${tsmWindowsRuntimeSddl(entry.sid, account)}',
      () async {
        Directory(entry.runtimeDirectory).createSync(recursive: true);
        tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
        tsmWindowsSecure(
          entry.runtimeDirectory,
          tsmWindowsRuntimeSddl(entry.sid, account),
          childrenOwner: true,
        );
      },
    ),
    TsmInstallStep.action(
      'make its log, which ${entry.name} reads',
      'secure $log: ${tsmWindowsLogSddl(entry.sid, account)}',
      () async {
        final file = File(log);
        if (!file.existsSync()) file.createSync(recursive: true);
        tsmWindowsSecure(log, tsmWindowsLogSddl(entry.sid, account));
      },
    ),
    TsmInstallStep.write(
      'write the record',
      recordPath,
      '${const JsonEncoder.withIndent('  ').convert(record.toJson())}\n',
    ),
    TsmInstallStep.action(
      'make the record the administrators\'',
      'secure $recordPath: O:BA, inherited from $folder',
      () async => tsmWindowsSecure(
        recordPath,
        'O:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)',
      ),
    ),
    if (serviceExists)
      TsmInstallStep('start it again', [
        'sc.exe',
        'start',
        entry.service,
      ], optional: true),
  ];
}

/// The steps that remove the system service of [entry]; the programs and
/// the record go with the last user. With [purge] its data folder (the
/// service's keys and identity) and log go too.
List<TsmInstallStep> tsmWindowsSystemUninstallPlan({
  required TomSecretsSystemUser entry,
  required TomSecretsSystemInstall install,
  required bool purge,
  Map<String, String>? environment,
}) {
  final folder = tomSecretsWindowsSystemFolder(environment);
  final recordPath = '$folder\\$tomSecretsWindowsSystemRecordName';
  final others = [
    for (final u in install.users)
      if (u.sid != entry.sid) u,
  ];
  final log = tomSecretsWindowsServiceLog(entry, environment);
  return [
    TsmInstallStep('stop the service', [
      'sc.exe',
      'stop',
      entry.service,
    ], optional: true),
    TsmInstallStep.action(
      'wait for it to stop',
      'wait until ${entry.service} has stopped',
      () => tsmWindowsWaitStopped(entry.service),
      optional: true,
    ),
    TsmInstallStep('remove the service', ['sc.exe', 'delete', entry.service]),
    TsmInstallStep.action(
      'remove its account\'s profile (it holds no secret)',
      'remove the profile of ${entry.account} (${entry.serviceSid})',
      () async => tsmWindowsDeleteProfile(entry.serviceSid),
      optional: true,
    ),
    for (final right in tsmWindowsServiceRights)
      TsmInstallStep.action(
        'take $right from its account',
        'remove $right from ${entry.account}',
        () async => tsmWindowsAccountRight(entry.serviceSid, right, add: false),
        optional: true,
      ),
    TsmInstallStep.action(
      'make ${entry.name}\'s runtime directory the user\'s alone again',
      'secure ${entry.runtimeDirectory}: '
          '${tsmWindowsRuntimeSddl(entry.sid, null)}',
      () async {
        if (!Directory(entry.runtimeDirectory).existsSync()) return;
        tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
        tsmWindowsSecure(
          entry.runtimeDirectory,
          tsmWindowsRuntimeSddl(entry.sid, null),
        );
      },
      optional: true,
    ),
    if (purge) ...[
      TsmInstallStep.action(
        'remove its data folder (its keys and identity)',
        'remove ${entry.dataDirectory}',
        () async {
          final dir = Directory(entry.dataDirectory);
          if (!dir.existsSync()) return;
          tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
          // The administrators take it over to remove it.
          tsmWindowsSecure(
            entry.dataDirectory,
            'O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)',
            childrenOwner: true,
          );
          dir.deleteSync(recursive: true);
        },
      ),
      TsmInstallStep.action('remove its log', 'remove $log', () async {
        final file = File(log);
        if (file.existsSync()) file.deleteSync();
      }, optional: true),
    ],
    if (others.isEmpty) ...[
      TsmInstallStep.action(
        'remove the record',
        'remove $recordPath',
        () async {
          final file = File(recordPath);
          if (file.existsSync()) file.deleteSync();
        },
      ),
      TsmInstallStep.action(
        'remove the programs',
        'remove ${install.prefix}',
        () async {
          final dir = Directory(install.prefix);
          if (dir.existsSync()) dir.deleteSync(recursive: true);
        },
        optional: true,
      ),
      TsmInstallStep.action(
        'remove the install\'s folder when nothing is left in it',
        'remove $folder\\logs and $folder when empty',
        () async {
          // A user's data folder or log kept (no --purge) stays, and so
          // does the folder holding it.
          for (final path in ['$folder\\logs', folder]) {
            final dir = Directory(path);
            if (dir.existsSync() && dir.listSync().isEmpty) dir.deleteSync();
          }
        },
        optional: true,
      ),
    ] else
      TsmInstallStep.write(
        'write the record without ${entry.name}',
        recordPath,
        '${const JsonEncoder.withIndent('  ').convert(TomSecretsSystemInstall(prefix: install.prefix, version: install.version, installed: install.installed, windows: true, users: others).toJson())}\n',
      ),
  ];
}

/// Copies the tools in [from] (and a `lib` folder beside it, where the
/// service's native libraries are) to [to], through a staging folder
/// beside it, so a failed copy leaves the old programs.
void tsmCopyTools(String from, String to) {
  void copyTree(String source, String target) {
    Directory(target).createSync(recursive: true);
    for (final entry in Directory(source).listSync(followLinks: false)) {
      final name = entry.uri.pathSegments.lastWhere((s) => s.isNotEmpty);
      if (entry is File) {
        entry.copySync('$target\\$name');
      } else if (entry is Directory) {
        copyTree(entry.path, '$target\\$name');
      }
    }
  }

  final staged = '$to.new';
  if (Directory(staged).existsSync()) {
    Directory(staged).deleteSync(recursive: true);
  }
  copyTree(from, staged);
  final lib = '${Directory(from).parent.path}\\lib';
  final stagedLib = '${Directory(to).parent.path}\\lib.new';
  if (Directory(lib).existsSync()) copyTree(lib, stagedLib);
  if (Directory(to).existsSync()) Directory(to).deleteSync(recursive: true);
  Directory(staged).renameSync(to);
  final installedLib = '${Directory(to).parent.path}\\lib';
  if (Directory(stagedLib).existsSync()) {
    if (Directory(installedLib).existsSync()) {
      Directory(installedLib).deleteSync(recursive: true);
    }
    Directory(stagedLib).renameSync(installedLib);
  }
}

/// The state number of a service in `sc.exe query`'s output (1 stopped,
/// 2 start pending, 3 stop pending, 4 running), or null. The line's label
/// is translated (`STATE`, `STATUS`), the number and its name are not: the
/// first line of the form `<label> : <digit> <NAME>` is the state (the type
/// line has two digits).
int? tsmScState(String output) {
  for (final line in output.split(RegExp(r'\r?\n'))) {
    final m = RegExp(r':\s*(\d)\s+[A-Z_]+').firstMatch(line);
    if (m != null) return int.parse(m[1]!);
  }
  return null;
}

/// Waits until the Windows service [name] reports STOPPED (`sc.exe
/// query`), for at most [timeout]. Throws [FileSystemException] when it
/// does not.
Future<void> tsmWindowsWaitStopped(
  String name, {
  Duration timeout = const Duration(seconds: 30),
}) async {
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    final r = await Process.run('sc.exe', ['query', name]);
    // 1060: no such service.
    if (r.exitCode == 1060 || tsmScState('${r.stdout}') == 1) return;
    await Future<void>.delayed(const Duration(milliseconds: 500));
  }
  throw FileSystemException('the service $name did not stop in time');
}
