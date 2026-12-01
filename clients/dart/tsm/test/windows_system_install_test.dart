// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm install --system` and `tsm uninstall --system` on Windows: the
/// steps they list (and with `--plan` only list), the access lists they
/// set by SID, the service they register. The steps' Windows calls run on
/// Windows only (the live check, tom_secrets_build's `:system` on Windows);
/// what they are is checked here on every OS. Demo data only.
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_tsm/src/windows_system_install.dart';

const _sid = 'S-1-5-21-1-2-3-1001';
const TsmWindowsUser _user = (
  sid: _sid,
  name: 'demo',
  profile: r'C:\Users\demo',
);
const _env = {
  'ProgramData': r'C:\ProgramData',
  'ProgramFiles': r'C:\Program Files',
};

String get _account =>
    tomSecretsWindowsServiceSid(tomSecretsWindowsServiceName(_sid));

void main() {
  test('the user\'s entry: its service, its data folder, its runtime '
      'directory', () {
    final entry = tsmWindowsSystemUser(
      _user,
      tomSecretsWindowsSystemFolder(_env),
    );
    expect(entry.service, 'TomSecrets-$_sid');
    expect(entry.account, 'NT SERVICE\\TomSecrets-$_sid');
    expect(entry.dataDirectory, r'C:\ProgramData\Tom Secrets Manager\' + _sid);
    expect(
      entry.runtimeDirectory,
      r'C:\Users\demo\AppData\Local\TomSecretsManager\run',
    );
    expect(entry.keyStorePath, '${entry.dataDirectory}\\keys.json');
  });

  test('the access lists, by SID', () {
    expect(
      tsmWindowsDataSddl(_account),
      'O:${_account}D:P(A;OICI;FA;;;$_account)(A;OICI;FA;;;SY)',
    );
    expect(
      tsmWindowsDataSddl(_account, administrators: true),
      'O:BAD:P(A;OICI;FA;;;$_account)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)',
    );
    expect(
      tsmWindowsRuntimeSddl(_sid, _account),
      'O:${_sid}D:P(A;OICI;FA;;;$_sid)(A;OICI;FA;;;SY)'
      '(A;OICI;0x1301bf;;;$_account)',
    );
    expect(
      tsmWindowsRuntimeSddl(_sid, null),
      'O:${_sid}D:P(A;OICI;FA;;;$_sid)(A;OICI;FA;;;SY)',
    );
    expect(
      tsmWindowsLogSddl(_sid, _account),
      contains('(A;;0x120089;;;$_sid)'),
    );
    expect(
      tsmWindowsServiceSddl(_sid),
      endsWith('(A;;CCLCSWRPWPDTLOCRRC;;;$_sid)'),
    );
    expect(tsmWindowsSystemFolderSddl, startsWith('O:BAD:P'));
  });

  test('the service runs the host under its own account', () {
    final entry = tsmWindowsSystemUser(
      _user,
      tomSecretsWindowsSystemFolder(_env),
    );
    final create = tsmWindowsServiceCreate(
      entry,
      r'C:\Program Files\Tom Secrets Manager',
      r'C:\ProgramData\Tom Secrets Manager\logs\TomSecrets-'
          '$_sid.log',
      exists: false,
    );
    expect(create.take(3), ['sc.exe', 'create', 'TomSecrets-$_sid']);
    expect(
      create[create.indexOf('binPath=') + 1],
      r'"C:\Program Files\Tom Secrets Manager\bin\'
      'tom-secrets-service-host.exe" TomSecrets-$_sid '
      '"${entry.bootstrapPath}" '
      r'"C:\ProgramData\Tom Secrets Manager\logs\TomSecrets-'
      '$_sid.log"',
    );
    expect(create[create.indexOf('obj=') + 1], 'NT SERVICE\\TomSecrets-$_sid');
    expect(create[create.indexOf('start=') + 1], 'auto');
    expect(
      tsmWindowsServiceCreate(entry, 'x', 'y', exists: true)[1],
      'config',
      reason: 'an update reconfigures it',
    );
  });

  test('the install\'s steps, in order; the record names the user', () {
    final steps = tsmWindowsSystemInstallPlan(
      tools: r'C:\Tools\tsm\bin',
      version: '0.2.23',
      now: DateTime.utc(2026, 12, 1),
      user: _user,
      existing: null,
      serviceExists: false,
      environment: _env,
    );
    final shown = steps.map((s) => s.toString()).toList();
    expect(shown.first, startsWith(r'copy C:\Tools\tsm\bin to '));
    expect(shown, contains(startsWith('sc.exe create TomSecrets-$_sid')));
    expect(
      shown,
      contains(
        'grant NT SERVICE\\TomSecrets-$_sid ($_account) '
        'SeDebugPrivilege',
      ),
    );
    expect(
      shown.indexWhere((s) => s.startsWith('sc.exe create')),
      lessThan(shown.indexWhere((s) => s.startsWith('grant '))),
      reason: 'the account exists once the service does',
    );
    expect(shown, isNot(contains(startsWith('sc.exe stop'))));
    expect(shown, isNot(contains(startsWith('sc.exe start'))));
    final record = steps.firstWhere((s) => s.file != null);
    expect(record.file, r'C:\ProgramData\Tom Secrets Manager\system.json');
    final written = TomSecretsSystemInstall.fromJson(
      jsonDecode(record.content!),
    )!;
    expect(written.windows, isTrue);
    expect(written.prefix, r'C:\Program Files\Tom Secrets Manager');
    expect(written.userFor(_sid)?.serviceSid, _account);
  });

  test('the manager apps it admits go into install.json above its bin', () {
    List<String> shown(List<String> apps) => tsmWindowsSystemInstallPlan(
      tools: r'C:\Tools\tsm\bin',
      version: '0.2.24',
      now: DateTime.utc(2026, 12, 1),
      user: _user,
      existing: null,
      serviceExists: false,
      environment: _env,
      apps: apps,
    ).map((s) => s.toString()).toList();
    expect(
      shown(const []),
      isNot(contains(startsWith('write C:\\Program Files'))),
    );
    final app = r'C:\Program Files\WindowsApps\demo\tom_secrets_app.exe';
    final steps = tsmWindowsSystemInstallPlan(
      tools: r'C:\Tools\tsm\bin',
      version: '0.2.24',
      now: DateTime.utc(2026, 12, 1),
      user: _user,
      existing: null,
      serviceExists: false,
      environment: _env,
      apps: [app],
    );
    final file = steps.firstWhere(
      (s) => s.file?.endsWith('install.json') ?? false,
    );
    expect(file.file, r'C:\Program Files\Tom Secrets Manager\install.json');
    expect(jsonDecode(file.content!), {
      'apps': [app],
    });
  });

  test('an update stops the service first and starts it again; other users '
      'stay in the record', () {
    final other = tsmWindowsSystemUser((
      sid: 'S-1-5-21-1-2-3-1002',
      name: 'other',
      profile: r'C:\Users\other',
    ), tomSecretsWindowsSystemFolder(_env));
    final steps = tsmWindowsSystemInstallPlan(
      tools: r'C:\Tools\tsm\bin',
      version: '0.2.23',
      now: DateTime.utc(2026, 12, 1),
      user: _user,
      existing: TomSecretsSystemInstall(
        prefix: 'x',
        version: '0',
        installed: DateTime.utc(2026),
        windows: true,
        users: [other],
      ),
      serviceExists: true,
      environment: _env,
    );
    final shown = steps.map((s) => s.toString()).toList();
    expect(shown.first, 'sc.exe stop TomSecrets-$_sid');
    expect(shown.last, 'sc.exe start TomSecrets-$_sid');
    expect(shown, contains(startsWith('sc.exe config TomSecrets-$_sid')));
    final record = TomSecretsSystemInstall.fromJson(
      jsonDecode(steps.firstWhere((s) => s.file != null).content!),
    )!;
    expect(record.users.map((u) => u.sid), [other.sid, _sid]);
  });

  test('the uninstall: the record and the programs go with the last user; '
      'the data folder only with --purge', () {
    final entry = tsmWindowsSystemUser(
      _user,
      tomSecretsWindowsSystemFolder(_env),
    );
    final install = TomSecretsSystemInstall(
      prefix: r'C:\Program Files\Tom Secrets Manager',
      version: '0.2.23',
      installed: DateTime.utc(2026, 12, 1),
      windows: true,
      users: [entry],
    );
    final plain = tsmWindowsSystemUninstallPlan(
      entry: entry,
      install: install,
      purge: false,
      environment: _env,
    ).map((s) => s.toString()).toList();
    expect(plain.first, 'sc.exe stop TomSecrets-$_sid');
    expect(plain, contains('sc.exe delete TomSecrets-$_sid'));
    expect(plain, contains(startsWith('remove SeDebugPrivilege from')));
    expect(plain, isNot(contains('remove ${entry.dataDirectory}')));
    expect(plain, contains(r'remove C:\Program Files\Tom Secrets Manager'));
    final purged = tsmWindowsSystemUninstallPlan(
      entry: entry,
      install: install,
      purge: true,
      environment: _env,
    ).map((s) => s.toString()).toList();
    expect(purged, contains('remove ${entry.dataDirectory}'));
    expect(
      purged.last,
      r'remove C:\ProgramData\Tom Secrets Manager\logs and '
      r'C:\ProgramData\Tom Secrets Manager when empty',
    );
    final shared = tsmWindowsSystemUninstallPlan(
      entry: entry,
      install: TomSecretsSystemInstall(
        prefix: install.prefix,
        version: install.version,
        installed: install.installed,
        windows: true,
        users: [
          entry,
          tsmWindowsSystemUser((
            sid: 'S-1-5-21-9',
            name: 'x',
            profile: r'C:\Users\x',
          ), tomSecretsWindowsSystemFolder(_env)),
        ],
      ),
      purge: false,
      environment: _env,
    ).map((s) => s.toString()).toList();
    expect(shared, isNot(contains(startsWith('remove C:\\Program Files'))));
    expect(
      shared.last,
      r'write C:\ProgramData\Tom Secrets Manager\system.json',
    );
  });

  test('the state in sc.exe query, English and German', () {
    const english = '''
SERVICE_NAME: TomSecrets-S-1-5-21-1-2-3-1001
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
''';
    const german = '''
SERVICE_NAME: TomSecrets-S-1-5-21-1-2-3-1001
        TYP                : 10  WIN32_OWN_PROCESS
        STATUS             : 1  STOPPED
        WIN32_EXITCODE     : 0  (0x0)
''';
    expect(tsmScState(english), 4);
    expect(tsmScState(german), 1);
    expect(tsmScState('nothing'), isNull);
  });
}
