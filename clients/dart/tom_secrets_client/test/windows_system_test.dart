// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Windows system install as the clients see it (protocol.md 3.3): the
/// service's account, derived from the user's SID, answers for the user;
/// the record, trusted only when administrators alone write it; the start
/// through the service control manager. Demo data only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  group('the service account', () {
    test('its SID is what `sc showsid` shows for the service', () {
      // Recorded on a Windows 11 host with `sc.exe showsid <name>`.
      expect(
        tomSecretsWindowsServiceSid('TomSecrets-S-1-5-21-1-2-3-1001'),
        'S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722',
      );
      expect(
        tomSecretsWindowsServiceSid('TomSecrets-Test'),
        'S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264',
      );
      // The name is compared upper-cased, as Windows does.
      expect(
        tomSecretsWindowsServiceSid('tomsecrets-test'),
        tomSecretsWindowsServiceSid('TomSecrets-Test'),
      );
    });

    test('the user and the account of the user\'s own service answer for '
        'the user; nobody else does', () {
      const user = 'S-1-5-21-1-2-3-1001';
      final service = tomSecretsWindowsServiceSid(
        tomSecretsWindowsServiceName(user),
      );
      expect(tomSecretsPeerIsOwn(user, user), isTrue);
      expect(tomSecretsPeerIsOwn(service, user), isTrue);
      expect(
        tomSecretsPeerIsOwn(
          tomSecretsWindowsServiceSid(
            tomSecretsWindowsServiceName('S-1-5-21-1-2-3-1002'),
          ),
          user,
        ),
        isFalse,
        reason: 'another user\'s service',
      );
      expect(tomSecretsPeerIsOwn('S-1-5-18', user), isFalse);
      expect(tomSecretsPeerIsOwn(null, user), isFalse);
      expect(tomSecretsPeerIsOwn(user, null), isFalse);
      expect(tomSecretsPeerIsOwn(501, 501), isTrue);
      expect(tomSecretsPeerIsOwn(0, 501), isFalse);
    });
  });

  group('the record', () {
    final user = TomSecretsSystemUser(
      sid: 'S-1-5-21-1-2-3-1001',
      name: 'demo',
      dataDirectory: r'C:\ProgramData\Tom Secrets Manager\S-1-5-21-1-2-3-1001',
      runtimeDirectory: r'C:\Users\demo\AppData\Local\TomSecretsManager\run',
    );
    final install = TomSecretsSystemInstall(
      prefix: r'C:\Program Files\Tom Secrets Manager',
      version: '0.31.2',
      installed: DateTime.utc(2026, 12, 1),
      windows: true,
      users: [user],
    );

    test('round-trips, with the service and its account named', () {
      final json = install.toJson();
      expect(json['platform'], 'windows');
      expect(
        (json['users']! as List).single,
        containsPair('serviceSid', user.serviceSid),
      );
      final back = TomSecretsSystemInstall.fromJson(
        jsonDecode(jsonEncode(json)),
      )!;
      expect(back.windows, isTrue);
      expect(
        back.serviceExecutable,
        r'C:\Program Files\Tom Secrets Manager\bin\tom_secrets_service.exe',
      );
      expect(
        back.hostExecutable,
        r'C:\Program Files\Tom Secrets Manager\bin\'
        'tom-secrets-service-host.exe',
      );
      expect(back.userFor(user.sid)?.service, 'TomSecrets-${user.sid}');
      expect(back.userOfService(user.serviceSid)?.sid, user.sid);
      expect(back.userFor('S-1-5-21-9'), isNull);
      expect(user.account, 'NT SERVICE\\TomSecrets-${user.sid}');
      expect(user.bootstrapPath, '${user.dataDirectory}\\bootstrap.yaml');
    });

    test('the folders follow ProgramData and ProgramFiles', () {
      final env = {'ProgramData': r'D:\Data\', 'ProgramFiles': r'D:\Programs'};
      expect(
        tomSecretsWindowsSystemFolder(env),
        r'D:\Data\Tom Secrets Manager',
      );
      expect(
        tomSecretsWindowsSystemPrefix(env),
        r'D:\Programs\Tom Secrets Manager',
      );
      expect(
        tomSecretsWindowsServiceLog(user, env),
        r'D:\Data\Tom Secrets Manager\logs\TomSecrets-S-1-5-21-1-2-3-1001'
        '.log',
      );
    });

    test('a Linux record reads as before', () {
      final linux = TomSecretsSystemInstall.fromJson({
        'prefix': '/opt/tom-secrets-manager',
        'version': '1',
        'installed': '2026-12-01T00:00:00Z',
      })!;
      expect(linux.windows, isFalse);
      expect(
        linux.serviceExecutable,
        '/opt/tom-secrets-manager/bin/tom_secrets_service',
      );
      expect(linux.toJson().containsKey('users'), isFalse);
    });
  });

  group('the access lists', () {
    const admins = tomSecretsWindowsAdminSids;
    const user = 'S-1-5-21-1-2-3-1001';
    TomSecretsWindowsAcl acl(String owner, List<(bool, int, String)> aces) => (
      owner: owner,
      aces: [
        for (final (allow, mask, sid) in aces)
          (allow: allow, mask: mask, inherited: false, sid: sid),
      ],
    );

    test('only the administrators write: owner and write rights', () {
      expect(
        tomSecretsWindowsOnlyWriters(
          acl('S-1-5-32-544', [
            (true, 0x1F01FF, 'S-1-5-32-544'),
            (true, 0x1F01FF, 'S-1-5-18'),
            (true, 0x1200A9, 'S-1-5-32-545'), // Users: read and execute
          ]),
          admins,
        ),
        isTrue,
      );
      expect(
        tomSecretsWindowsOnlyWriters(
          acl(user, [(true, 0x1200A9, 'S-1-5-32-545')]),
          admins,
        ),
        isFalse,
        reason: 'owned by a user',
      );
      expect(
        tomSecretsWindowsOnlyWriters(
          acl('S-1-5-18', [(true, 0x2, 'S-1-5-32-545')]),
          admins,
        ),
        isFalse,
        reason: 'Users may write data',
      );
      expect(
        tomSecretsWindowsOnlyWriters(
          acl('S-1-5-18', [(false, 0x1F01FF, 'S-1-1-0')]),
          admins,
        ),
        isTrue,
        reason: 'a deny entry grants nothing',
      );
    });

    test('only those granted', () {
      expect(
        tomSecretsWindowsOnlyGranted(
          acl('S-1-5-18', [(true, 0x1F01FF, 'S-1-5-18'), (true, 1, user)]),
          {'S-1-5-18', user},
        ),
        isTrue,
      );
      expect(
        tomSecretsWindowsOnlyGranted(
          acl('S-1-5-18', [(true, 0x1F01FF, 'S-1-5-32-544')]),
          {'S-1-5-18', user},
        ),
        isFalse,
      );
    });

    test('a real folder reads with its owner and entries', () {
      final dir = Directory.systemTemp.createTempSync('tsm_acl');
      addTearDown(() => dir.deleteSync(recursive: true));
      final read = tomSecretsWindowsAclOf(dir.path)!;
      expect(read.owner, startsWith('S-1-'));
      expect(read.aces, isNotEmpty);
      expect(read.aces.map((e) => e.sid), contains(read.owner));
      // The record of a folder any user writes is not trusted.
      File('${dir.path}\\system.json').writeAsStringSync('{"prefix":"x"}');
      expect(
        TomSecretsSystemInstall.read(path: '${dir.path}\\system.json'),
        isNull,
      );
    }, testOn: 'windows');
  });

  group('the start through the service control manager', () {
    final user = TomSecretsSystemUser(
      sid: 'S-1-5-21-1-2-3-1001',
      name: 'demo',
      dataDirectory: r'C:\ProgramData\Tom Secrets Manager\x',
      runtimeDirectory: 'ztmp/test/system_start',
    );

    test('started: it waits for service.json', () async {
      final dir = Directory('ztmp/test/system_start')
        ..createSync(recursive: true);
      addTearDown(() => dir.deleteSync(recursive: true));
      final runtime = TomSecretsRuntime(
        dir.path,
        transport: TomSecretsTransport.tcp,
      );
      final calls = <List<String>>[];
      final result = await tomSecretsStartSystemService(
        user,
        runtime,
        run: (exe, args) async {
          calls.add([exe, ...args]);
          File(
            runtime.infoFile,
          ).writeAsStringSync(jsonEncode({'pid': 1, 'start': 2}));
          return ProcessResult(0, 0, '', '');
        },
      );
      expect(calls.single, ['sc.exe', 'start', 'TomSecrets-${user.sid}']);
      expect(
        result,
        isA<TomSecretsStartedBySystem>().having(
          (r) => r.service,
          'service',
          'TomSecrets-${user.sid}',
        ),
      );
    });

    test('already running, or refused', () async {
      final runtime = TomSecretsRuntime(
        'ztmp/test/system_none',
        transport: TomSecretsTransport.tcp,
      );
      expect(
        await tomSecretsStartSystemService(
          user,
          runtime,
          run: (_, _) async => ProcessResult(0, 1056, '', ''),
        ),
        isA<TomSecretsAlreadyStarted>(),
      );
      expect(
        await tomSecretsStartSystemService(
          user,
          runtime,
          run: (_, _) async => ProcessResult(0, 5, '', ''),
        ),
        isA<TomSecretsStartFailed>()
            .having((r) => r.code, 'code', 'system')
            .having((r) => r.message, 'message', contains('.log')),
      );
      expect(
        await tomSecretsStartSystemService(
          user,
          runtime,
          timeout: const Duration(milliseconds: 300),
          run: (_, _) async => ProcessResult(0, 0, '', ''),
        ),
        isA<TomSecretsStartFailed>().having((r) => r.code, 'code', 'no_answer'),
      );
    });
  });
}
