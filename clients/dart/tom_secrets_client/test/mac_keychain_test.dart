// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The product's macOS keychain items (tsm_vuln3, configuration.md, The
/// keychain), in a scratch keychain, never the login keychain: one item per
/// program, made by the process itself, whose access list trusts that
/// process alone and not `/usr/bin/security`, so `security` (any other
/// program of the user) gets no silent read; written in place; the items an
/// older version made with the `security` command line moved into it and
/// deleted. Demo values only.
@TestOn('mac-os')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  late Directory dir;
  late String keychain;

  ProcessResult security(List<String> args) =>
      Process.runSync('/usr/bin/security', args);

  setUp(() {
    dir = Directory.systemTemp.createTempSync('tsmkc');
    keychain = '${dir.path}/scratch.keychain-db';
    for (final args in [
      ['create-keychain', '-p', 'demo-keychain-pw', keychain],
      ['unlock-keychain', '-p', 'demo-keychain-pw', keychain],
      ['set-keychain-settings', keychain],
    ]) {
      final r = security(args);
      expect(r.exitCode, 0, reason: '${r.stderr}');
    }
  });
  tearDown(() {
    security(['delete-keychain', keychain]);
    dir.deleteSync(recursive: true);
  });

  /// The programs the item [account]'s access list trusts for decrypt.
  List<String> trusted(String account) {
    final dump = '${security(['dump-keychain', '-a', keychain]).stdout}';
    final item = dump.substring(dump.indexOf('"$account"'));
    final decrypt = item.substring(item.indexOf('decrypt'));
    final apps = RegExp(
      r'applications \((\d+)\):\n((?:\s+\d+: .*\n)+)',
    ).firstMatch(decrypt)!;
    return [
      for (final line in apps[2]!.trim().split('\n'))
        line.trim().replaceFirst(RegExp(r'^\d+: '), '').split(' (').first,
    ];
  }

  test('one item, written and read in place; its access list trusts this '
      'process alone, not /usr/bin/security', () {
    final bundle = TomSecretsKeychainBundle(
      account: tomSecretsAppKeychainAccount,
      label: 'Tom Secrets Manager (demo)',
      keychainPath: keychain,
    );
    expect(bundle.isAvailable(), isTrue);
    expect(bundle.read('tsm.admin.1'), isNull);
    bundle.write('tsm.admin.1', 'demo-admin-key');
    bundle.write('tsm.remote-admin.link-key', 'demo-link-key');
    expect(bundle.read('tsm.admin.1'), 'demo-admin-key');
    bundle.delete('tsm.admin.1');
    expect(bundle.readAll(), {'tsm.remote-admin.link-key': 'demo-link-key'});

    final apps = trusted(tomSecretsAppKeychainAccount);
    expect(apps, hasLength(1), reason: 'one trusted program: $apps');
    expect(apps.single, isNot(contains('/usr/bin/security')));
    // This process's program: the Dart VM beside the `dart` command.
    expect(
      File(apps.single).resolveSymbolicLinksSync(),
      startsWith(File(Platform.resolvedExecutable).resolveSymbolicLinksSync()),
    );
    // So another program of the user (`security` included) gets the
    // keychain's prompt, never a silent read. (Not tried here: the prompt
    // would wait for the desktop's user.)
  }, timeout: const Timeout(Duration(minutes: 1)));

  test('the legacy items move into the program\'s item and are deleted; '
      'the identity key\'s item and the other program\'s are left', () async {
    String b64(String s) => base64.encode(utf8.encode(s));
    for (final (account, value) in [
      ('tsm.key-file.0123456789abcdef', b64('demo-key-file')),
      ('tsm.github-token.demo:vault', b64('demo-token')),
      ('tsm.admin.42', b64('demo-admin-key')),
      ('tsm.service-identity.0123', b64('not a legacy item')),
    ]) {
      final r = security([
        'add-generic-password',
        '-a',
        account,
        '-s',
        tomSecretsKeychainService,
        '-w',
        value,
        keychain,
      ]);
      expect(r.exitCode, 0, reason: '${r.stderr}');
    }
    final legacy = TomSecretsLegacyKeychain(keychainPath: keychain);
    expect(
      await legacy.handles(),
      containsAll(['tsm.key-file.0123456789abcdef', 'tsm.admin.42']),
    );
    expect(await legacy.read('tsm.github-token.demo:vault'), 'demo-token');

    final service = TomSecretsKeychainBundle(
      account: tomSecretsServiceKeychainAccount(dir.path),
      label: 'Tom Secrets Manager service (demo)',
      keychainPath: keychain,
    );
    // A newer value the item holds already wins.
    service.write('tsm.github-token.demo:vault', 'demo-newer-token');
    final moved = await service.migrate(
      legacy,
      (h) => !tomSecretsIsAdminProgramHandle(h),
    );
    expect(
      moved,
      unorderedEquals([
        'tsm.key-file.0123456789abcdef',
        'tsm.github-token.demo:vault',
      ]),
    );
    expect(service.readAll(), {
      'tsm.github-token.demo:vault': 'demo-newer-token',
      'tsm.key-file.0123456789abcdef': 'demo-key-file',
    });
    final left = await legacy.handles();
    expect(left, isNot(contains('tsm.key-file.0123456789abcdef')));
    expect(left, isNot(contains('tsm.github-token.demo:vault')));
    expect(left, containsAll(['tsm.admin.42', 'tsm.service-identity.0123']));
    expect(
      trusted(tomSecretsServiceKeychainAccount(dir.path)),
      isNot(contains('/usr/bin/security')),
    );

    final app = TomSecretsKeychainBundle(
      account: tomSecretsAppKeychainAccount,
      label: 'Tom Secrets Manager (demo)',
      keychainPath: keychain,
    );
    expect(await app.migrate(legacy, tomSecretsIsAdminProgramHandle), [
      'tsm.admin.42',
    ]);
    expect(app.read('tsm.admin.42'), 'demo-admin-key');
    // Nothing left to move.
    expect(await app.migrate(legacy, tomSecretsIsAdminProgramHandle), isEmpty);
  }, timeout: const Timeout(Duration(minutes: 1)));

  test('a data directory\'s items: the identity key\'s and the service\'s, '
      'deleted together without reading them', () {
    final data = '${dir.path}/data';
    final accounts = tomSecretsDataDirectoryKeychainAccounts(data);
    expect(accounts, {
      tomSecretsServiceIdentityKeychainAccount(
        File('$data/$tomSecretsServiceIdentityFileName'),
      ),
      tomSecretsServiceKeychainAccount(data),
    });
    expect(accounts.first, startsWith('tsm.service-identity.'));
    TomSecretsKeychainBundle(
      account: tomSecretsServiceKeychainAccount(data),
      label: 'demo',
      keychainPath: keychain,
    ).write('tsm.slot-key.demo-host', 'demo-slot');
    expect(
      TomSecretsMacKeychain.instance.add(
        accounts.first,
        Uint8List.fromList(utf8.encode('demo-identity')),
        'demo',
        keychain,
      ),
      0,
    );
    expect(
      tomSecretsDeleteDataDirectoryKeychainItems(data, keychainPath: keychain),
      2,
    );
    expect(
      tomSecretsDeleteDataDirectoryKeychainItems(data, keychainPath: keychain),
      0,
    );
    final dump = '${security(['dump-keychain', keychain]).stdout}';
    for (final a in accounts) {
      expect(dump, isNot(contains(a)));
    }
  });

  test('a data directory\'s items another program made (here security) '
      'are deleted too', () {
    final data = '${dir.path}/other';
    for (final account in tomSecretsDataDirectoryKeychainAccounts(data)) {
      final r = security([
        'add-generic-password',
        '-a',
        account,
        '-s',
        tomSecretsKeychainService,
        '-w',
        'demo',
        keychain,
      ]);
      expect(r.exitCode, 0, reason: '${r.stderr}');
    }
    expect(
      tomSecretsDeleteDataDirectoryKeychainItems(data, keychainPath: keychain),
      2,
    );
    final dump = '${security(['dump-keychain', keychain]).stdout}';
    for (final a in tomSecretsDataDirectoryKeychainAccounts(data)) {
      expect(dump, isNot(contains(a)));
    }
  });
}
