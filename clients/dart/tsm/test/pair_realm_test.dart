// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm pair --realm` (protocol.md 6.15, 9.8): on a machine set up already,
/// the running service receives the pairing into a further realm; the
/// realm's master password is asked, the machine's own realm untouched.
/// Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/demo.dart';

const _workPassword = 'work-demo-pw';

void main() {
  test('pair --realm: the pairing received into a further realm, its '
      'master password asked; a bad realm name refused first', () async {
    final demo = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);

    final work = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_workPassword)),
      'primary',
      argon2: testArgon2,
    );
    final uid = tomSecretsGiveRealmUid(work);
    final path = '${demo.dir}/work.kdbx';
    await File(path).writeAsBytes(await work.save());
    final giver = TomSecretsTrust.create('mbp');
    final code = TomSecretsPairingCode.generate();
    final w = await TomSecretsPairingWindow.open(
      addresses: [InternetAddress.loopbackIPv4],
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => TomSecretsPairingBundle(
        vaults: [
          TomSecretsPairingVault(
            name: 'primary',
            locator: 'file:$path',
            primary: true,
          ),
        ],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: (await giver.approverKey()).publicKey,
          realm: uid,
          realmName: 'work',
        ),
      ),
    );

    var r = await demo.tsm([
      'pair',
      '127.0.0.1:${w.port}',
      code.text,
      '--realm',
      'Work Realm',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'a bad realm name: $r');
    expect(r.err, contains('realm name'));

    r = await demo.tsm(
      ['pair', '127.0.0.1:${w.port}', code.text, '--realm', 'job'],
      keychain: keychain,
      password: _workPassword,
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('paired with mbp into the realm job'));
    final job = service.realmEngines['job']!;
    expect(job.isLocked, isFalse);
    expect(job.realmUid, uid);
    // The machine's own realm goes on.
    expect(service.isLocked, isFalse);
    expect(service.realmName, 'default');
  });
}
