// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device's realms on the command line (protocol.md 6.15):
///
/// - `tsm realms` lists them with their lock state; `realms create`,
///   `add`, `rename`, `remove`, `leave` and `default` go over the
///   service's realm requests;
/// - `--realm` names the realm of every admin request (`tsm unlock --realm`
///   unlocks that realm alone, `tsm status --realm` is its status), and
///   `tsm status` lists every realm;
/// - `tsm invite` on a device with a primary adds the invited realm beside
///   it through the running service (with TSM_RELAY_DIR: the real tsm
///   server on loopback).
///
/// Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/demo.dart';
import 'support/tsm_relay.dart';

const _workPassword = 'work-demo-pw';

Map<String, String> _newPassword(String password) => {
  'New master password': password,
  'The same again': password,
};

void main() {
  late Demo demo;
  late TomInMemorySecretStore keychain;
  late TomSecretsService service;

  setUp(() async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: key, keychain: keychain);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
  });

  test('realms: create, list with lock state, unlock and status per realm, '
      'rename, remove, add back, leave', () async {
    var r = await demo.tsm(['realms'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('default  default, unlocked'));

    final work = '${demo.dir}/work.kdbx';
    r = await demo.tsm(
      ['realms', 'create', 'work', 'file:$work'],
      keychain: keychain,
      secrets: _newPassword(_workPassword),
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('realm work created and unlocked'));
    expect(File(work).existsSync(), isTrue);

    r = await demo.tsm(['realms', '--json'], keychain: keychain);
    final listed = (jsonDecode(r.text) as List).cast<Map>();
    expect(listed.map((e) => e['name']), ['default', 'work']);
    expect(listed.last['locked'], isFalse);

    // Every realm in tsm status; one realm's status with --realm.
    r = await demo.tsm(['status'], keychain: keychain);
    expect(r.text, contains('realm    default'));
    expect(r.text, contains('realms   work  unlocked  file'));
    r = await demo.tsm(['--realm', 'work', 'status'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('realm    work'));

    // A lock locks every realm; --realm unlocks one alone.
    expect((await demo.tsm(['lock'], keychain: keychain)).code, 0);
    r = await demo.tsm(
      ['--realm', 'work', 'unlock'],
      keychain: keychain,
      password: _workPassword,
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('unlocked the realm work'));
    expect(service.realmEngines['work']!.isLocked, isFalse);
    expect(service.isLocked, isTrue);
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);

    // A bad realm name is told before anything is sent.
    r = await demo.tsm(['--realm', 'Work!', 'status'], keychain: keychain);
    expect(r.code, 2, reason: '$r');

    r = await demo.tsm(['realms', 'rename', 'work', 'job'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(service.realmEngines.keys, ['job']);

    r = await demo.tsm(
      ['realms', 'remove', 'job'],
      keychain: keychain,
      password: _workPassword,
    );
    expect(r.code, 0, reason: '$r');
    expect(service.realmEngines, isEmpty);
    expect(File(work).existsSync(), isTrue, reason: 'the primary stays');

    r = await demo.tsm(
      ['realms', 'add', 'work', 'file:$work'],
      keychain: keychain,
      password: _workPassword,
    );
    expect(r.code, 0, reason: '$r');
    expect(service.realmEngines['work']!.isLocked, isFalse);

    r = await demo.tsm(
      ['realms', 'leave', 'work'],
      keychain: keychain,
      password: _workPassword,
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('left the realm work'));
    expect(service.realmEngines, isEmpty);

    r = await demo.tsm(['realms', 'teleport', 'x'], keychain: keychain);
    expect(r.code, 2, reason: '$r');
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('invite beside a primary: --name asked for; the realm added through '
      'the running service (protocol.md 6.19)', () async {
    const link =
        'tsm-invite:https://tsm.example.org/dwmqhhq3itna7ck4?k='
        '620e19d76c9463fa3d369d6574f6ff483fd202eb6ee5f73fe5796c1cfedf038c'
        '#lTtj7kzkiAT6HYA4pY-_fg';
    var r = await demo.tsm(['invite', link], keychain: keychain);
    expect(r.code, 2, reason: '$r');
    expect(r.err, contains('--name'));

    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    final relay = await TsmRelay.start(publicUrl: 'https://tsm.example.org');
    addTearDown(relay.stop);
    final client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 1,
        'storageKinds': ['local'],
      },
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
    final invitation = await relay.owner({
      'op': 'owner.invite.create',
      'client': client,
    });
    r = await demo.tsm(
      [
        'invite',
        invitation['link']! as String,
        '--name',
        'acme',
        '--address',
        relay.address,
      ],
      keychain: keychain,
      stdinLines: const ['y'],
      secrets: {
        'Verification code': invitation['code']! as String,
        ..._newPassword('acme-demo-pw'),
      },
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('the realm acme is added beside the primary'));
    expect(r.text, contains(client));
    expect(service.realmEngines['acme']!.isLocked, isFalse);
    // The machine's own realm stays the default, beside the new one.
    expect(service.realmName, 'default');
    expect(service.realmEngines.keys, ['acme']);
  }, timeout: const Timeout(Duration(minutes: 4)));
}
