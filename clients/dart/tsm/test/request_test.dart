// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm request` against the service in this process (protocol.md
/// 5.11): the entry made with its fields empty, its reference and
/// `tsm-entry:` link printed; `--state` prints which fields are set and
/// exits 1 while one is empty, 0 once filled; `--field` specs read;
/// usage errors before anything is sent. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show KdbxKey, ProtectedValue, tomSecretsUuidHex;
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

import 'support/demo.dart';

void main() {
  late Demo demo;
  late TomSecretsService service;

  setUp(() async {
    demo = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: key);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
  });

  test('tsmRequestedField reads name, kind and label', () {
    var f = tsmRequestedField('Token');
    expect((f.name, f.kind, f.label), (
      'Token',
      TomSecretRequestedFieldKind.secret,
      null,
    ));
    f = tsmRequestedField('service-account.json:file');
    expect((f.name, f.kind), (
      'service-account.json',
      TomSecretRequestedFieldKind.file,
    ));
    f = tsmRequestedField('UserName:text=Login name');
    expect((f.name, f.kind, f.label), (
      'UserName',
      TomSecretRequestedFieldKind.text,
      'Login name',
    ));
    expect(tsmRequestedField('a:b').name, 'a:b', reason: 'no kind: the name');
  });

  test('a request prints the reference and the link; --state exits 1 while '
      'a field is empty, 0 once filled', () async {
    final r = await demo.tsm([
      'request',
      'team/Publish/Npm',
      '--field',
      'Token=npm token',
      '--purpose',
      'demo: publish to npm',
    ]);
    expect(r.code, 0, reason: '$r');
    final lines = r.text.trim().split('\n');
    expect(lines.first, 'team/Publish/Npm');
    final uuid = tomSecretsEntryLinkReference(lines.last)!.split('~').last;
    expect(lines.last, 'tsm-entry:team/~$uuid');

    var s = await demo.tsm(['request', 'team/Publish/Npm', '--state']);
    expect(s.code, TsmExit.empty, reason: '$s');
    expect(s.text.trim(), 'Token  empty');

    await service.editStore('team', (file) {
      file.body.rootGroup
          .getAllEntries()
          .firstWhere((e) => tomSecretsUuidHex(e.uuid) == uuid)
          .setString(const KdbxKey('Token'), ProtectedValue.fromString('x'));
    });
    s = await demo.tsm(['request', 'team/Publish/Npm', '--state', '--json']);
    expect(s.code, 0, reason: '$s');
    final json = jsonDecode(s.text) as Map;
    expect(json['fields'], {'Token': 'set'});
    expect((json['requested'] as Map)['purpose'], 'demo: publish to npm');
    expect(s.text, isNot(contains('"x"')));
  });

  test('usage: no field, no purpose', () async {
    expect(
      (await demo.tsm([
        'request',
        'team/X',
        '--purpose',
        'p',
      ])).code,
      TsmExit.usage,
    );
    expect(
      (await demo.tsm(['request', 'team/X', '--field', 'Token'])).code,
      TsmExit.usage,
    );
  });
}
