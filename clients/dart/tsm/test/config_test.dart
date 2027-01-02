// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm config` against the service in this process (protocol.md
/// 5.13): a configuration entry's fields as `name=value` lines, one field
/// with `--field`, JSON; an entry of another type refused. The service's
/// decision and refusals are its own tests'. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show KdbxEntry, KdbxKey, KdbxKeyCommon, PlainValue, TomSecretsEntryFields;
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

import 'support/demo.dart';

void main() {
  late Demo demo;

  setUp(() async {
    demo = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    await service.editStore('team', (file) {
      final group = file.createGroup(
        parent: file.body.rootGroup,
        name: 'Publishing',
      );
      group.addEntry(
        KdbxEntry.create(file, group)
          ..setString(KdbxKeyCommon.TITLE, PlainValue('Publisher'))
          ..setString(TomSecretsEntryFields.type, PlainValue('config'))
          ..setString(const KdbxKey('name'), PlainValue('Demo Publisher'))
          ..setString(const KdbxKey('reverseDns'), PlainValue('org.example')),
      );
    });
  });

  test('the fields as lines, one field, JSON', () async {
    var r = await demo.tsm(['config', 'team/Publishing/Publisher']);
    expect(r.code, 0, reason: '$r');
    expect(r.text.trim().split('\n'), [
      'name=Demo Publisher',
      'reverseDns=org.example',
    ]);
    r = await demo.tsm([
      'config',
      'team/Publishing/Publisher',
      '--field',
      'reverseDns',
    ]);
    expect(r.text, 'org.example');
    r = await demo.tsm(['config', 'team/Publishing/Publisher', '--json']);
    final json = jsonDecode(r.text) as Map;
    expect(json['fields'], {
      'name': 'Demo Publisher',
      'reverseDns': 'org.example',
    });
    r = await demo.tsm([
      'config',
      'team/Publishing/Publisher',
      '--field',
      'nothing',
    ]);
    expect(r.code, TsmExit.of('not_found'));
  });

  test('an entry of another type is refused', () async {
    final r = await demo.tsm(['config', 'team/Api/Token']);
    expect(r.code, TsmExit.of('denied'), reason: '$r');
    expect(r.text, isEmpty);
  });
}
