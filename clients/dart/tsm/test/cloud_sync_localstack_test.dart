// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm sync --to aws-secrets-manager | aws-ssm` (L-D, protocol.md
/// 6.30) against LocalStack (`buildkit :pipeline ci -- :localstack` starts it and sets
/// `TSM_LOCALSTACK_ENDPOINT`; skipped without it): the service in the
/// test's process plans, tsm writes through tom_core's AWS providers with
/// LocalStack's keys. A production secret is refused until the approvers'
/// `cloud-sync` exception; then written tagged as tom-secrets-manager's with
/// its version and reference, updated when the value changes, deleted when
/// the entry stops asking. Never a real AWS account; demo data only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomAwsCredentials;
import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_core_secrets_providers/aws.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/admin.dart';

import 'support/demo.dart';

final _endpoint = Platform.environment['TSM_LOCALSTACK_ENDPOINT'];

void main() {
  late Demo demo;
  late TomInMemorySecretStore keychain;
  late TomSecretsAdminClient admin;

  setUp(() async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key);
    addTearDown(service.stop);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    admin = await TomSecretsAdminClient.connect(demo.runtime, key);
    addTearDown(admin.close);
    demo.environmentOverrides = {
      'AWS_ACCESS_KEY_ID': 'test',
      'AWS_SECRET_ACCESS_KEY': 'test',
      'AWS_REGION': 'eu-central-1',
    };
  });

  Future<void> editToken(Map<String, String?> fields) async {
    final held = await admin.request('vaultFile', {'store': 'team'});
    final team = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    final entry = team.body.rootGroup.groups
        .firstWhere((g) => g.name.get() == 'Api')
        .entries
        .single;
    for (final MapEntry(key: name, value: value) in fields.entries) {
      final key = name == 'Password' ? KdbxKeyCommon.PASSWORD : KdbxKey(name);
      value == null
          ? entry.removeString(key)
          : entry.setString(
              key,
              name == 'Password'
                  ? ProtectedValue.fromString(value)
                  : PlainValue(value),
            );
    }
    await admin.request('save', {
      'store': 'team',
      'bytes': base64.encode(await team.save()),
      'baseRevision': held['revision'],
    });
  }

  for (final (destination, name) in [
    ('aws-secrets-manager', 'tsm-ci/web-api/token'),
    ('aws-ssm', '/tsm-ci/web-api/token'),
  ]) {
    test('$destination: refused, then written tagged under the exception, '
        'updated and deleted', () async {
      final endpoint = Uri.parse(_endpoint!);
      Future<TomAwsCredentials> keys() async =>
          const TomAwsCredentials(accessKeyId: 'test', secretAccessKey: 'test');
      final TomWritableSecretsProvider reader = destination == 'aws-ssm'
          ? TomAwsParameterStoreProvider(
              region: 'eu-central-1',
              credentials: keys,
              endpoint: endpoint,
            )
          : TomAwsSecretsProvider(
              region: 'eu-central-1',
              credentials: keys,
              endpoint: endpoint,
            );
      Future<List<TomSecretListing>> ours() => reader.listSecrets(
        labels: {'tom-writer': 'tom-secrets-manager'},
        prefix: name,
      );
      Future<String> value() async => (await reader.fetch(
        TomSecretReference(reader.name, name),
      )).valueOf(TomSecretReference(reader.name, name));
      Future<TsmRun> sync() => demo.tsm([
        'sync',
        '--to',
        destination,
        '--name',
        'prod',
        '--endpoint',
        '$endpoint',
        '--once',
      ], keychain: keychain);

      await editToken({'tsm.sync.$destination': name});
      var r = await sync();
      expect(r.code, 0, reason: '$r');
      expect(r.text, contains('refused team/Api/Token (production)'));
      expect(await ours(), isEmpty);

      await admin.request('grants.add', {
        'grant': {
          'host': 'demo-host',
          'subject': 'cloud-sync $destination/prod',
          'secret': 'team/Api/Token',
          'decision': 'allow',
          'expires': DateTime.now()
              .toUtc()
              .add(const Duration(days: 7))
              .toIso8601String(),
        },
      });
      r = await sync();
      expect(r.code, 0, reason: '$r');
      final listed = (await ours()).single;
      expect(listed.labels['tsm-reference'], 'team/Api/Token');
      final version = listed.labels['tsm-version'];
      expect(int.tryParse(version ?? ''), isNotNull);
      expect(await value(), 'demo-api-token');

      r = await sync();
      expect(r.text, contains('unchanged 1'));

      await Future<void>.delayed(const Duration(milliseconds: 1100));
      await editToken({'Password': 'demo-api-token-new'});
      r = await sync();
      expect(r.code, 0, reason: '$r');
      expect(await value(), 'demo-api-token-new');
      expect((await ours()).single.labels['tsm-version'], isNot(version));

      await editToken({'tsm.sync.$destination': null});
      r = await sync();
      expect(r.text, contains('removed'));
      expect(await ours(), isEmpty);
    }, skip: _endpoint == null ? 'run by buildkit :pipeline ci -- :localstack' : false);
  }
}
