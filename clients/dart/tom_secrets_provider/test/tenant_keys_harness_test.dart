// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A tenant bringing its own key held in the Tom Secrets Manager, against the
/// relay's key harness (`tom_secrets_relay keyharness`, started by
/// `tool/run_key_harness_tests.sh`, whose control address is
/// TSM_KEY_HARNESS_CONTROL): `tom_core_server`'s `TomTenantKeyEncryption`
/// over the `tsm` kind — the tenant's keys open while its key is enabled,
/// stop once the tenant disables it (reported revoked), report a cut service
/// unreachable, re-wrap after a rotation — and the importer's refusals.
/// Skips without the harness.
@Tags(['harness'])
library;

import 'dart:convert';
import 'dart:io';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as jwt;
import 'package:test/test.dart';
import 'package:tom_core_secrets_providers/key_import.dart';
import 'package:tom_core_server/tom_core_server.dart';
import 'package:tom_secrets_client/key_service.dart';
import 'package:tom_secrets_provider/tenant_keys.dart';

final String? _control = Platform.environment['TSM_KEY_HARNESS_CONTROL'];

Future<Map<String, Object?>> _harness(
  String method,
  String path, [
  Map<String, Object?> body = const {},
]) async {
  final client = HttpClient();
  try {
    final request = await client.openUrl(method, Uri.parse('$_control$path'));
    if (method == 'POST') request.write(jsonEncode(body));
    final response = await request.close();
    return jsonDecode(await utf8.decoder.bind(response).join())
        as Map<String, Object?>;
  } finally {
    client.close(force: true);
  }
}

/// The installation's workload identity: a token of the issuer the test
/// tenant trusts, asked for each request.
final TomSecretsKeyServiceCredential _identity = TomSecretsOidcToken(
  () async => '${(await _harness('POST', '/token'))['token']}',
);

void main() async {
  final reachable =
      _control != null &&
      await _harness('GET', '/state').then((_) => true, onError: (_) => false);
  final skip = reachable
      ? null
      : 'No key harness: run tool/run_key_harness_tests.sh '
            '(TSM_KEY_HARNESS_CONTROL)';

  late String keyReference;
  late TomMemoryTenantKekStore store;
  late TomTenantKeyEncryption encryption;
  late List<TomTenantKekUnavailable> reports;
  var now = DateTime.utc(2026, 12, 24, 12);

  setUpAll(() async {
    if (!reachable) return;
    keyReference = '${(await _harness('GET', '/state'))['keyReference']}';
    TomTsmKeyEncryptionKey.register(credential: _identity);
  });

  setUp(() {
    store = TomMemoryTenantKekStore();
    reports = [];
    encryption = TomTenantKeyEncryption(
      store: store,
      keyFor: (reference) => TomKeyEncryptionKeyKinds.factoryFor(
        reference.kind,
      )!(reference.id, reference.settings),
      clock: () => now,
    );
    encryption.onUnavailable(reports.add);
  });

  tearDown(() async {
    if (!reachable) return;
    // The harness back as it started: key enabled, grant given, port open.
    for (final control in ['restore', 'enable', 'grant']) {
      await _harness('POST', '/control/$control');
    }
  });

  TomTenantKekReference referenceTo(String key) => TomTenantKekReference(
    kind: TomTsmKeyEncryptionKey.kind,
    id: 'acme-key',
    settings: {'key': key},
  );

  /// Seals a signing key for acme and answers a check that opens and uses it.
  Future<Future<void> Function()> sealed() async {
    final material = TomTenantKeyMaterial.generate(TomJwtAlgorithm.es256);
    final keyId = material.toSigningKey().keyId;
    final box = await encryption.seal('acme', keyId, material.toJson());
    return () async {
      final opened = TomTenantKeyMaterial.fromJson(
        await encryption.open('acme', keyId, box),
      ).toSigningKey();
      final token = jwt
          .JWT({'sub': 'alice'})
          .sign(
            opened.signingKey,
            algorithm: opened.publicKey.algorithm.algorithm,
          );
      jwt.JWT.verify(token, opened.publicKey.verificationKey);
    };
  }

  test('TSM-T1: the tenant\'s keys open while its key is enabled, stop once '
      'it is disabled, and the revocation is reported', () async {
    await encryption.enable('acme', referenceTo(keyReference));
    final signs = await sealed();
    encryption.forget();
    await signs();
    expect(
      (await encryption.check('acme')).status,
      TomTenantKekStatus.available,
    );

    await _harness('POST', '/control/disable');
    await signs(); // within the cache time
    now = now.add(encryption.cacheTime);
    await expectLater(
      signs(),
      throwsA(
        isA<TomServerException>().having(
          (e) => e.key,
          'key',
          'tenant_kek.revoked',
        ),
      ),
    );
    expect(reports.last.status, TomTenantKekStatus.revoked);
    expect((await encryption.check('acme')).status, TomTenantKekStatus.revoked);
  }, skip: skip);

  test('TSM-T2: a cut service is reported unreachable, a revoked grant '
      'revoked', () async {
    await encryption.enable('acme', referenceTo(keyReference));
    await _harness('POST', '/control/cut');
    expect(
      (await encryption.check('acme')).status,
      TomTenantKekStatus.unreachable,
    );
    await _harness('POST', '/control/restore');
    await _harness('POST', '/control/revoke-grant');
    expect((await encryption.check('acme')).status, TomTenantKekStatus.revoked);
  }, skip: skip);

  test('TSM-T3: a rotation by the tenant re-wraps under the new version, and '
      'the keys still open', () async {
    await encryption.enable('acme', referenceTo(keyReference));
    final signs = await sealed();
    final before = (await store.read('acme'))!.wrappedDataKey;
    await _harness('POST', '/control/rotate');
    await encryption.rewrap('acme');
    expect((await store.read('acme'))!.wrappedDataKey, isNot(before));
    encryption.forget();
    await signs();
  }, skip: skip);

  test('TSM-T4: the importer refuses a key file\'s private key before '
      'sending; the AES key of a PKCS #12 secret bag, a JWK and raw bytes '
      'reach the service; an import the tenant granted nobody is refused by '
      'it', () async {
    // An import at a path the tenant granted nobody is refused by the
    // service (the whole import, granted, is TSM-T5).
    final reference = TomSecretsKeyReference.parse(keyReference);
    final importer = TomTsmKeyImporter.of(reference, _identity);
    await expectLater(
      TomTenantKeyGeneration.generate(importer, 'ungranted'),
      throwsA(
        isA<TomSecretsException>()
            .having((e) => e.key, 'key', 'secrets.key_import.failed')
            .having((e) => e.parameters?['reason'], 'reason', 'not_authorized'),
      ),
    );
    // An encrypted PKCS #8 or PKCS #12 file holds a private key; the
    // service holds AES-256 keys only.
    for (final name in ['rsa_pbes2_aes256.pem', 'rsa_aes256.p12']) {
      await expectLater(
        TomTenantKeyGeneration.importFile(
          importer,
          'file',
          File('test/fixtures/key_files/$name').readAsBytesSync(),
          TomProtectedValue.of('tenant key passphrase'),
        ),
        throwsA(
          isA<TomSecretsException>().having(
            (e) => e.key,
            'key',
            'secrets.key_import.unsupported_key',
          ),
        ),
        reason: name,
      );
    }
    // The AES key of an uploaded file passes the importer's check and is
    // sent: only the missing grant refuses it.
    for (final (name, passphrase) in [
      ('aes256_secret.p12', 'tenant key passphrase'),
      ('aes256_secret.jwk.json', null),
      ('aes256_secret.key', null),
    ]) {
      await expectLater(
        TomTenantKeyGeneration.importFile(
          importer,
          'uploaded',
          File('test/fixtures/key_files/$name').readAsBytesSync(),
          passphrase == null ? null : TomProtectedValue.of(passphrase),
        ),
        throwsA(
          isA<TomSecretsException>()
              .having((e) => e.key, 'key', 'secrets.key_import.failed')
              .having(
                (e) => e.parameters?['reason'],
                'reason',
                'not_authorized',
              ),
        ),
        reason: name,
      );
    }
    importer.client.close();
  }, skip: skip);

  test('TSM-T5: granted import (the harness\'s grant-import): a generated '
      'and a recovered key and the AES keys of the three uploaded file '
      'forms imported and confirmed; a tenant\'s data key wrapped under the '
      'generated one', () async {
    final reference = TomSecretsKeyReference.parse(keyReference);
    final importer = TomTsmKeyImporter.of(reference, _identity);
    final run = DateTime.now().microsecondsSinceEpoch;
    final vault = keyReference.substring(0, keyReference.lastIndexOf('/'));
    final vaultPath = '${reference.realm}/${reference.vault}';
    Future<String> granted(String name) async {
      final answer = await _harness('POST', '/control/grant-import', {
        'key': '$vaultPath/$name-$run',
      });
      expect(answer['op'], 'key.done', reason: '$answer');
      return '$name-$run';
    }

    final generated = await TomTenantKeyGeneration.generate(
      importer,
      await granted('generated'),
    );
    expect(generated.imported.keyId, '$vaultPath/generated-$run');
    final recovered = await TomTenantKeyGeneration.recoverInto(
      importer,
      await granted('recovered'),
      generated.shares.take(3),
      fingerprint: generated.fingerprint,
    );
    expect(recovered.fingerprint, generated.fingerprint);
    generated.disposeShares();
    for (final (name, passphrase) in [
      ('aes256_secret.p12', 'tenant key passphrase'),
      ('aes256_secret.jwk.json', null),
      ('aes256_secret.key', null),
    ]) {
      final imported = await TomTenantKeyGeneration.importFile(
        importer,
        await granted('uploaded-${name.replaceAll('.', '-')}'),
        File('test/fixtures/key_files/$name').readAsBytesSync(),
        passphrase == null ? null : TomProtectedValue.of(passphrase),
      );
      expect(imported.keyId, startsWith('$vaultPath/uploaded-'), reason: name);
    }

    // The generated key, confirmed, wraps a tenant's data key.
    await encryption.enable('acme', referenceTo('$vault/generated-$run'));
    final signs = await sealed();
    encryption.forget();
    await signs();
    importer.client.close();
  }, skip: skip);
}
