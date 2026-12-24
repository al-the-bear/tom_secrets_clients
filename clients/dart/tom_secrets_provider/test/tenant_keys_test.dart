// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The `tsm` key-encryption key and the importer against a scripted stand-in
/// for the tenant key service (`POST /v1/keys`, protocol.md 6.33): the
/// settings a key is built from, the data key's id bound into what the
/// service wraps, and every failure mapped so `TomTenantKeyEncryption`
/// tells a revoked key from an unreachable service. Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_core_secrets_providers/key_import.dart';
import 'package:tom_core_server/tom_core_server.dart'
    show TomTenantKeyEncryption, TomTenantKekStatus;
import 'package:tom_crypto/tom_crypto.dart';
import 'package:tom_secrets_client/key_service.dart';
import 'package:tom_secrets_provider/tenant_keys.dart';

/// The key service: `key.wrap` answers the plaintext as the ciphertext,
/// `key.unwrap` the ciphertext as the plaintext; [refuse] makes every
/// request answer an error instead.
final class _Service {
  _Service._(this._server);

  final HttpServer _server;
  final List<Map<String, Object?>> received = [];
  ({int status, String kind})? refuse;

  Uri get uri => Uri.parse('http://127.0.0.1:${_server.port}');

  static Future<_Service> start() async {
    final service = _Service._(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    service._server.listen(service._answer);
    return service;
  }

  Future<void> _answer(HttpRequest request) async {
    final body =
        jsonDecode(await utf8.decoder.bind(request).join())
            as Map<String, Object?>;
    received.add({
      ...body,
      'authorization': request.headers.value('authorization'),
    });
    final refused = refuse;
    final (status, answer) = refused != null
        ? (
            refused.status,
            {'op': 'error', 'kind': refused.kind, 'message': 'refused'},
          )
        : switch (body['op']) {
            'key.wrap' => (
              200,
              {'ciphertext': body['plaintext'], 'version': 1},
            ),
            'key.unwrap' => (200, {'plaintext': body['ciphertext']}),
            _ => (400, {'op': 'error', 'kind': 'invalid_input'}),
          };
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(answer));
    await request.response.close();
  }

  Future<void> close() => _server.close(force: true);
}

Matcher _kekFailed({required int status, required String reason}) => throwsA(
  isA<TomSecretsException>()
      .having((e) => e.key, 'key', 'secrets.kek.failed')
      .having((e) => e.parameters?['status'], 'status', status)
      .having((e) => e.parameters?['reason'], 'reason', reason),
);

void main() {
  late _Service service;
  late TomTsmKeyEncryptionKey key;

  setUp(() async {
    service = await _Service.start();
    final reference = TomSecretsKeyReference.parse(
      'tsm-key:${service.uri}/acme/keys/uam/tenant-key',
    );
    key = TomTsmKeyEncryptionKey(
      id: 'acme-key',
      reference: reference,
      client: TomSecretsKeyServiceClient.of(
        reference,
        TomSecretsOidcToken(() async => 'identity-token'),
      ),
    );
  });

  tearDown(() async {
    key.client.close();
    await service.close();
  });

  test('TK-01: the data key is wrapped bound to its id, with the tenant\'s '
      'key path and the workload identity', () async {
    final dataKey = List<int>.generate(32, (i) => i);
    final wrapped = await key.wrap(dataKey, keyId: 'dk-1');
    final request = service.received.single;
    expect(request['op'], 'key.wrap');
    expect(request['client'], 'acme');
    expect(request['key'], 'keys/uam/tenant-key');
    expect(request['authorization'], 'Bearer identity-token');
    expect(wrapped, [
      ...utf8.encode('tom-data-key:dk-1'),
      0,
      ...dataKey,
    ], reason: 'the stand-in answers the plaintext it was given');
    expect(await key.unwrap(wrapped, keyId: 'dk-1'), dataKey);
    await expectLater(
      key.unwrap(wrapped, keyId: 'dk-2'),
      _kekFailed(status: 400, reason: 'data_key_id'),
    );
  });

  test('TK-02: a refusal keeps its status, a service that cannot serve or be '
      'reached is 503; TomTenantKeyEncryption reads revoked and unreachable '
      'apart', () async {
    final cases = {
      (status: 403, kind: 'key_disabled'): (403, TomTenantKekStatus.revoked),
      (status: 410, kind: 'key_deleted'): (410, TomTenantKekStatus.revoked),
      (status: 403, kind: 'not_authorized'): (403, TomTenantKekStatus.revoked),
      (status: 404, kind: 'not_found'): (404, TomTenantKekStatus.revoked),
      (status: 503, kind: 'unavailable'): (503, TomTenantKekStatus.unreachable),
      (status: 429, kind: 'rate_limited'): (
        503,
        TomTenantKekStatus.unreachable,
      ),
    };
    for (final MapEntry(key: refusal, value: (status, kekStatus))
        in cases.entries) {
      service.refuse = refusal;
      try {
        await key.unwrap([1, 2, 3], keyId: 'dk');
        fail('${refusal.kind} was not refused');
      } on TomSecretsException catch (e) {
        expect(e.key, 'secrets.kek.failed');
        expect(e.parameters?['status'], status, reason: refusal.kind);
        expect(e.parameters?['reason'], refusal.kind);
        expect(
          TomTenantKeyEncryption.classify(e),
          kekStatus,
          reason: refusal.kind,
        );
      }
    }
    await service.close();
    try {
      await key.wrap([1], keyId: 'dk');
      fail('a closed service answered');
    } on TomSecretsException catch (e) {
      expect(e.parameters?['reason'], 'unreachable');
      expect(e.parameters?['status'], 503);
      expect(
        TomTenantKeyEncryption.classify(e),
        TomTenantKekStatus.unreachable,
      );
    }
  });

  group('the kind', () {
    test('TK-03: registered as `tsm`, built from the key reference alone, '
        'reached with the registered identity', () async {
      TomTsmKeyEncryptionKey.register(
        credential: TomSecretsOidcToken(() async => 'registered-token'),
      );
      expect(TomKeyEncryptionKeyKinds.kinds, contains('tsm'));
      expect(TomKeyEncryptionKeyKinds.takesCredential('tsm'), isFalse);
      final built =
          await TomKeyEncryptionKeyKinds.factoryFor('tsm')!('acme-key', {
                'key': 'tsm-key:${service.uri}/acme/keys/uam/tenant-key',
              })
              as TomTsmKeyEncryptionKey;
      expect(built.reference.path, 'keys/uam/tenant-key');
      await built.wrap([7], keyId: 'dk');
      expect(
        service.received.single['authorization'],
        'Bearer registered-token',
      );
    });

    test('TK-04: a missing or malformed key and a missing identity are '
        'refused by name', () {
      Matcher invalid() => throwsA(
        isA<TomSecretsException>().having(
          (e) => e.key,
          'key',
          'secrets.kek.config.invalid',
        ),
      );
      expect(() => TomTsmKeyEncryptionKey.referenceOf('k', {}), invalid());
      expect(
        () => TomTsmKeyEncryptionKey.referenceOf('k', {'key': 'vault:x'}),
        invalid(),
      );
      expect(
        () => TomTsmKeyEncryptionKey.installationCredential('k', {}),
        invalid(),
      );
      expect(
        TomTsmKeyEncryptionKey.installationCredential('k', {
          TomTsmKeyEncryptionKey.tokenFileVariable: '/var/run/tsm/token',
        }),
        isA<TomSecretsOidcTokenFile>().having(
          (c) => c.path,
          'path',
          '/var/run/tsm/token',
        ),
      );
    });
  });

  group('the importer', () {
    late TomTsmKeyImporter importer;
    setUp(
      () => importer = TomTsmKeyImporter(client: key.client, vault: 'keys/uam'),
    );

    test('TK-05: imports AES-256 only; names a key path in the vault, or '
        'takes a whole path', () async {
      expect(importer.service, 'tsm');
      expect(importer.supportedTypes, {TomImportKeyType.aes256});
      expect(importer.pathOf('tenant-2027'), 'keys/uam/tenant-2027');
      expect(importer.pathOf('other/vault/k'), 'other/vault/k');
      final notAes = TomProtectedValue.fromBytes(Uint8List(16));
      await expectLater(
        importer.importKey('k', notAes, type: TomImportKeyType.rsa2048),
        throwsA(
          isA<TomSecretsException>().having(
            (e) => e.key,
            'key',
            'secrets.key_import.unsupported_key',
          ),
        ),
      );
      expect(service.received, isEmpty, reason: 'refused before sending');
    });

    test('TK-06: a refused import is secrets.key_import.failed with the '
        'service\'s reason', () async {
      service.refuse = (status: 403, kind: 'not_authorized');
      await expectLater(
        importer.importKey(
          'k',
          TomProtectedValue.fromBytes(TomSecureBytes.generate(32)),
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
      );
    });
  });
}
