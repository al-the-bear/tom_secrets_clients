// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The tenant key service's client (protocol.md 6.33) against a
/// fake service: key references, the request it sends (op, client, key,
/// request id, the workload identity), the error kinds (disabled and
/// deleted fatal, unavailable and unreachable retryable), and the import
/// wrapped for the vault's RSA key. Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pointycastle/export.dart' as pc;
import 'package:test/test.dart';
import 'package:tom_crypto/tom_crypto.dart' show TomRsaAesKeyWrap;
import 'package:tom_secrets_client/key_service.dart';

String _b64u(BigInt v) {
  var hex = v.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  return base64Url
      .encode([
        for (var i = 0; i < hex.length; i += 2)
          int.parse(hex.substring(i, i + 2), radix: 16),
      ])
      .replaceAll('=', '');
}

void main() {
  group('key references', () {
    test('parsed and written back; a vault names its default key', () {
      final r = TomSecretsKeyReference.parse(
        'tsm-key:https://tsm.example.org/acme/main/uam/signing',
      );
      expect(r.server, Uri.parse('https://tsm.example.org'));
      expect(r.client, 'acme');
      expect(r.path, 'main/uam/signing');
      expect('$r', 'tsm-key:https://tsm.example.org/acme/main/uam/signing');
      expect(
        TomSecretsKeyReference.parse(
          'tsm-key:https://tsm.example.org/acme/main/uam',
        ).key,
        'tenant-key',
      );
    });

    test('refused: no prefix, plain http elsewhere than loopback, a bad '
        'segment', () {
      for (final bad in [
        'https://tsm.example.org/acme/main/uam',
        'tsm-key:http://tsm.example.org/acme/main/uam',
        'tsm-key:https://tsm.example.org/acme/Main/uam',
        'tsm-key:https://tsm.example.org/acme',
      ]) {
        expect(
          () => TomSecretsKeyReference.parse(bad),
          throwsFormatException,
          reason: bad,
        );
      }
      expect(
        TomSecretsKeyReference.parse(
          'tsm-key:http://127.0.0.1:8080/acme/main/uam',
        ).server.port,
        8080,
      );
    });
  });

  group('against a fake service', () {
    late HttpServer server;
    final requests = <({Map<String, Object?> body, HttpHeaders headers})>[];
    late Map<String, Object?> Function(Map<String, Object?> body) answer;
    var status = 200;
    var identityReads = 0;
    late pc.AsymmetricKeyPair<pc.RSAPublicKey, pc.RSAPrivateKey> importKey;

    setUpAll(() {
      final random = pc.FortunaRandom()
        ..seed(pc.KeyParameter(Uint8List.fromList(List.filled(32, 9))));
      final pair =
          (pc.RSAKeyGenerator()..init(
                pc.ParametersWithRandom(
                  pc.RSAKeyGeneratorParameters(BigInt.from(65537), 3072, 64),
                  random,
                ),
              ))
              .generateKeyPair();
      importKey = pc.AsymmetricKeyPair(pair.publicKey, pair.privateKey);
    });

    setUp(() async {
      requests.clear();
      status = 200;
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((r) async {
        if (r.uri.path == '/v1/identity') {
          identityReads++;
          r.response
            ..headers.contentType = ContentType.json
            ..write(jsonEncode({'fingerprint': 'demo-fingerprint'}));
          await r.response.close();
          return;
        }
        final body = (jsonDecode(await utf8.decoder.bind(r).join()) as Map)
            .cast<String, Object?>();
        requests.add((body: body, headers: r.headers));
        r.response
          ..statusCode = status
          ..headers.contentType = ContentType.json
          ..write(jsonEncode(answer(body)));
        await r.response.close();
      });
    });

    tearDown(() => server.close(force: true));

    TomSecretsKeyServiceClient client([TomSecretsKeyServiceCredential? c]) =>
        TomSecretsKeyServiceClient(
          server: Uri.parse('http://127.0.0.1:${server.port}'),
          client: 'acme',
          credential: c ?? TomSecretsOidcToken(() async => 'demo.jwt.token'),
        );

    test('wrap, unwrap, version, status, rotate: the request names its op, '
        'client, key and request id; the token goes as Bearer', () async {
      answer = (b) => switch (b['op']) {
        'key.wrap' => {
          'op': 'key.answer',
          'version': 2,
          'ciphertext': base64.encode([7, 7]),
        },
        'key.unwrap' => {
          'op': 'key.answer',
          'version': 1,
          'plaintext': base64.encode([1, 2]),
        },
        'key.version' => {
          'op': 'key.answer',
          'key': 'main/uam/tenant-key',
          'state': 'enabled',
          'current': 2,
          'versions': [
            {
              'version': 1,
              'created': '2026-12-01T00:00:00Z',
              'state': 'enabled',
            },
            {
              'version': 2,
              'created': '2026-12-20T00:00:00Z',
              'state': 'enabled',
            },
          ],
        },
        'key.status' => {'op': 'key.answer', 'state': 'enabled'},
        _ => {'op': 'key.answer', 'version': 3},
      };
      final keys = client();
      addTearDown(keys.close);
      final w = await keys.wrap('main/uam/tenant-key', [
        1,
        2,
      ], requestId: 'r-1');
      expect(w.version, 2);
      expect(w.ciphertext, [7, 7]);
      expect(await keys.unwrap('main/uam/tenant-key', [7, 7]), [1, 2]);
      final v = await keys.version('main/uam/tenant-key');
      expect(v.current, 2);
      expect(v.versions.map((x) => x.version), [1, 2]);
      expect(await keys.status('main/uam/tenant-key'), 'enabled');
      expect(await keys.rotate('main/uam/tenant-key'), 3);
      final first = requests.first;
      expect(first.body, {
        'op': 'key.wrap',
        'client': 'acme',
        'key': 'main/uam/tenant-key',
        'requestId': 'r-1',
        'plaintext': base64.encode([1, 2]),
      });
      expect(first.headers.value('authorization'), 'Bearer demo.jwt.token');
      expect(first.headers.value('x-request-id'), 'r-1');
    });

    test('the error kinds: disabled and deleted fatal, unavailable and '
        'rate limited retryable, the rest neither', () async {
      final keys = client();
      addTearDown(keys.close);
      for (final (code, kind, fatal, retry) in [
        (403, TomSecretsKeyServiceErrorKind.keyDisabled, true, false),
        (410, TomSecretsKeyServiceErrorKind.keyDeleted, true, false),
        (409, TomSecretsKeyServiceErrorKind.keyPending, false, false),
        (403, TomSecretsKeyServiceErrorKind.notAuthorized, false, false),
        (400, TomSecretsKeyServiceErrorKind.invalidInput, false, false),
        (404, TomSecretsKeyServiceErrorKind.notFound, false, false),
        (503, TomSecretsKeyServiceErrorKind.unavailable, false, true),
        (429, TomSecretsKeyServiceErrorKind.rateLimited, false, true),
      ]) {
        status = code;
        answer = (_) => {
          'op': 'error',
          'kind': kind.wireName,
          'message': 'refused',
          'details': {'reason': 'demo'},
        };
        await expectLater(
          keys.status('main/uam/tenant-key'),
          throwsA(
            isA<TomSecretsKeyServiceException>()
                .having((e) => e.kind, 'kind', kind)
                .having((e) => e.isFatal, 'isFatal', fatal)
                .having((e) => e.isRetryable, 'isRetryable', retry)
                .having((e) => e.reason, 'reason', 'demo')
                .having((e) => e.status, 'status', code),
          ),
        );
      }
      // A proxy's 502 that is no answer of the key service: unavailable.
      status = 502;
      answer = (_) => {'op': 'error'};
      await expectLater(
        keys.status('main/uam/tenant-key'),
        throwsA(
          isA<TomSecretsKeyServiceException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsKeyServiceErrorKind.unavailable,
          ),
        ),
      );
    });

    test('an unreachable service is told apart', () async {
      final port = server.port;
      await server.close(force: true);
      final keys = TomSecretsKeyServiceClient(
        server: Uri.parse('http://127.0.0.1:$port'),
        client: 'acme',
        credential: TomSecretsOidcToken(() async => 't'),
        connectTimeout: const Duration(seconds: 2),
      );
      addTearDown(keys.close);
      await expectLater(
        keys.status('main/uam/tenant-key'),
        throwsA(
          isA<TomSecretsKeyServiceException>()
              .having(
                (e) => e.kind,
                'kind',
                TomSecretsKeyServiceErrorKind.unreachable,
              )
              .having((e) => e.isRetryable, 'isRetryable', true)
              .having((e) => e.status, 'status', isNull),
        ),
      );
    });

    test('the import: the vault\'s import key fetched, the material wrapped '
        'for it with CKM_RSA_AES_KEY_WRAP, never sent in clear', () async {
      final material = List<int>.generate(32, (i) => 255 - i);
      answer = (b) => switch (b['op']) {
        'key.importKey' => {
          'op': 'key.answer',
          'vault': 'main/uam',
          'kid': 'demo-kid',
          'jwk': {
            'kty': 'RSA',
            'kid': 'demo-kid',
            'n': _b64u(importKey.publicKey.modulus!),
            'e': _b64u(importKey.publicKey.exponent!),
          },
        },
        _ => {
          'op': 'key.answer',
          'key': 'main/uam/tenant-key',
          'state': 'pending',
          'expires': '2026-12-23T12:00:00Z',
        },
      };
      final keys = client();
      addTearDown(keys.close);
      final imported = await keys.importMaterial('main/uam', material);
      expect(imported.key, 'main/uam/tenant-key');
      final sent = requests.last.body;
      expect(sent['op'], 'key.import');
      expect(sent['kid'], 'demo-kid');
      expect(jsonEncode(sent), isNot(contains(base64.encode(material))));
      expect(
        TomRsaAesKeyWrap.unwrap(
          importKey.privateKey,
          base64.decode('${sent['wrapped']}'),
        ),
        material,
      );
      await expectLater(
        keys.importMaterial('main/uam', [1, 2, 3]),
        throwsA(
          isA<TomSecretsKeyServiceException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsKeyServiceErrorKind.invalidInput,
          ),
        ),
      );
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('an AWS proof: made for the server id read from /v1/identity (read '
        'once), fresh for each request, sent as TSM-AWS', () async {
      answer = (_) => {'op': 'key.answer', 'state': 'enabled'};
      identityReads = 0;
      late TomSecretsKeyServiceClient keys;
      var made = 0;
      keys = client(
        TomSecretsAwsProof(
          () async => 'proof-${++made}-${await keys.serverId()}',
        ),
      );
      addTearDown(keys.close);
      await keys.status('main/uam/tenant-key');
      await keys.status('main/uam/tenant-key');
      expect(requests.map((r) => r.headers.value('authorization')), [
        'TSM-AWS proof-1-demo-fingerprint',
        'TSM-AWS proof-2-demo-fingerprint',
      ]);
      expect(identityReads, 1);
    });

    test('a token file is read again for every request', () async {
      answer = (_) => {'op': 'key.answer', 'state': 'enabled'};
      final dir = Directory.systemTemp.createTempSync('tsm_key_token');
      addTearDown(() => dir.deleteSync(recursive: true));
      final file = File('${dir.path}/token')..writeAsStringSync('first\n');
      final keys = client(TomSecretsOidcTokenFile(file.path));
      addTearDown(keys.close);
      await keys.status('main/uam/tenant-key');
      file.writeAsStringSync('second');
      await keys.status('main/uam/tenant-key');
      expect(requests.map((r) => r.headers.value('authorization')), [
        'Bearer first',
        'Bearer second',
      ]);
    });
  });
}
