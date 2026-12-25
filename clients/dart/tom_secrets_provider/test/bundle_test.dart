// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-C, KMS-sealed deploy bundles (protocol.md 6.30): sealed and
/// opened against a fake of each KMS's REST shape in the test's process —
/// AWS KMS (`TrentService.Encrypt` / `Decrypt` signed with SigV4, the
/// encryption context), Google Cloud KMS (`:encrypt` / `:decrypt`, the
/// metadata server's token, the associated data), Azure Key Vault
/// (`wrapkey` / `unwrapkey`, the managed identity's token). For each: the
/// values come back with their versions, the data key bound to
/// `tsm-bundle:<id>`, one unwrap per open; another identity is refused
/// (`kms`), a changed bundle does not open (`sealed`), an expired one is
/// refused (`expired`). The header reader takes the protocol's vector and
/// refuses its refused headers. Demo values and fake clouds only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_core_secrets_providers/azure.dart'
    show TomAzureKeyVaultKeyEncryptionKey;
import 'package:tom_secrets_provider/bundle.dart';

/// A fake cloud: the KMS of [provider] and its identity endpoint on one
/// loopback port. Only [allowed] (an access key id or a token) may use the
/// key; a "wrapped" key names its binding and the key reversed.
final class _FakeCloud {
  _FakeCloud._(this.server, this.provider);

  static Future<_FakeCloud> start(String provider) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final cloud = _FakeCloud._(server, provider);
    server.listen(cloud._handle);
    return cloud;
  }

  final HttpServer server;
  final String provider;

  /// The credential the KMS accepts.
  String allowed = 'function-role';

  /// The token the identity endpoint hands out.
  String identity = 'function-role';

  /// The bindings the KMS was asked to unwrap under.
  final List<String> unwrapped = [];

  String get base => 'http://127.0.0.1:${server.port}';

  TomSecretsKmsKey get kms => TomSecretsKmsKey.parse(switch (provider) {
    'aws' => 'aws:arn:aws:kms:eu-central-1:111122223333:key/demo-bundle',
    'gcp' =>
      'gcp:projects/acme-demo/locations/europe-west3/keyRings/tsm/'
          'cryptoKeys/bundle',
    _ => 'azure:$base/keys/tsm-bundle',
  });

  Uri? get endpoint => provider == 'azure' ? null : Uri.parse('$base/');

  /// The function's environment with the identity [who].
  Map<String, String> environment(String who) => switch (provider) {
    'aws' => {
      'AWS_ACCESS_KEY_ID': who,
      'AWS_SECRET_ACCESS_KEY': 'demo-secret-of-$who',
      'AWS_SESSION_TOKEN': 'demo-session',
    },
    'gcp' => {'GCE_METADATA_HOST': '127.0.0.1:${server.port}'},
    _ => {
      'IDENTITY_ENDPOINT': '$base/identity',
      'IDENTITY_HEADER': 'demo-identity-header',
    },
  };

  static String _wrap(String binding, List<int> key) => base64.encode(
    utf8.encode(
      jsonEncode({'b': binding, 'k': base64.encode(key.reversed.toList())}),
    ),
  );

  static List<int>? _unwrap(String binding, String wrapped) {
    final m = jsonDecode(utf8.decode(base64.decode(wrapped))) as Map;
    if (m['b'] != binding) return null;
    return base64.decode(m['k'] as String).reversed.toList();
  }

  static List<int> _b64url(String s) =>
      base64Url.decode(base64Url.normalize(s));

  Future<void> _handle(HttpRequest request) async {
    final r = request.response..headers.contentType = ContentType.json;
    final text = await utf8.decodeStream(request);
    final body = text.isEmpty ? const {} : jsonDecode(text) as Map;
    void deny(int status, Map<String, Object?> json) {
      r.statusCode = status;
      r.write(jsonEncode(json));
    }

    final path = request.uri.path;
    final auth = request.headers.value('authorization') ?? '';
    switch (provider) {
      case 'aws':
        final target = request.headers.value('x-amz-target');
        final binding = jsonEncode(body['EncryptionContext']);
        if (!auth.contains('Credential=$allowed/')) {
          deny(400, {
            '__type': 'AccessDeniedException',
            'message': 'not authorized to use the key',
          });
        } else if (target == 'TrentService.Encrypt') {
          r.write(
            jsonEncode({
              'CiphertextBlob': _wrap(
                binding,
                base64.decode(body['Plaintext'] as String),
              ),
            }),
          );
        } else if (target == 'TrentService.Decrypt') {
          unwrapped.add(binding);
          final key = _unwrap(binding, body['CiphertextBlob'] as String);
          key == null
              ? deny(400, {'__type': 'InvalidCiphertextException'})
              : r.write(jsonEncode({'Plaintext': base64.encode(key)}));
        }
      case 'gcp':
        final binding = utf8.decode(
          base64.decode('${body['additionalAuthenticatedData'] ?? ''}'),
        );
        if (path.startsWith('/computeMetadata/')) {
          r.write(jsonEncode({'access_token': identity, 'expires_in': 3600}));
        } else if (auth != 'Bearer $allowed') {
          deny(403, {
            'error': {'code': 403, 'status': 'PERMISSION_DENIED'},
          });
        } else if (path.endsWith(':encrypt')) {
          r.write(
            jsonEncode({
              'ciphertext': _wrap(
                binding,
                base64.decode(body['plaintext'] as String),
              ),
            }),
          );
        } else if (path.endsWith(':decrypt')) {
          unwrapped.add(binding);
          final key = _unwrap(binding, body['ciphertext'] as String);
          key == null
              ? deny(400, {
                  'error': {'status': 'INVALID_ARGUMENT'},
                })
              : r.write(jsonEncode({'plaintext': base64.encode(key)}));
        }
      default:
        if (path == '/identity') {
          r.write(jsonEncode({'access_token': identity, 'expires_in': '3600'}));
        } else if (auth != 'Bearer $allowed') {
          deny(403, {
            'error': {'code': 'Forbidden'},
          });
        } else if (request.method == 'GET' && path == '/keys/tsm-bundle') {
          r.write(
            jsonEncode({
              'key': {'kid': '$base/keys/tsm-bundle/v1'},
            }),
          );
        } else if (path == '/keys/tsm-bundle/v1/wrapkey') {
          // The framed value names the data key's id (its binding).
          r.write(
            jsonEncode({
              'kid': '$base/keys/tsm-bundle/v1',
              'value': base64Url
                  .encode(
                    utf8.encode(
                      _wrap('azure', _b64url(body['value'] as String)),
                    ),
                  )
                  .replaceAll('=', ''),
            }),
          );
        } else if (path == '/keys/tsm-bundle/v1/unwrapkey') {
          final frame = _unwrap(
            'azure',
            utf8.decode(_b64url(body['value'] as String)),
          )!;
          final idLength = frame[0];
          unwrapped.add(utf8.decode(frame.sublist(1, 1 + idLength)));
          r.write(
            jsonEncode({
              'kid': '$base/keys/tsm-bundle/v1',
              'value': base64Url.encode(frame).replaceAll('=', ''),
            }),
          );
        } else {
          deny(404, {
            'error': {'code': 'NotFound'},
          });
        }
    }
    await r.close();
  }

  Future<void> close() => server.close(force: true);
}

final _values = [
  TomSecretsBundleValue.text(
    'team/Api/Token',
    'demo-api-token',
    version: '2026-12-24T10:00:00.000Z 3',
  ),
  TomSecretsBundleValue.text(
    'team/Db/Main#UserName',
    'demo-user',
    version: '2026-12-20T08:00:00.000Z 1',
  ),
  TomSecretsBundleValue.bytes('team/Certs/Web#cert.der', [
    0,
    1,
    2,
    255,
  ], version: '2026-12-01T00:00:00.000Z 2'),
];

String _bindingOf(String provider, String id) => switch (provider) {
  'aws' => jsonEncode({'tom-data-key': 'tsm-bundle:$id'}),
  _ => 'tsm-bundle:$id',
};

void main() {
  for (final provider in ['aws', 'gcp', 'azure']) {
    group('$provider:', () {
      late _FakeCloud cloud;
      setUp(() async => cloud = await _FakeCloud.start(provider));
      tearDown(() => cloud.close());

      Future<Uint8List> seal({DateTime? expires}) => TomSecretsBundle.seal(
        values: _values,
        kms: cloud.kms,
        subject: 'aws:111122223333:web-api',
        expires: expires ?? DateTime.now().add(const Duration(days: 7)),
        kek: cloud.kms.keyEncryptionKey(
          environment: cloud.environment('function-role'),
          endpoint: cloud.endpoint,
        ),
      );

      test('sealed, then opened with one unwrap bound to its id; the values '
          'with their versions', () async {
        final data = await seal();
        final text = utf8.decode(data, allowMalformed: true);
        expect(text, isNot(contains('demo-api-token')));
        expect(text, isNot(contains('demo-user')));
        final header = TomSecretsBundleHeader.read(data);
        expect(header.kms.toString(), cloud.kms.toString());
        final bundle = await TomSecretsBundle.open(
          data,
          environment: cloud.environment('function-role'),
          endpoint: cloud.endpoint,
        );
        expect(cloud.unwrapped, [_bindingOf(provider, header.id)]);
        expect(bundle.subject, 'aws:111122223333:web-api');
        expect(bundle.value('team/Api/Token').text, 'demo-api-token');
        expect(
          bundle.value('team/Api/Token').version,
          '2026-12-24T10:00:00.000Z 3',
        );
        expect(bundle.value('team/Db/Main#UserName').text, 'demo-user');
        expect(bundle.value('team/Certs/Web#cert.der').bytes, [0, 1, 2, 255]);
        expect(
          () => bundle.value('team/Other'),
          throwsA(
            isA<TomSecretsBundleException>().having(
              (e) => e.code,
              'code',
              'missing',
            ),
          ),
        );
        expect('${bundle.values.first}', isNot(contains('demo-api-token')));
      });

      test('another identity is refused by the KMS; a changed bundle does '
          'not open; an expired one is refused', () async {
        final data = await seal();
        // AWS: another role's keys; elsewhere the identity endpoint hands
        // out another token.
        cloud.identity = 'another-role';
        await expectLater(
          TomSecretsBundle.open(
            data,
            environment: cloud.environment('another-role'),
            endpoint: cloud.endpoint,
          ),
          throwsA(
            isA<TomSecretsBundleException>().having(
              (e) => e.code,
              'code',
              'kms',
            ),
          ),
        );
        cloud.identity = 'function-role';
        final changed = Uint8List.fromList(data)..[data.length - 20] ^= 1;
        await expectLater(
          TomSecretsBundle.open(
            changed,
            environment: cloud.environment('function-role'),
            endpoint: cloud.endpoint,
          ),
          throwsA(
            isA<TomSecretsBundleException>().having(
              (e) => e.code,
              'code',
              'sealed',
            ),
          ),
        );
        await expectLater(
          TomSecretsBundle.open(
            data,
            environment: cloud.environment('function-role'),
            endpoint: cloud.endpoint,
            now: DateTime.now().add(const Duration(days: 8)),
          ),
          throwsA(
            isA<TomSecretsBundleException>().having(
              (e) => e.code,
              'code',
              'expired',
            ),
          ),
        );
      });
    });
  }

  test('the header of the protocol\'s vector is read; its refused headers '
      'are refused', () {
    final file = File('../../../protocol/vectors/workloads.json');
    final vectors = jsonDecode(file.readAsStringSync()) as Map;
    final bundle = vectors['bundle'] as Map;
    final hex = bundle['headerHex'] as String;
    List<int> bytes(String h) => [
      for (var i = 0; i < h.length; i += 2)
        int.parse(h.substring(i, i + 2), radix: 16),
    ];
    final data = [...bytes(hex), ...List<int>.filled(32, 0)];
    final header = TomSecretsBundleHeader.read(data);
    final parsed = bundle['parsed'] as Map;
    expect(header.header, parsed['header']);
    expect(header.cipherOffset, parsed['cipherOffset']);
    expect(header.dataKeyId, 'tsm-bundle:${(parsed['header'] as Map)['id']}');
    for (final refused in vectors['refusedHeaders'] as List) {
      final r = refused as Map;
      final hexOf = bytes(r['hex'] as String);
      if (!utf8.decode(hexOf, allowMalformed: true).contains('tsm-bundle')) {
        continue; // sealed state (6.31), another format
      }
      expect(
        () => TomSecretsBundleHeader.read(hexOf),
        throwsA(isA<TomSecretsBundleException>()),
        reason: '${r['why']}',
      );
    }
  });

  // The function libraries' vectors (serverless.json, written by
  // tool/vectors_dart) open here as they must in Go, TypeScript, Python and
  // Java: each provider's wrapped key, unwrapped by a fake KMS that answers
  // what the vector says (Azure: the framed value the vault answers).
  final serverless =
      jsonDecode(
            File(
              '../../../protocol/vectors/serverless.json',
            ).readAsStringSync(),
          )
          as Map;
  for (final v in (serverless['bundles'] as List).cast<Map>()) {
    test('the serverless vector of ${v['provider']} opens; changed and '
        'expired are refused', () async {
      final kek = _VectorKek(v);
      final now = DateTime.parse(v['now'] as String);
      final bundle = await TomSecretsBundle.open(
        base64.decode(v['bundle'] as String),
        kek: kek,
        now: now,
      );
      expect(kek.bindings, [v['binding']]);
      expect(bundle.subject, v['subject']);
      for (final expected in (v['values'] as List).cast<Map>()) {
        final value = bundle.value(expected['ref'] as String);
        expect(value.version, expected['version']);
        expected['encoding'] == 'base64'
            ? expect(value.bytes, base64.decode(expected['value'] as String))
            : expect(value.text, expected['value']);
      }
      await expectLater(
        TomSecretsBundle.open(
          base64.decode(v['changed'] as String),
          kek: kek,
          now: now,
        ),
        throwsA(
          isA<TomSecretsBundleException>().having(
            (e) => e.code,
            'code',
            'sealed',
          ),
        ),
      );
      await expectLater(
        TomSecretsBundle.open(
          base64.decode(v['bundle'] as String),
          kek: kek,
          now: DateTime.parse(v['afterExpiry'] as String),
        ),
        throwsA(
          isA<TomSecretsBundleException>().having(
            (e) => e.code,
            'code',
            'expired',
          ),
        ),
      );
    });
  }

  test('seal refuses a lifetime past a year and a reference named twice', () {
    final kms = TomSecretsKmsKey.parse('aws:arn:aws:kms:eu-central-1:1:key/x');
    expect(
      () => TomSecretsBundle.seal(
        values: _values,
        kms: kms,
        expires: DateTime.now().add(const Duration(days: 400)),
      ),
      throwsA(isA<TomSecretsBundleException>()),
    );
    expect(
      () => TomSecretsBundle.seal(
        values: [_values.first, _values.first],
        kms: kms,
        expires: DateTime.now().add(const Duration(days: 1)),
      ),
      throwsA(isA<TomSecretsBundleException>()),
    );
    expect(
      () => TomSecretsKmsKey.parse('vault:transit/key'),
      throwsA(isA<TomSecretsBundleException>()),
    );
    expect(
      () => TomSecretsKmsKey.parse('gcp:not-a-key-name'),
      throwsA(isA<TomSecretsBundleException>()),
    );
  });

  test('secret:bundle: reads the deployed bundle once', () async {
    final cloud = await _FakeCloud.start('gcp');
    addTearDown(cloud.close);
    final data = await TomSecretsBundle.seal(
      values: _values,
      kms: cloud.kms,
      expires: DateTime.now().add(const Duration(days: 1)),
      kek: cloud.kms.keyEncryptionKey(
        environment: cloud.environment('function-role'),
        endpoint: cloud.endpoint,
      ),
    );
    final provider = TomBundleSecretsProvider(
      () => TomSecretsBundle.open(
        data,
        environment: cloud.environment('function-role'),
        endpoint: cloud.endpoint,
      ),
    );
    final payload = await provider.fetch(
      TomSecretReference.parse('secret:bundle:team/Db/Main#UserName'),
    );
    expect(payload.data, 'demo-user');
    expect(payload.version, '2026-12-20T08:00:00.000Z 1');
    await provider.fetch(
      TomSecretReference.parse('secret:bundle:team/Api/Token'),
    );
    expect(cloud.unwrapped, hasLength(1));
    await expectLater(
      provider.fetch(TomSecretReference.parse('secret:bundle:team/Missing')),
      throwsA(
        isA<TomSecretsException>().having(
          (e) => e.key,
          'key',
          'secrets.fetch.not_found',
        ),
      ),
    );
  });
}

/// The fake KMS of a serverless vector: it unwraps the vector's wrapped key
/// under its binding only.
final class _VectorKek implements TomKeyEncryptionKey {
  _VectorKek(this.vector);

  final Map vector;
  final List<String> bindings = [];

  @override
  String get id => 'vector';

  @override
  Future<List<int>> wrap(List<int> dataKey, {required String keyId}) =>
      throw UnimplementedError();

  @override
  Future<List<int>> unwrap(List<int> wrapped, {required String keyId}) async {
    bindings.add(keyId);
    final fake = vector['fake'] as Map;
    if (vector['provider'] != 'azure') {
      if (keyId != vector['binding']) throw StateError('another binding');
      return base64.decode(fake['dataKey'] as String);
    }
    final key = TomAzureKeyVaultKeyEncryptionKey.unframed(
      base64Url.decode(base64Url.normalize(fake['frame'] as String)),
      keyId,
      32,
    );
    return key ?? (throw StateError('another binding'));
  }
}
