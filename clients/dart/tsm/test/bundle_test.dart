// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm bundle` (L-C, protocol.md 6.30): the values of a references
/// file read from the service in the test's process (one request) and
/// sealed under a fake Google Cloud KMS key on loopback (the metadata
/// server's token, `:encrypt` bound to `tsm-bundle:<id>`); the bundle opens
/// with `tom_secrets_provider`'s `TomSecretsBundle.open` with the values,
/// their versions and the subject, and holds no value in the clear. Bad
/// arguments are refused before anything is read. Demo data, fake KMS.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_provider/bundle.dart' as deploy;

import 'support/demo.dart';

/// Google Cloud KMS and its metadata server: a "wrapped" key is its binding
/// and the key reversed.
Future<HttpServer> _fakeKms() async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    final text = await utf8.decodeStream(request);
    final body = text.isEmpty ? const {} : jsonDecode(text) as Map;
    final r = request.response..headers.contentType = ContentType.json;
    final path = request.uri.path;
    if (path.startsWith('/computeMetadata/')) {
      r.write(jsonEncode({'access_token': 'demo-ci', 'expires_in': 3600}));
    } else if (path.endsWith(':encrypt')) {
      r.write(
        jsonEncode({
          'ciphertext': base64.encode(
            utf8.encode(
              jsonEncode({
                'b': body['additionalAuthenticatedData'],
                'k': base64.encode(
                  base64.decode(body['plaintext'] as String).reversed.toList(),
                ),
              }),
            ),
          ),
        }),
      );
    } else if (path.endsWith(':decrypt')) {
      final m =
          jsonDecode(utf8.decode(base64.decode(body['ciphertext'] as String)))
              as Map;
      if (m['b'] != body['additionalAuthenticatedData']) {
        r.statusCode = 400;
        r.write('{}');
      } else {
        r.write(
          jsonEncode({
            'plaintext': base64.encode(
              base64.decode(m['k'] as String).reversed.toList(),
            ),
          }),
        );
      }
    } else {
      r.statusCode = 404;
    }
    await r.close();
  });
  return server;
}

void main() {
  late Demo demo;
  late TomInMemorySecretStore keychain;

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
  });

  test('seals the references file under the KMS key; the bundle opens with '
      'the values, their versions and the subject', () async {
    final kms = await _fakeKms();
    addTearDown(() => kms.close(force: true));
    final endpoint = 'http://127.0.0.1:${kms.port}/';
    demo.environmentOverrides = {'GCE_METADATA_HOST': '127.0.0.1:${kms.port}'};
    const key =
        'projects/acme-demo/locations/europe-west3/keyRings/tsm/cryptoKeys/'
        'web-api';
    final refs = File('${demo.dir}/function.refs')
      ..writeAsStringSync(
        '# the web API\nprimary/Db/Main\nprimary/Db/Main#UserName\n\n'
        'team/Api/Token\n',
      );
    final out = '${demo.dir}/secrets.tsmb';
    final r = await demo.tsm([
      'bundle',
      '--refs',
      refs.path,
      '--kms',
      'gcp:$key',
      '--kms-endpoint',
      endpoint,
      '--subject',
      'gcp:acme-demo:web-api@acme-demo.iam.gserviceaccount.com',
      '--expires',
      '7d',
      '--out',
      out,
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('bundle: 3 value(s) sealed into $out'));
    final bytes = File(out).readAsBytesSync();
    expect(
      utf8.decode(bytes, allowMalformed: true),
      allOf(isNot(contains('demo-db-pw')), isNot(contains('demo-api-token'))),
    );
    final bundle = await deploy.TomSecretsBundle.open(
      bytes,
      environment: {'GCE_METADATA_HOST': '127.0.0.1:${kms.port}'},
      endpoint: Uri.parse(endpoint),
    );
    expect(bundle.header.kms.toString(), 'gcp:$key');
    expect(
      bundle.subject,
      'gcp:acme-demo:web-api@acme-demo.iam.gserviceaccount.com',
    );
    expect(bundle.value('primary/Db/Main').text, 'demo-db-pw');
    expect(bundle.value('primary/Db/Main#UserName').text, 'demo-user');
    expect(bundle.value('team/Api/Token').text, 'demo-api-token');
    expect(
      bundle.value('team/Api/Token').version,
      matches(RegExp(r'^\d{4}-\d{2}-\d{2}T\S+Z \S+$')),
    );
    expect(bundle.expires.difference(bundle.created), const Duration(days: 7));
  });

  test('refused before anything is read: no references, no KMS key, an '
      'unknown provider, a lifetime past a year', () async {
    final cases = [
      ['bundle', '--kms', 'aws:arn:aws:kms:eu-central-1:1:key/x'],
      ['bundle', '--ref', 'team/Api/Token'],
      ['bundle', '--ref', 'team/Api/Token', '--kms', 'vault:transit/x'],
      ['bundle', '--ref', 'a', '--ref', 'a', '--kms', 'aws:k'],
      ['bundle', '--ref', 'a', '--kms', 'aws:k', '--expires', '400d'],
    ];
    for (final args in cases) {
      final r = await demo.tsm(args, keychain: keychain);
      expect(r.code, isNot(0), reason: '$args: $r');
    }
  });
}
