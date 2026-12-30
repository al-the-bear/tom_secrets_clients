// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm sync --to kubernetes` (K-D, protocol.md 6.29), the writer:
/// against a fake Kubernetes API (namespaced Secrets, label selectors), a
/// pass writes the planned Secrets labelled and annotated, passes the
/// versions the cluster holds to the plan, leaves unchanged ones, updates a
/// changed one, removes a labelled Secret no entry asks for, and never
/// touches a Secret of the same name it did not write. Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_secrets_providers/kubernetes.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

/// A fake API server: Secrets by `<namespace>/<name>`.
final class _FakeApi {
  _FakeApi._(this._server);

  static Future<_FakeApi> start() async {
    final api = _FakeApi._(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    api._server.listen(api._handle);
    return api;
  }

  final HttpServer _server;
  final Map<String, Map<String, Object?>> secrets = {};
  final List<String> calls = [];
  int _version = 1;

  Uri get url => Uri.parse('http://127.0.0.1:${_server.port}/');

  Future<void> _handle(HttpRequest request) async {
    final body = await utf8.decoder.bind(request).join();
    final parts = request.uri.pathSegments;
    // api/v1/namespaces/<ns>/secrets[/<name>]
    final ns = parts[3];
    final name = parts.length > 5 ? parts[5] : null;
    calls.add('${request.method} $ns${name == null ? '' : '/$name'}');
    Object? answer;
    var status = 200;
    switch ((request.method, name)) {
      case ('GET', null):
        final selector = request.uri.queryParameters['labelSelector'];
        answer = {
          'items': [
            for (final e in secrets.entries)
              if (e.key.startsWith('$ns/') &&
                  (selector == null ||
                      selector.split(',').every((kv) {
                        final i = kv.indexOf('=');
                        return ((e.value['metadata']! as Map)['labels']
                                as Map?)?[kv.substring(0, i)] ==
                            kv.substring(i + 1);
                      })))
                e.value,
          ],
          'metadata': {},
        };
      case ('GET', final n?):
        answer = secrets['$ns/$n'];
        if (answer == null) status = 404;
      case ('POST', null):
        final s = (jsonDecode(body) as Map).cast<String, Object?>();
        final n = (s['metadata']! as Map)['name'];
        if (secrets.containsKey('$ns/$n')) {
          status = 409;
        } else {
          (s['metadata']! as Map)['resourceVersion'] = '${_version++}';
          answer = secrets['$ns/$n'] = s;
          status = 201;
        }
      case ('PUT', final n?):
        final s = (jsonDecode(body) as Map).cast<String, Object?>();
        (s['metadata']! as Map)['resourceVersion'] = '${_version++}';
        answer = secrets['$ns/$n'] = s;
      case ('DELETE', final n?):
        status = secrets.remove('$ns/$n') == null ? 404 : 200;
        answer = {};
      default:
        status = 405;
    }
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(answer ?? {}));
    await request.response.close();
  }

  Future<void> close() => _server.close(force: true);
}

Map<String, Object?> _secret(
  String ns,
  String name, {
  required String version,
  Map<String, Object?>? data,
}) => {
  'namespace': ns,
  'name': name,
  'reference': 'team/Api/Token',
  'version': version,
  if (data == null) 'unchanged': true else 'data': data,
};

void main() {
  late _FakeApi api;
  late TsmKubernetesSync sync;

  setUp(() async {
    api = await _FakeApi.start();
    addTearDown(api.close);
    sync = TsmKubernetesSync(
      provider: TomKubernetesSecretsProvider(
        apiServer: api.url,
        token: () async => 'demo-sa-token',
        writer: tsmSyncManagedBy,
      ),
      namespaces: ['apps'],
    );
  });

  test(
    'a pass writes the plan labelled and annotated, passes what the '
    'cluster holds, updates a changed Secret and removes an orphan',
    () async {
      final asked = <Map<String, String>>[];
      var pass = await sync.pass((have) async {
        asked.add(have);
        return {
          'secrets': [
            _secret(
              'apps',
              'api-token',
              version: '2026-12-24T10:00:00.000Z',
              data: {
                'token': {'value': 'demo-api-token', 'encoding': 'utf8'},
                'cert': {
                  'value': base64.encode([0, 1, 2]),
                  'encoding': 'base64',
                },
              },
            ),
          ],
          'refused': [
            {
              'reference': 'team/Db/Main',
              'reason': 'production',
              'target': 'apps/db',
            },
          ],
        };
      });
      expect(asked.single, isEmpty);
      expect(pass.written, ['apps/api-token']);
      expect(pass.refused.single['reason'], 'production');
      final written = api.secrets['apps/api-token']!;
      final meta = written['metadata']! as Map;
      expect(meta['labels'], {
        'app.kubernetes.io/managed-by': 'tom-secrets-manager',
        'tom-writer': 'tom-secrets-manager',
      });
      // The binary `cert` makes it the provider's own request, with the
      // annotation record putSecret writes.
      expect(meta['annotations'], {
        'tom-secrets-manager/reference': 'team/Api/Token',
        'tom-secrets-manager/version': '2026-12-24T10:00:00.000Z',
        'tom-writer/annotations':
            'tom-secrets-manager/reference,tom-secrets-manager/version',
      });
      expect(written['type'], 'Opaque');
      expect(
        utf8.decode(
          base64.decode((written['data']! as Map)['token'] as String),
        ),
        'demo-api-token',
      );
      expect(base64.decode((written['data']! as Map)['cert'] as String), [
        0,
        1,
        2,
      ]);

      // The next pass: the cluster holds that version; the plan says so.
      pass = await sync.pass((have) async {
        asked.add(have);
        return {
          'secrets': [
            _secret('apps', 'api-token', version: '2026-12-24T10:00:00.000Z'),
          ],
        };
      });
      expect(asked.last, {'apps/api-token': '2026-12-24T10:00:00.000Z'});
      expect(pass.unchanged, ['apps/api-token']);
      expect(pass.written, isEmpty);

      // A new version replaces the data and the version annotation.
      pass = await sync.pass(
        (have) async => {
          'secrets': [
            _secret(
              'apps',
              'api-token',
              version: '2026-12-24T11:00:00.000Z',
              data: {
                'token': {'value': 'demo-api-token-2', 'encoding': 'utf8'},
              },
            ),
          ],
        },
      );
      expect(pass.written, ['apps/api-token']);
      final updated = api.secrets['apps/api-token']!;
      // Text only: written by putSecret, its annotations replacing those it
      // recorded, the labels the same.
      expect((updated['metadata']! as Map)['annotations'], {
        'tom-secrets-manager/reference': 'team/Api/Token',
        'tom-secrets-manager/version': '2026-12-24T11:00:00.000Z',
        'tom-writer/annotations':
            'tom-secrets-manager/reference,tom-secrets-manager/version',
      });
      expect((updated['metadata']! as Map)['labels'], {
        'app.kubernetes.io/managed-by': 'tom-secrets-manager',
        'tom-writer': 'tom-secrets-manager',
      });
      expect((updated['data']! as Map).keys, ['token']);

      // The entry no longer asks: the labelled Secret is removed.
      pass = await sync.pass((have) async => {'secrets': []});
      expect(pass.removed, ['apps/api-token']);
      expect(api.secrets, isEmpty);
    },
  );

  test('a Secret of that name it did not write is never touched, nor '
      'removed', () async {
    api.secrets['apps/api-token'] = {
      'apiVersion': 'v1',
      'kind': 'Secret',
      'metadata': {'name': 'api-token', 'namespace': 'apps'},
      'data': {'value': base64.encode(utf8.encode('someone-elses'))},
    };
    final pass = await sync.pass(
      (have) async => {
        'secrets': [
          _secret(
            'apps',
            'api-token',
            version: 'v1',
            data: {
              'value': {'value': 'demo-api-token', 'encoding': 'utf8'},
            },
          ),
        ],
      },
    );
    expect(pass.written, isEmpty);
    expect(pass.failed.single, contains('not written by tsm'));
    expect(
      utf8.decode(
        base64.decode(
          (api.secrets['apps/api-token']!['data']! as Map)['value'] as String,
        ),
      ),
      'someone-elses',
    );
    final again = await sync.pass((have) async => {'secrets': []});
    expect(again.removed, isEmpty);
    expect(api.secrets, contains('apps/api-token'));
  });

  test('--expires: days or a time', () {
    final now = DateTime.utc(2026, 12, 24);
    expect(tsmExpiresOption(null, now), isNull);
    expect(tsmExpiresOption('7d', now), DateTime.utc(2026, 12, 31));
    expect(
      tsmExpiresOption('2027-01-15T00:00:00Z', now),
      DateTime.utc(2027, 1, 15),
    );
    expect(() => tsmExpiresOption('soon', now), throwsA(isA<TsmFailure>()));
  });
}
