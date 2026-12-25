// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm sync --to gcp-secret-manager | azure-key-vault` (L-D,
/// protocol.md 6.30) end to end: the service in the test's process plans,
/// tsm writes into a fake of each store's REST API on loopback (Google
/// Secret Manager with the metadata server's token, Azure Key Vault with
/// the managed identity's), reached through `--endpoint` / `--vault`. A
/// production secret is refused until the approvers' `cloud-sync`
/// exception; then written labelled as tom-secrets-manager's with its
/// version, updated when the value changes, deleted when the entry stops
/// asking; a secret of that name another writer put there is never touched.
/// AWS runs against LocalStack in `cloud_sync_localstack_test.dart`. Demo
/// data and fake clouds only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart'
    show TomSecretsService;

import 'support/demo.dart';

/// A secret store in memory: name → value versions and labels.
abstract class _FakeStore {
  _FakeStore(this.server) {
    server.listen(_serve);
  }

  final HttpServer server;
  final Map<String, List<String>> values = {};
  final Map<String, Map<String, String>> labels = {};

  String get base => 'http://127.0.0.1:${server.port}';

  /// The environment the identity is taken from.
  Map<String, String> get environment;

  /// tsm's options naming the store.
  List<String> get options;

  /// The id tsm sync takes.
  String get destination;

  /// The name an entry asks for.
  String get name;

  Future<void> _serve(HttpRequest request) async {
    final text = await utf8.decodeStream(request);
    final body = text.isEmpty ? const <String, Object?>{} : jsonDecode(text);
    final (status, json) = handle(request, (body as Map).cast());
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(json));
    await request.response.close();
  }

  (int, Object?) handle(HttpRequest request, Map<String, Object?> body);

  Future<void> close() => server.close(force: true);
}

final class _FakeGcp extends _FakeStore {
  _FakeGcp(super.server);

  @override
  String get destination => 'gcp-secret-manager';

  @override
  String get name => 'web-api-token';

  @override
  Map<String, String> get environment => {
    'GCE_METADATA_HOST': '127.0.0.1:${server.port}',
  };

  @override
  List<String> get options => ['--project', 'demo', '--endpoint', '$base/'];

  @override
  (int, Object?) handle(HttpRequest request, Map<String, Object?> body) {
    final path = request.uri.path;
    if (path.startsWith('/computeMetadata/')) {
      return (200, {'access_token': 'demo-gcp-token', 'expires_in': 3600});
    }
    if (request.headers.value('authorization') != 'Bearer demo-gcp-token') {
      return (
        403,
        {
          'error': {'status': 'PERMISSION_DENIED'},
        },
      );
    }
    const prefix = '/v1/projects/demo/secrets';
    if (!path.startsWith(prefix)) return (404, {});
    final rest = path.substring(prefix.length);
    if (rest.isEmpty && request.method == 'POST') {
      final id = request.uri.queryParameters['secretId']!;
      labels[id] = (body['labels']! as Map).cast();
      values[id] = [];
      return (200, {'name': 'projects/demo/secrets/$id'});
    }
    if (rest.isEmpty && request.method == 'GET') {
      return (
        200,
        {
          'secrets': [
            for (final id in labels.keys)
              {'name': 'projects/demo/secrets/$id', 'labels': labels[id]},
          ],
        },
      );
    }
    final m = RegExp(r'^/([^/:]+)(.*)$').firstMatch(rest)!;
    final id = m.group(1)!;
    final tail = m.group(2)!;
    if (!labels.containsKey(id)) return (404, {});
    if (tail.isEmpty && request.method == 'PATCH') {
      labels[id] = (body['labels']! as Map).cast();
      return (200, {'name': 'projects/demo/secrets/$id'});
    }
    if (tail.isEmpty && request.method == 'DELETE') {
      labels.remove(id);
      values.remove(id);
      return (200, {});
    }
    if (tail == ':addVersion') {
      values[id]!.add(
        utf8.decode(base64.decode((body['payload']! as Map)['data'] as String)),
      );
      return (
        200,
        {'name': 'projects/demo/secrets/$id/versions/${values[id]!.length}'},
      );
    }
    return (404, {});
  }
}

final class _FakeAzure extends _FakeStore {
  _FakeAzure(super.server);

  @override
  String get destination => 'azure-key-vault';

  @override
  String get name => 'web-api-token';

  @override
  Map<String, String> get environment => {
    'IDENTITY_ENDPOINT': '$base/identity',
    'IDENTITY_HEADER': 'demo-identity-header',
  };

  @override
  List<String> get options => ['--vault', '$base/'];

  @override
  (int, Object?) handle(HttpRequest request, Map<String, Object?> body) {
    final segments = request.uri.pathSegments;
    if (request.uri.path == '/identity') {
      return (200, {'access_token': 'demo-azure-token', 'expires_in': '3600'});
    }
    if (request.headers.value('authorization') != 'Bearer demo-azure-token') {
      return (
        403,
        {
          'error': {'code': 'Forbidden'},
        },
      );
    }
    if (segments.length == 1 && request.method == 'GET') {
      return (
        200,
        {
          'value': [
            for (final n in values.keys)
              {'id': '$base/secrets/$n', 'tags': labels[n]},
          ],
          'nextLink': null,
        },
      );
    }
    final name = segments[1];
    switch (request.method) {
      case 'PUT':
        values.putIfAbsent(name, () => []).add(body['value']! as String);
        labels[name] = (body['tags']! as Map).cast();
        return (200, {'id': '$base/secrets/$name/v${values[name]!.length}'});
      case 'GET':
        if (!values.containsKey(name)) return (404, {});
        return (
          200,
          {
            'id': '$base/secrets/$name/v${values[name]!.length}',
            'value': values[name]!.last,
          },
        );
      case 'DELETE':
        if (values.remove(name) == null) return (404, {});
        labels.remove(name);
        return (200, {});
    }
    return (405, {});
  }
}

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomInMemorySecretStore keychain;
  late TomSecretsAdminClient admin;

  setUp(() async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: key);
    addTearDown(service.stop);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    admin = await TomSecretsAdminClient.connect(demo.runtime, key);
    addTearDown(admin.close);
  });

  /// The team vault's token: [fields] set (null: removed).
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

  for (final make in [_FakeGcp.new, _FakeAzure.new]) {
    test(
      '${make == _FakeGcp.new ? 'Google Secret Manager' : 'Azure Key '
                'Vault'}: refused, then written under the exception, never over '
      'another writer\'s secret, updated and deleted',
      () async {
        final store = make(
          await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
        );
        addTearDown(store.close);
        demo.environmentOverrides = store.environment;
        Future<TsmRun> sync() => demo.tsm([
          'sync',
          '--to',
          store.destination,
          '--name',
          'prod',
          ...store.options,
          '--once',
        ], keychain: keychain);

        await editToken({'tsm.sync.${store.destination}': store.name});
        var r = await sync();
        expect(r.code, 0, reason: '$r');
        expect(r.text, contains('refused team/Api/Token (production)'));
        expect(store.values, isEmpty);

        await admin.request('grants.add', {
          'grant': {
            'host': 'demo-host',
            'subject': 'cloud-sync ${store.destination}/prod',
            'secret': 'team/Api/Token',
            'decision': 'allow',
            'expires': DateTime.now()
                .toUtc()
                .add(const Duration(days: 7))
                .toIso8601String(),
          },
        });

        // Another writer's secret of that name: left alone.
        store.values[store.name] = ['someone-elses'];
        store.labels[store.name] = {'tom-writer': 'another-tool'};
        r = await sync();
        expect(r.code, 1, reason: '$r');
        expect(r.text, contains('not written by tsm'));
        expect(store.values[store.name], ['someone-elses']);
        store.values.remove(store.name);
        store.labels.remove(store.name);

        r = await sync();
        expect(r.code, 0, reason: '$r');
        expect(r.text, contains('wrote ${store.name}'));
        expect(store.values[store.name]!.last, 'demo-api-token');
        final labels = store.labels[store.name]!;
        expect(labels['tom-writer'], 'tom-secrets-manager');
        final version = labels['tsm-version']!;
        expect(int.tryParse(version), isNotNull);
        expect(
          labels['tsm-reference'],
          store.destination == 'gcp-secret-manager' ? isNull : 'team/Api/Token',
        );

        // Unchanged: nothing written.
        r = await sync();
        expect(r.text, contains('unchanged 1'));
        expect(store.values[store.name], hasLength(1));

        await Future<void>.delayed(const Duration(milliseconds: 1100));
        await editToken({'Password': 'demo-api-token-new'});
        r = await sync();
        expect(r.text, contains('wrote ${store.name}'));
        expect(store.values[store.name]!.last, 'demo-api-token-new');
        expect(store.labels[store.name]!['tsm-version'], isNot(version));

        await editToken({'tsm.sync.${store.destination}': null});
        r = await sync();
        expect(r.text, contains('removed ${store.name}'));
        expect(store.values, isEmpty);
      },
    );
  }

  test('a cloud store needs its name; an unknown target is refused', () async {
    var r = await demo.tsm([
      'sync',
      '--to',
      'gcp-secret-manager',
      '--project',
      'demo',
    ], keychain: keychain);
    expect(r.code, isNot(0));
    expect(r.err, contains('--name'));
    r = await demo.tsm(['sync', '--to', 'vault'], keychain: keychain);
    expect(r.code, isNot(0));
  });
}
