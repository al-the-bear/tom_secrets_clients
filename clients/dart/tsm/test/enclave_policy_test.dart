// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm server enclave-policy` (protocol.md 6.11) against the
/// service in the test's process and a fake AWS KMS on loopback: an enclave
/// release statement of the group's release key taken into the group key
/// file, the key policy read, shown and written only once confirmed, then
/// an update (the next image beside the current one) and its finish (the
/// old image dropped). Demo keys and values only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsApproverKey, TomSecretsRelease;

import 'support/demo.dart';

const _key = 'arn:aws:kms:eu-central-1:111122223333:key/tsm-enclave';
const _role = 'arn:aws:iam::111122223333:role/tsm-enclave-parent';

/// AWS KMS's key policy actions: the policy kept in [policy].
final class _FakeKms {
  _FakeKms._(this.server);

  static Future<_FakeKms> start() async {
    final kms = _FakeKms._(
      await HttpServer.bind(InternetAddress.loopbackIPv4, 0),
    );
    kms.server.listen(kms._handle);
    return kms;
  }

  final HttpServer server;
  final List<String> calls = [];
  Map<String, Object?> policy = {
    'Version': '2012-10-17',
    'Statement': [
      {
        'Sid': 'Key administrators',
        'Effect': 'Allow',
        'Principal': {'AWS': 'arn:aws:iam::111122223333:role/kms-admin'},
        'Action': 'kms:*',
        'Resource': '*',
      },
    ],
  };

  String get endpoint => 'http://127.0.0.1:${server.port}/';

  Future<void> _handle(HttpRequest request) async {
    final body = (jsonDecode(await utf8.decodeStream(request)) as Map)
        .cast<String, Object?>();
    final action = request.headers.value('x-amz-target')!.split('.').last;
    calls.add(action);
    final r = request.response..headers.contentType = ContentType.json;
    expect(body['KeyId'], _key);
    expect(
      request.headers.value('authorization'),
      contains('Credential=approver/'),
      reason: 'signed with the approver\'s AWS identity',
    );
    if (action == 'GetKeyPolicy') {
      r.write(jsonEncode({'Policy': jsonEncode(policy)}));
    } else if (action == 'PutKeyPolicy') {
      policy = (jsonDecode(body['Policy']! as String) as Map).cast();
      r.write('{}');
    } else {
      r.statusCode = 400;
    }
    await r.close();
  }
}

String _pcrs(int image) => tomSecretsNitroPcrState({
  0: List.filled(48, image),
  1: List.filled(48, 0x21),
  2: List.filled(48, 0x32),
  8: List.filled(48, 0x48),
});

void main() {
  late Demo demo;
  late TomInMemorySecretStore keychain;
  late _FakeKms kms;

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
    kms = await _FakeKms.start();
    addTearDown(() => kms.server.close(force: true));
    demo.environmentOverrides = {
      'AWS_ACCESS_KEY_ID': 'approver',
      'AWS_SECRET_ACCESS_KEY': 'demo-secret-of-the-approver',
    };
  });

  Future<TsmRun> tsm(List<String> args, {List<String> lines = const []}) =>
      demo.tsm(args, keychain: keychain, stdinLines: lines);

  test('the expected enclave and the key policy: shown, written once '
      'confirmed, updated and finished', () async {
    final created = await tsm(['groups', 'create', 'web-api', '--vault', 'team']);
    expect(created.code, 0, reason: created.err);
    final pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 31),
      List.filled(32, 32),
    );
    final public = File('${demo.dir}/release.pub.json')
      ..writeAsStringSync(
        jsonEncode({
          'keyId': pipeline.keyId,
          'key': pipeline.publicKey.toJson(),
        }),
      );
    final added = await tsm([
      'release', 'keys', 'add', 'web-api', '--public', public.path, //
      '--program', tomSecretsEnclaveProgram,
    ]);
    expect(added.code, 0, reason: added.err);
    Future<String> statement(int image, String version) async {
      final f = File('${demo.dir}/enclave-$version.json')
        ..writeAsStringSync(
          jsonEncode(
            await TomSecretsRelease.sign(
              pipeline,
              id: 'tom-secrets-enclave-$version-nitro',
              program: tomSecretsEnclaveProgram,
              platform: tomSecretsEnclavePlatform,
              version: version,
              hash: _pcrs(image),
              scope: 'group:web-api',
              released: DateTime.now().toUtc(),
            ),
          ),
        );
      return f.path;
    }

    final first = [
      'server', 'enclave-policy', 'web-api', '--kms-key', _key, //
      '--region', 'eu-central-1', '--principal', _role,
      '--release', await statement(1, '0.125.0'),
      '--kms-endpoint', kms.endpoint,
    ];
    // Not confirmed: the key file names the image, the policy is shown and
    // left as it is.
    final shown = await tsm(first);
    expect(shown.code, isNot(0), reason: '${shown.text}${shown.err}');
    // The change to the key file asks for the master password, the key
    // policy for yes.
    expect(shown.err, contains('Type yes to write this key policy'));
    expect(shown.text, contains('TomSecretsEnclaveRelease'));
    expect(shown.text, contains('nothing written'));
    expect(kms.calls, ['GetKeyPolicy']);
    expect(tomSecretsEnclavePolicyPcrs(kms.policy).current, isNull);
    // Confirmed: written.
    final written = await tsm([
      'server', 'enclave-policy', 'web-api', '--kms-endpoint', kms.endpoint,
    ], lines: ['yes']);
    expect(written.code, 0, reason: written.err);
    expect(kms.calls.last, 'PutKeyPolicy');
    final statements = (kms.policy['Statement']! as List).cast<Map>();
    expect(statements.first['Sid'], 'Key administrators');
    expect(
      tomSecretsNitroPcrState(tomSecretsEnclavePolicyPcrs(kms.policy).current!),
      _pcrs(1),
    );
    // Written already: nothing to change.
    final again = await tsm([
      'server', 'enclave-policy', 'web-api', '--kms-endpoint', kms.endpoint,
    ]);
    expect(again.code, 0, reason: again.err);
    expect(again.text, contains('releases to these images already'));

    // An update: the next image beside the current one.
    final update = await tsm([
      'server', 'enclave-policy', 'web-api', //
      '--release', await statement(2, '0.126.0'),
      '--kms-endpoint', kms.endpoint, '--yes',
    ]);
    expect(update.code, 0, reason: update.err);
    var pcrs = tomSecretsEnclavePolicyPcrs(kms.policy);
    expect(tomSecretsNitroPcrState(pcrs.current!), _pcrs(1));
    expect(tomSecretsNitroPcrState(pcrs.next!), _pcrs(2));
    expect(update.text, contains('--finish'));
    // Finished: the old image dropped.
    final finished = await tsm([
      'server', 'enclave-policy', 'web-api', '--finish', //
      '--kms-endpoint', kms.endpoint, '--yes',
    ]);
    expect(finished.code, 0, reason: finished.err);
    pcrs = tomSecretsEnclavePolicyPcrs(kms.policy);
    expect(tomSecretsNitroPcrState(pcrs.current!), _pcrs(2));
    expect(pcrs.next, isNull);
    // A dry run writes nothing.
    final calls = kms.calls.length;
    final dry = await tsm([
      'server', 'enclave-policy', 'web-api', '--cancel-next', //
      '--kms-endpoint', kms.endpoint, '--dry-run',
    ]);
    expect(dry.code, 0, reason: dry.err);
    expect(kms.calls.sublist(calls), isNot(contains('PutKeyPolicy')));
  });
}
