// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm generate` against the service in this process (protocol.md
/// 5.10): the service makes the entry's value and `tsm` prints only its
/// reference and a key pair's public half (or writes it with
/// `--public-out`, or all of it as JSON); `tsm get` reads the value
/// afterwards; `--param` values typed, `--dim` making the overlay,
/// `--replace` for an existing entry; usage errors before anything is
/// sent. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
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
  });

  test('tsmGenerationParam types a parameter as --param gives it', () {
    expect(tsmGenerationParam('length', '40'), 40);
    expect(tsmGenerationParam('excludeAmbiguous', 'true'), true);
    expect(tsmGenerationParam('alphabet', 'lower, digits'), [
      'lower',
      'digits',
    ]);
    expect(tsmGenerationParam('sans', 'a.example,b.example'), [
      'a.example',
      'b.example',
    ]);
    expect(
      tsmGenerationParam('dname', 'CN=Shop, O=Demo, C=DE'),
      'CN=Shop, O=Demo, C=DE',
    );
    expect(tsmGenerationParam('curve', 'P-384'), 'P-384');
  });

  test('a key pair: the reference and the public key printed, never the '
      'private key; tsm get reads it afterwards', () async {
    final r = await demo.tsm([
      'generate',
      'team/Signing/Release',
      '--kind',
      'ed25519',
      '--purpose',
      'demo: the release signing key',
    ]);
    expect(r.code, 0, reason: '$r');
    final lines = r.text.split('\n');
    expect(lines.first, 'team/Signing/Release');
    expect(r.text, contains('-----BEGIN PUBLIC KEY-----'));
    expect(r.text, isNot(contains('PRIVATE')));
    expect(r.err, contains('generated team/Signing/Release (ed25519)'));
    final value = await demo.tsm(['get', 'team/Signing/Release']);
    expect(value.code, 0, reason: '$value');
    expect(value.text, startsWith('-----BEGIN PRIVATE KEY-----'));
  });

  test('--public-out writes the public half to a file; --json prints the '
      'answer; --param and --dim reach the service', () async {
    final out = File('${demo.dir}/shop.pub');
    var r = await demo.tsm([
      'generate',
      'team/Ssh/Deploy',
      '--kind',
      'ssh',
      '--param',
      'comment=deploy@shop',
      '--purpose',
      'demo',
      '--public-out',
      out.path,
    ]);
    expect(r.code, 0, reason: '$r');
    expect(r.text.trim(), 'team/Ssh/Deploy');
    expect(out.readAsStringSync(), startsWith('ssh-ed25519 '));
    expect(out.readAsStringSync().trim(), endsWith(' deploy@shop'));

    r = await demo.tsm([
      'generate',
      'team/Db/Password',
      '--kind',
      'password',
      '--param',
      'length=40',
      '--param',
      'alphabet=digits',
      '--dim',
      'env=prod',
      '--purpose',
      'demo',
      '--json',
    ]);
    expect(r.code, 0, reason: '$r');
    final json = jsonDecode(r.text) as Map;
    expect(json['ref'], '[env:prod]team/Db/Password');
    expect(json['replaced'], isFalse);
    expect(json.containsKey('public'), isFalse);
    final value = await demo.tsm([
      'get',
      'team/Db/Password',
      '--dim',
      'env=prod',
    ]);
    expect(value.text, matches(RegExp(r'^\d{40}$')));
  });

  test('an existing entry is refused without --replace; --replace makes a '
      'new value', () async {
    var r = await demo.tsm([
      'generate',
      'team/Api/Token',
      '--kind',
      'random',
      '--purpose',
      'demo',
    ]);
    expect(r.code, TsmExit.of('denied'), reason: '$r');
    expect(r.err, contains('exists'));
    r = await demo.tsm([
      'generate',
      'team/Api/Token',
      '--kind',
      'random',
      '--param',
      'encoding=hex',
      '--purpose',
      'demo: rotation',
      '--replace',
    ]);
    expect(r.code, 0, reason: '$r');
    expect(r.err, contains('replaced the value of team/Api/Token'));
    final value = await demo.tsm(['get', 'team/Api/Token']);
    expect(value.text, matches(RegExp(r'^[0-9a-f]{64}$')));
  });

  test('usage: no kind, no purpose, a reference with a field, an unknown '
      'kind', () async {
    expect(
      (await demo.tsm(['generate', 'team/X', '--purpose', 'p'])).code,
      TsmExit.usage,
    );
    expect(
      (await demo.tsm(['generate', 'team/X', '--kind', 'password'])).code,
      TsmExit.usage,
    );
    expect(
      (await demo.tsm([
        'generate',
        'team/X#UserName',
        '--kind',
        'password',
        '--purpose',
        'p',
      ])).code,
      TsmExit.of('malformed'),
    );
    expect(
      (await demo.tsm([
        'generate',
        'team/X',
        '--kind',
        'dsa',
        '--purpose',
        'p',
      ])).code,
      TsmExit.of('malformed'),
    );
  });
}
