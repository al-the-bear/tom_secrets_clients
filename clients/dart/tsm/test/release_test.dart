// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm release` in a pipeline (protocol.md 6.31): `keygen` writes
/// the release key readable by its user alone and prints the public half;
/// `sign` hashes the build and the version it follows and signs the
/// statement, all through the service executable's helper mode (here a
/// fake that records what it is asked). The approver's side (`keys`,
/// `publish`) runs against a real service in the service's
/// release_statements_test. Demo values only.
@TestOn('vm && !windows')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

/// The fake service executable: the helper handover, then one answer per
/// request, each request appended to `asked.jsonl` beside it.
const _fakeHelper = r'''#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
first = json.loads(sys.stdin.readline())
assert first.get("identityHelper") == 1
for line in sys.stdin:
    r = json.loads(line)
    with open(os.path.join(here, "asked.jsonl"), "a") as f:
        f.write(json.dumps(r) + "\n")
    op = r.get("op")
    if op == "release.keygen":
        a = {"key": {"ed25519": "QUFB", "mlDsa65": "QkJC"},
             "publicKey": {"ed25519": "Q0ND", "mlDsa65": "RERE"},
             "keyId": "0123456789abcdef0123456789abcdef"}
    elif op == "release.hash":
        a = {"hash": ("a" if r["file"].endswith("old") else "b") * 64}
    elif op == "release.sign":
        a = {"statement": dict(r["statement"], signatures=["demo"])}
    else:
        a = {"error": "unsupported"}
    print(json.dumps(a), flush=True)
''';

Future<({int code, String out, String err})> tsm(
  List<String> args,
  Map<String, String> environment,
) async {
  final out = BytesBuilder();
  final err = StringBuffer();
  final code = await tsmMain(
    args,
    TsmIo(
      writeOut: out.add,
      err: err,
      readSecret: (_) async => null,
      readLine: () async => null,
      environment: environment,
      keychain: () async => null,
      executableDirectory: '/nonexistent',
      runCommand: (command, env) async => 0,
    ),
  );
  return (code: code, out: utf8.decode(out.takeBytes()), err: '$err');
}

void main() {
  late Directory root;
  late Map<String, String> env;
  setUp(() {
    root = Directory.systemTemp.createTempSync('tsm_release');
    final helper = File('${root.path}/tom-secrets-service')
      ..writeAsStringSync(_fakeHelper);
    Process.runSync('chmod', ['755', helper.path]);
    env = {...Platform.environment, 'TSM_SERVICE': helper.path};
  });
  tearDown(() => root.deleteSync(recursive: true));

  List<Map<String, Object?>> asked() => [
    for (final l in File('${root.path}/asked.jsonl').readAsLinesSync())
      (jsonDecode(l) as Map).cast(),
  ];

  test('keygen: the key readable by its user alone, the public half '
      'printed and written; never over an existing file', () async {
    final key = '${root.path}/release-key.json';
    final r = await tsm([
      'release',
      'keygen',
      '--out',
      key,
      '--public',
      '${root.path}/release-key.pub.json',
    ], env);
    expect(r.code, 0, reason: r.err);
    expect(r.out, contains('0123456789abcdef0123456789abcdef'));
    expect(r.out, isNot(contains('QUFB')), reason: 'the secret stays put');
    expect(File(key).statSync().modeString(), 'rw-------');
    final public = jsonDecode(
      File('${root.path}/release-key.pub.json').readAsStringSync(),
    ) as Map;
    expect(public['keyId'], '0123456789abcdef0123456789abcdef');
    expect(public.containsKey('key'), isTrue);
    expect('${public['key']}', isNot(contains('QUFB')));
    final again = await tsm(['release', 'keygen', '--out', key], env);
    expect(again.code, isNot(0));
  });

  test('sign: the build and the version it follows hashed by the service '
      'executable, the statement for the deployed path', () async {
    File('${root.path}/release-key.json').writeAsStringSync(
      jsonEncode({
        'key': {'ed25519': 'QUFB', 'mlDsa65': 'QkJC'},
      }),
    );
    File('${root.path}/server').writeAsStringSync('build 2');
    File('${root.path}/server-old').writeAsStringSync('build 1');
    final out = '${root.path}/server.release.json';
    final r = await tsm([
      'release',
      'sign',
      '--key',
      '${root.path}/release-key.json',
      '--file',
      '${root.path}/server',
      '--previous-file',
      '${root.path}/server-old',
      '--program',
      '/opt/web-api/bin/server',
      '--version',
      '2.0.0',
      '--platform',
      'linux-x64',
      '--with-folder',
      '--group',
      'web-api',
      '--out',
      out,
    ], env);
    expect(r.code, 0, reason: r.err);
    final statement = (jsonDecode(File(out).readAsStringSync()) as Map)
        .cast<String, Object?>();
    expect(statement['id'], 'server-2.0.0-linux-x64');
    expect(statement['program'], '/opt/web-api/bin/server');
    expect(statement['hash'], 'b' * 64);
    expect(statement['previousHash'], 'a' * 64);
    expect(statement['scope'], 'group:web-api');
    expect(statement['signatures'], ['demo']);
    final ops = asked();
    expect(
      [for (final o in ops) o['op']],
      ['release.hash', 'release.hash', 'release.sign'],
    );
    expect(ops.first['withFolder'], isTrue);
  });

  test('sign --enclave-pcrs: an enclave release, the measurements of the '
      'image (and the one it follows) as PCR states', () async {
    File('${root.path}/release-key.json').writeAsStringSync(
      jsonEncode({
        'key': {'ed25519': 'QUFB', 'mlDsa65': 'QkJC'},
      }),
    );
    // As the build writes it, and as nitro-cli answers.
    File('${root.path}/enclave.pcrs.json').writeAsStringSync(
      jsonEncode({
        'version': '0.126.0',
        'pcrs': {
          '0': '02' * 48,
          '1': '21' * 48,
          '2': '32' * 48,
          '8': '48' * 48,
        },
      }),
    );
    File('${root.path}/old.json').writeAsStringSync(
      jsonEncode({
        'Measurements': {
          'HashAlgorithm': 'Sha384 { ... }',
          'PCR0': '01' * 48,
          'PCR1': '21' * 48,
          'PCR2': '32' * 48,
          'PCR8': '48' * 48,
        },
      }),
    );
    final r = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--enclave-pcrs', '${root.path}/enclave.pcrs.json',
      '--previous-pcrs', '${root.path}/old.json',
      '--version', '0.126.0', '--group', 'web-api',
    ], env);
    expect(r.code, 0, reason: r.err);
    final statement = (jsonDecode(r.out) as Map).cast<String, Object?>();
    expect(statement['platform'], 'nitro');
    expect(statement['program'], 'tom-secrets-enclave');
    expect(statement['id'], 'tom-secrets-enclave-0.126.0-nitro');
    expect(
      statement['hash'],
      'pcr0:${'02' * 48} pcr1:${'21' * 48} pcr2:${'32' * 48} '
      'pcr8:${'48' * 48}',
    );
    expect(statement['previousHash'], startsWith('pcr0:${'01' * 48} '));
    expect([for (final o in asked()) o['op']], ['release.sign']);
    // A file that names no measurements, or with another kind: refused.
    File('${root.path}/bad.json').writeAsStringSync('{}');
    final bad = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--enclave-pcrs', '${root.path}/bad.json', '--version', '1',
    ], env);
    expect(bad.code, TsmExit.usage);
    final two = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--enclave-pcrs', '${root.path}/enclave.pcrs.json', '--file', 'b',
      '--version', '1',
    ], env);
    expect(two.code, TsmExit.usage);
  });

  test('sign --cvm-measurement: a confidential VM\'s release, platform '
      'from the state, program tom-secrets-cvm', () async {
    File('${root.path}/release-key.json').writeAsStringSync(
      jsonEncode({
        'key': {'ed25519': 'QUFB', 'mlDsa65': 'QkJC'},
      }),
    );
    final snp = 'measurement:${'ab' * 48}';
    final r = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--cvm-measurement', snp, '--version', '0.128.0',
    ], env);
    expect(r.code, 0, reason: r.err);
    final statement = (jsonDecode(r.out) as Map).cast<String, Object?>();
    expect(statement['platform'], 'sev-snp');
    expect(statement['program'], 'tom-secrets-cvm');
    expect(statement['hash'], snp);
    expect(statement['id'], 'tom-secrets-cvm-0.128.0-sev-snp');
    final tdx = 'mrtd:${'01' * 48} rtmr0:${'02' * 48}';
    final t = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--cvm-measurement', tdx, '--version', '0.128.0',
      '--previous-measurement', 'mrtd:${'03' * 48}',
    ], env);
    expect(t.code, 0, reason: t.err);
    final tdxStatement = (jsonDecode(t.out) as Map).cast<String, Object?>();
    expect(tdxStatement['platform'], 'tdx');
    expect(tdxStatement['previousHash'], 'mrtd:${'03' * 48}');
    // Azure: the vTPM's PCRs, the platform named.
    final pcrs = 'pcr4:${'04' * 32} pcr7:${'07' * 32}';
    final az = await tsm([
      'release', 'sign', '--key', '${root.path}/release-key.json', //
      '--cvm-measurement', pcrs, '--platform', 'azure-snp',
      '--version', '0.130.0',
    ], env);
    expect(az.code, 0, reason: az.err);
    final azStatement = (jsonDecode(az.out) as Map).cast<String, Object?>();
    expect(azStatement['platform'], 'azure-snp');
    expect(azStatement['hash'], pcrs);
    // Not a state, the previous one another platform's, PCRs without an
    // Azure platform, or an Azure platform with a bare SEV-SNP state:
    // refused.
    for (final args in [
      ['--cvm-measurement', 'measurement:00'],
      ['--cvm-measurement', snp, '--previous-measurement', tdx],
      ['--cvm-measurement', pcrs],
      ['--cvm-measurement', pcrs, '--platform', 'sev-snp'],
      ['--cvm-measurement', snp, '--platform', 'azure-tdx'],
    ]) {
      final bad = await tsm([
        'release', 'sign', '--key', '${root.path}/release-key.json', //
        ...args, '--version', '1',
      ], env);
      expect(bad.code, TsmExit.usage, reason: bad.err);
    }
  });

  test('sign without --key, --file or --version is a usage error', () async {
    final r = await tsm(['release', 'sign', '--version', '1'], env);
    expect(r.code, 2);
  });
}
