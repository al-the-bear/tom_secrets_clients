// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm server enclave-policy <group>` (protocol.md 6.11): the
/// approvers' expected enclave of a server group, and the AWS KMS key
/// policy that releases the members' key only to it.
///
/// 1. With `--kms-key`, `--region`, `--principal`, `--release <statement
///    file>`, `--finish` or `--cancel-next`, the group's key file is
///    written first (`group.enclave.set`; the master password typed again):
///    a release statement's measurements become the next image (the
///    current one when there is none), `--finish` makes the next image the
///    current one.
/// 2. The key policy is read with this machine's AWS identity
///    (`GetKeyPolicy`), planned with the enclave statements of the current
///    and the next image, and shown with what it warns of.
/// 3. It is written (`PutKeyPolicy`) only once the user typed yes (or
///    `--yes`); `--dry-run` writes nothing.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomAwsCredentials, TomAwsCredentialsSource, TomAwsRoleCredentials;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey;
import 'package:tom_secrets_client/admin.dart';

import 'commands.dart';
import 'tsm_context.dart';

/// `tsm server enclave-policy <group>`.
Future<int> tsmServerEnclavePolicy(TsmContext c, TsmArgs a) async {
  final group = a.positionalAt(1, 'the server group');
  final release = a.option('release');
  final changes = <String, Object?>{
    'kmsKey': ?a.option('kms-key'),
    'region': ?a.option('region'),
    'principal': ?a.option('principal'),
    if (release != null) 'release': _readStatement(release),
    if (a.flag('finish')) 'finish': true,
    if (a.flag('cancel-next')) 'cancelNext': true,
  };
  return tsmWithAdmin(c, (admin) async {
    Map<String, Object?>? enclave;
    if (changes.isNotEmpty) {
      final fields = {'group': group, ...changes};
      final answer = admin.claimed
          ? await admin.request('group.enclave.set', fields)
          : await admin.requestSealed(
              'group.enclave.set',
              fields: fields,
              sealed: {'password': utf8.encode(await c.password())},
            );
      enclave = (answer['enclave'] as Map?)?.cast();
      c.io.outln(
        'the group $group\'s key file names the expected enclave (version '
        '${answer['version']}); its members take it at their next refresh',
      );
    } else {
      enclave =
          ((await admin.request('group.enclave.get', {
                    'group': group,
                  }))['enclave']
                  as Map?)
              ?.cast();
    }
    if (enclave == null) {
      throw TsmFailure.usage(
        'the group $group names no expected enclave: give --kms-key, '
        '--region, --principal and --release <enclave release statement>',
      );
    }
    _describe(c, enclave);
    final current = '${enclave['current'] ?? ''}';
    if (current.isEmpty) {
      throw TsmFailure.usage(
        'no current image yet: give --release <enclave release statement>',
      );
    }
    final kms = TomAwsKmsKeyEncryptionKey(
      id: 'tsm-enclave-policy',
      kmsKeyId: '${enclave['kmsKey']}',
      region: '${enclave['region']}',
      credentials: _credentials(c.io.environment),
      endpoint: switch (a.option('kms-endpoint') ??
          c.io.environment['AWS_ENDPOINT_URL_KMS']) {
        final String url when url.isNotEmpty => Uri.parse(url),
        _ => null,
      },
    );
    final TomSecretsEnclavePolicyPlan plan;
    try {
      plan = await tomSecretsPlanEnclavePolicy(
        kms: kms.call,
        kmsKey: '${enclave['kmsKey']}',
        principal: '${enclave['principal']}',
        current: tomSecretsNitroPcrsOfState(current),
        next: enclave['next'] == null
            ? null
            : tomSecretsNitroPcrsOfState('${enclave['next']}'),
      );
    } on Object catch (e) {
      throw TsmFailure(
        TsmExit.of('unavailable'),
        'the key policy could not be read with this machine\'s AWS identity '
        '(kms:GetKeyPolicy on ${enclave['kmsKey']}): $e',
      );
    }
    for (final w in plan.warnings) {
      c.io.outln('warning: $w');
    }
    if (!plan.changed) {
      c.io.outln('the key policy releases to these images already');
      return TsmExit.ok;
    }
    c.io
      ..outln('the key policy as it would be written:')
      ..outln(tomSecretsEnclavePolicyText(plan.after));
    if (a.flag('dry-run')) {
      c.io.outln('dry run: nothing written');
      return TsmExit.ok;
    }
    if (!a.flag('yes')) {
      c.io.err.write('Type yes to write this key policy: ');
      final answer = (await c.io.readLine())?.trim().toLowerCase();
      if (answer != 'yes') {
        c.io.outln('nothing written');
        return TsmExit.of('denied');
      }
    }
    try {
      await plan.apply();
    } on Object catch (e) {
      throw TsmFailure(
        TsmExit.of('unavailable'),
        'the key policy could not be written with this machine\'s AWS '
        'identity (kms:PutKeyPolicy on ${enclave['kmsKey']}): $e',
      );
    }
    c.io.outln(
      'the key policy is written: KMS releases the members\' key only to '
      '${enclave['next'] == null ? 'the current image' : 'the current and the next image'}',
    );
    if (enclave['next'] != null) {
      c.io.outln(
        'once every member runs the next image: tsm server enclave-policy '
        '$group --finish',
      );
    }
    return TsmExit.ok;
  });
}

Map<String, Object?> _readStatement(String path) {
  try {
    return (jsonDecode(File(path).readAsStringSync()) as Map).cast();
  } on Object catch (e) {
    throw TsmFailure.usage('$path holds no release statement: $e');
  }
}

void _describe(TsmContext c, Map<String, Object?> e) {
  String pcr0(Object? state) {
    final s = '${state ?? ''}';
    return s.isEmpty ? 'none' : '${s.split(' ').first.substring(0, 21)}...';
  }

  c.io
    ..outln('KMS key   ${e['kmsKey']} (${e['region']})')
    ..outln('role      ${e['principal']}')
    ..outln(
      'current   ${pcr0(e['current'])}'
      '${e['currentVersion'] == null ? '' : ' (${e['currentVersion']})'}',
    );
  if (e['next'] != null) {
    c.io.outln(
      'next      ${pcr0(e['next'])}'
      '${e['nextVersion'] == null ? '' : ' (${e['nextVersion']})'}',
    );
  }
}

TomAwsCredentialsSource _credentials(Map<String, String> env) {
  final id = env['AWS_ACCESS_KEY_ID'];
  final secret = env['AWS_SECRET_ACCESS_KEY'];
  if (id != null && id.isNotEmpty && secret != null && secret.isNotEmpty) {
    final keys = TomAwsCredentials(
      accessKeyId: id,
      secretAccessKey: secret,
      sessionToken: env['AWS_SESSION_TOKEN'],
    );
    return () async => keys;
  }
  return TomAwsRoleCredentials(environment: env).source;
}
