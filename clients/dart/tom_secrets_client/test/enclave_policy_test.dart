// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A Nitro enclave's measurements as a PCR state, and the KMS key
/// policy that releases only to the expected images (security.md, Measured
/// key release; protocol.md 6.11, 6.31).
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

Map<int, Uint8List> _pcrs(int image) => {
  0: Uint8List.fromList(List.filled(48, image)),
  1: Uint8List.fromList(List.filled(48, 0x21)),
  2: Uint8List.fromList(List.filled(48, 0x32)),
  8: Uint8List.fromList(List.filled(48, 0x48)),
};

const _role = 'arn:aws:iam::111122223333:role/tsm-enclave-parent';

void main() {
  test('a PCR state: written index ascending, read back, refused when '
      'malformed', () {
    final state = tomSecretsNitroPcrState({8: _pcrs(1)[8]!, 0: _pcrs(1)[0]!});
    expect(state, startsWith('pcr0:${'01' * 48} pcr8:'));
    expect(tomSecretsNitroPcrsOfState(state), {0: _pcrs(1)[0], 8: _pcrs(1)[8]});
    for (final bad in [
      '',
      'pcr0:00',
      'pcr0:${'0' * 96}  pcr1:${'0' * 96}',
      'pcr0:${'0' * 96} pcr0:${'1' * 96}',
      'pcr40:${'0' * 96}',
      'PCR0:${'0' * 96}',
    ]) {
      expect(
        () => tomSecretsNitroPcrsOfState(bad),
        throwsFormatException,
        reason: bad,
      );
    }
  });

  test('the measurements of nitro-cli\'s answer and of enclave.pcrs.json', () {
    final cli = {
      'Measurements': {
        'HashAlgorithm': 'Sha384 { ... }',
        'PCR0': '01' * 48,
        'PCR1': '21' * 48,
        'PCR2': '32' * 48,
        'PCR8': '48' * 48,
      },
    };
    expect(tomSecretsNitroPcrsOfJson(cli), _pcrs(1));
    expect(
      tomSecretsNitroPcrsOfJson({
        'pcrs': {
          for (final e in _pcrs(1).entries)
            '${e.key}': [
              for (final b in e.value) b.toRadixString(16).padLeft(2, '0'),
            ].join(),
        },
      }),
      _pcrs(1),
    );
    expect(() => tomSecretsNitroPcrsOfJson({}), throwsFormatException);
  });

  test('the key policy: the enclave statements written for the current and '
      'the next image, the others kept, read back; a statement letting the '
      'role decrypt without an attestation warned of', () {
    final existing = <String, Object?>{
      'Version': '2012-10-17',
      'Id': 'key-default-1',
      'Statement': [
        {
          'Sid': 'Enable IAM User Permissions',
          'Effect': 'Allow',
          'Principal': {'AWS': 'arn:aws:iam::111122223333:root'},
          'Action': 'kms:*',
          'Resource': '*',
        },
        {
          'Sid': 'Encrypt only',
          'Effect': 'Allow',
          'Principal': {'AWS': _role},
          'Action': ['kms:Encrypt', 'kms:GenerateDataKey'],
          'Resource': '*',
        },
      ],
    };
    final first = tomSecretsEnclaveKeyPolicy(
      existing,
      principal: _role,
      current: _pcrs(1),
    );
    final statements = (first.policy['Statement']! as List).cast<Map>();
    expect(statements.map((s) => s['Sid']), [
      'Enable IAM User Permissions',
      'Encrypt only',
      tomSecretsEnclavePolicySid,
    ]);
    final release = statements.last;
    expect(release['Action'], 'kms:Decrypt');
    expect(release['Principal'], {'AWS': _role});
    expect(
      (release['Condition']! as Map)['StringEqualsIgnoreCase'],
      containsPair('kms:RecipientAttestation:ImageSha384', '01' * 48),
    );
    expect(first.policy['Id'], 'key-default-1');
    // The account root's kms:* hands Decrypt to IAM policies.
    expect(first.warnings, [contains('the account\'s IAM policies')]);
    expect(tomSecretsEnclavePolicyPcrs(first.policy).current, _pcrs(1));
    expect(tomSecretsEnclavePolicyPcrs(first.policy).next, isNull);

    // During an update: both images; then the old one dropped.
    final update = tomSecretsEnclaveKeyPolicy(
      first.policy,
      principal: _role,
      current: _pcrs(1),
      next: _pcrs(2),
    );
    expect(tomSecretsEnclavePolicyPcrs(update.policy).next, _pcrs(2));
    expect((update.policy['Statement']! as List), hasLength(4));
    final finished = tomSecretsEnclaveKeyPolicy(
      update.policy,
      principal: _role,
      current: _pcrs(2),
    );
    expect(tomSecretsEnclavePolicyPcrs(finished.policy).current, _pcrs(2));
    expect(tomSecretsEnclavePolicyPcrs(finished.policy).next, isNull);
    expect((finished.policy['Statement']! as List), hasLength(3));

    // A statement that lets the role decrypt as it likes.
    final open = tomSecretsEnclaveKeyPolicy(
      {
        'Statement': {
          'Sid': 'open',
          'Effect': 'Allow',
          'Principal': {
            'AWS': [_role],
          },
          'Action': 'kms:Decrypt',
          'Resource': '*',
        },
      },
      principal: _role,
      current: _pcrs(1),
    );
    expect(open.warnings, [contains('statement open lets the role')]);
    // One limited to an attestation is no warning.
    final limited = tomSecretsEnclaveKeyPolicy(
      {
        'Statement': [
          {
            'Sid': 'older image',
            'Effect': 'Allow',
            'Principal': '*',
            'Action': 'kms:Decrypt',
            'Condition': {
              'StringEqualsIgnoreCase': {
                'kms:RecipientAttestation:ImageSha384': '00' * 48,
              },
            },
          },
        ],
      },
      principal: _role,
      current: _pcrs(1),
    );
    expect(limited.warnings, isEmpty);
    expect(
      tomSecretsEnclaveKeyPolicy(
        const {},
        principal: _role,
        current: const {},
      ).warnings,
      [contains('no measurements')],
    );
  });

  test('a plan reads the key policy, writes the enclave statements only '
      'when applied, and is unchanged once written', () async {
    var stored = '{"Version":"2012-10-17","Statement":[]}';
    final calls = <String>[];
    Future<Map<String, Object?>> kms(
      String action,
      Map<String, Object?> request,
    ) async {
      calls.add(action);
      expect(request['KeyId'], 'arn:aws:kms:eu-central-1:1:key/k');
      expect(request['PolicyName'], 'default');
      if (action == 'PutKeyPolicy') stored = request['Policy']! as String;
      return {'Policy': stored};
    }

    final plan = await tomSecretsPlanEnclavePolicy(
      kms: kms,
      kmsKey: 'arn:aws:kms:eu-central-1:1:key/k',
      principal: _role,
      current: _pcrs(1),
      next: _pcrs(2),
    );
    expect(plan.changed, isTrue);
    expect(calls, ['GetKeyPolicy']);
    await plan.apply();
    expect(calls, ['GetKeyPolicy', 'PutKeyPolicy']);
    final again = await tomSecretsPlanEnclavePolicy(
      kms: kms,
      kmsKey: 'arn:aws:kms:eu-central-1:1:key/k',
      principal: _role,
      current: _pcrs(1),
      next: _pcrs(2),
    );
    expect(again.changed, isFalse);
    expect(tomSecretsEnclavePolicyPcrs(again.before).next, _pcrs(2));
  });
}
