// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm server confidential` (protocol.md 6.11; security.md,
/// Measured key release, M2) against the service in the test's process: a
/// host that is no server is refused with what to do; `tsm status`'s line
/// for a server at `confidential`. The release itself is tested in the
/// service's suite (two services over the approval link). Demo data only.
@TestOn('vm')
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_tsm/src/admin_risk.dart';

import 'support/demo.dart';

void main() {
  test('a host that is no server in server mode is refused; nothing is '
      'expected of an unknown one', () async {
    final demo = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final key = tomSecretsRandomBytes();
    final service = await demo.startInProcess(adminKey: key);
    addTearDown(service.stop);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    final get = await demo.tsm([
      'server', 'confidential', 'web1', '--json', //
    ], keychain: keychain);
    expect(get.code, isNot(0));
    expect(get.err, contains('server mode'));
    final set = await demo.tsm([
      'server', 'confidential', 'web1', '--platform', 'sev-snp', //
    ], keychain: keychain);
    expect(set.code, isNot(0));
    expect(set.err, contains('server mode'));
  });

  test('the TCB options are read before anything is sent: a minimum that '
      'is no component=number pair, a collateral answer that is no yes or '
      'no, are usage errors', () async {
    final demo = await Demo.create();
    for (final args in [
      ['--minimum-tcb', 'bl'],
      ['--minimum-tcb', 'bl=four'],
      ['--require-collateral', 'maybe'],
    ]) {
      final r = await demo.tsm([
        'server', 'confidential', 'web1', ...args, //
      ]);
      expect(r.code, 2, reason: '$args');
      expect(r.err, contains(args.first), reason: '$args');
    }
  });

  test('tsm status names a confidential server\'s release', () {
    expect(
      tsmAdminRiskLines({
        'mode': 'server',
        'identity': {'protection': 'confidential'},
      }),
      [
        'identity protection confidential — its slot key released only to '
            'its attested launch measurement',
      ],
    );
  });
}
