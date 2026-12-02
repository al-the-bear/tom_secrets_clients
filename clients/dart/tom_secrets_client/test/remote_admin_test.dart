// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device setting `remoteAdmin` (protocol.md 6.9): an address and a
/// port; every interface only as written; the setting key's listing.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  test('remoteAdmin is address:port; every interface only as written', () {
    for (final ok in [
      '10.8.0.6:47740',
      '127.0.0.1:47740',
      '0.0.0.0:47740',
      '[fd00::1]:47740',
      '[::]:47740',
      'bigbeast.lan:47740',
    ]) {
      expect(tomSecretsRemoteAdminProblem(ok), isNull, reason: ok);
    }
    for (final bad in [
      '10.8.0.6',
      ':47740',
      '10.8.0.6:0',
      '10.8.0.6:70000',
      '[nope]:47740',
      'a b:47740',
    ]) {
      expect(tomSecretsRemoteAdminProblem(bad), isNotNull, reason: bad);
    }
    expect(tomSecretsRemoteAdminProblem('127.0.0.1:0', anyPort: true), isNull);
    expect(tomSecretsSplitAddress('[fd00::1]:5'), (host: 'fd00::1', port: 5));
  });

  test('tsm settings knows remoteAdmin, which may be cleared', () {
    final key = tomSecretsSettingKeys.firstWhere(
      (k) => k.key == tomSecretsRemoteAdminSetting,
    );
    expect(key.parse('10.8.0.6:47740'), '10.8.0.6:47740');
    expect(key.parse(''), isNull);
  });
}
