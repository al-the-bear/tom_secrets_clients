// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// A lookup's candidates name their realm on a device with further realms
// (protocol.md 5.5, 5.8, 6.15); a candidate without one is the default
// realm's.

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

void main() {
  test('login and passkey candidates read their realm', () {
    final login = TomSecretsLoginCandidate.fromJson({
      'entryId': 'work:team/~${'a' * 32}',
      'title': 'Mail',
      'userName': 'demo',
      'matchedUrl': 'https://mail.example.com',
      'hasTotp': false,
      'realm': 'work',
    });
    expect(login.realm, 'work');
    expect(login.entryId, startsWith('work:'));
    final passkey = TomSecretsPasskeyCandidate.fromJson({
      'entryId': 'team/~${'b' * 32}',
      'title': 'Mail',
      'userName': 'demo',
      'credentialId': 'AQID',
    });
    expect(passkey.realm, isNull);
  });
}
