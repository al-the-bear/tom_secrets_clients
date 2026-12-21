// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm status` names a server vault's mirror on GitHub (protocol.md
/// 6.17): served read-only while the server is down, a push waiting, a
/// mirror refused or not readable, else mirrored.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

void main() {
  test('each mirror state reads as status prints it', () {
    expect(
      tsmMirrorNote({'state': 'serving', 'version': 7}),
      'served read-only from its mirror v7: the server cannot be reached, '
      'saves wait for it',
    );
    expect(
      tsmMirrorNote({'state': 'pending', 'reason': 'offline'}),
      'mirror push waiting (offline)',
    );
    expect(
      tsmMirrorNote({
        'state': 'refused',
        'version': 3,
        'reason': 'rolled_back',
      }),
      'mirror refused v3 (rolled_back)',
    );
    expect(tsmMirrorNote({'state': 'unreadable'}), 'mirror not readable');
    expect(tsmMirrorNote({'state': 'current', 'version': 9}), 'mirrored v9');
  });
}
