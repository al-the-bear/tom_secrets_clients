// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What `tsm doctor` flags about the servers' control locations
/// (protocol.md 6.14). Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  test('a server on L0, and a control location shared with a writable '
      'server, from the approver\'s device records', () {
    final findings = tomSecretsControlFindings(
      devices: [
        {'device': 'mbp'},
        {'device': 'old', 'serverMode': true, 'layout': 'beside_primary'},
        {'device': 'gone', 'serverMode': true, 'revoked': '2026-12-01'},
        {
          'device': 'web1',
          'serverMode': true,
          'control': 'github:demo/web',
          'layout': 'per_type',
        },
        {
          'device': 'web2',
          'serverMode': true,
          'control': 'github:demo/web',
          'layout': 'per_type',
        },
        {
          'device': 'db',
          'serverMode': true,
          'control': 'github:demo/db',
          'layout': 'per_server',
        },
      ],
    );
    expect(
      [for (final f in findings) f.kind],
      ['control_beside_primary', 'control_shared_with_writable'],
    );
    expect(findings.first.host, 'old');
    expect(findings.last.hosts, ['web1', 'web2']);
    expect(findings.last.toJson(), containsPair('hosts', ['web1', 'web2']));
  });

  test('read-only servers may share one', () {
    expect(
      tomSecretsControlFindings(
        devices: [
          for (final d in ['web1', 'web2'])
            {
              'device': d,
              'serverMode': true,
              'control': 'github:demo/web',
              'layout': 'per_type',
              'readOnly': true,
            },
        ],
      ),
      isEmpty,
    );
  });

  test('a server\'s own warnings', () {
    final findings = tomSecretsControlFindings(
      status: {
        'control': {
          'location': 'file:/srv/demo',
          'warnings': ['control_beside_primary', 'token_reaches_primary'],
        },
      },
    );
    expect(
      [for (final f in findings) f.kind],
      ['control_beside_primary', 'token_reaches_primary'],
    );
    expect(findings.every((f) => f.host == null), isTrue);
    expect(tomSecretsControlFindings(status: {'mode': 'primary'}), isEmpty);
  });
}
