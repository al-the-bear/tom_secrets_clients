// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The admin-breach warning of a server setup in tsm (protocol.md 6.11):
/// acknowledged with --accept-admin-risk or a yes at a terminal, never by
/// default; the protection level in `tsm status` and `tsm doctor`.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_tsm/src/admin_risk.dart';
import 'package:tom_secrets_tsm/src/commands.dart' show TsmArgs;
import 'package:tom_secrets_tsm/src/tsm_context.dart';
import 'package:tom_secrets_tsm/src/tsm_io.dart';

void main() {
  final warning = TomSecretsAdminRiskWarning(
    host: 'build1',
    vaults: ['ci', 'deploy'],
    protection: TomSecretsIdentityProtection.user,
  );

  ({TsmContext c, StringBuffer err}) context({
    bool terminal = true,
    List<String> lines = const [],
  }) {
    final err = StringBuffer();
    final input = [...lines];
    final c = TsmContext(
      TsmIo(
        writeOut: (_) {},
        err: err,
        readSecret: (_) async => null,
        readLine: () async => input.isEmpty ? null : input.removeAt(0),
        stdinIsTerminal: () => terminal,
        environment: const {'USER': 'operator'},
        keychain: () async => null,
        executableDirectory: null,
        runCommand: (command, env) async => 0,
        clock: () => DateTime.utc(2026, 12, 28, 10),
      ),
    );
    return (c: c, err: err);
  }

  Matcher deniedWith(String text) => throwsA(
    isA<TsmFailure>()
        .having((f) => f.code, 'code', TsmExit.of('denied'))
        .having((f) => f.message, 'message', contains(text)),
  );

  test('--accept-admin-risk acknowledges, the warning shown first', () async {
    final (:c, :err) = context(terminal: false);
    final ack = await tsmAcknowledgeAdminRisk(
      c,
      TsmArgs(options: {'accept-admin-risk': true}),
      warning,
    );
    expect(err.toString(), contains(warning.text));
    expect(ack, {
      'acknowledged': true,
      'by': 'operator@${Platform.localHostname.split('.').first.toLowerCase()}',
      'at': '2026-12-28T10:00:00.000Z',
      'level': 'user',
      'vaults': ['ci', 'deploy'],
      'warning': 'strong',
    });
  });

  test(
    'a yes typed at a terminal acknowledges; anything else refuses',
    () async {
      var (:c, :err) = context(lines: ['YES ']);
      expect(await tsmAcknowledgeAdminRisk(c, TsmArgs(), warning), isNotNull);
      expect(err.toString(), contains('Type yes to accept'));
      (:c, :err) = context(lines: ['y']);
      await expectLater(
        tsmAcknowledgeAdminRisk(c, TsmArgs(), warning),
        deniedWith('not acknowledged'),
      );
      (:c, :err) = context();
      await expectLater(
        tsmAcknowledgeAdminRisk(c, TsmArgs(), warning),
        deniedWith('not acknowledged'),
      );
    },
  );

  test(
    'a script without the flag stops: never acknowledged by default',
    () async {
      final (:c, :err) = context(terminal: false, lines: ['yes']);
      await expectLater(
        tsmAcknowledgeAdminRisk(c, TsmArgs(), warning),
        deniedWith('--accept-admin-risk'),
      );
    },
  );

  test('a measured key release: the reduced warning, acknowledged at its '
      'level, never by default', () async {
    final warning = TomSecretsAdminRiskWarning(
      host: 'h',
      vaults: ['ci'],
      protection: TomSecretsIdentityProtection.measured,
    );
    var (:c, :err) = context(terminal: false);
    await expectLater(
      tsmAcknowledgeAdminRisk(c, TsmArgs(), warning),
      throwsA(isA<TsmFailure>()),
    );
    (:c, :err) = context(terminal: false);
    final ack = await tsmAcknowledgeAdminRisk(
      c,
      TsmArgs(options: {'accept-admin-risk': true}),
      warning,
    );
    expect(ack['level'], 'measured');
    expect(err.toString(), contains('reads the values its grants give'));
    expect(err.toString(), isNot(contains('can read every secret')));
    expect(
      tsmAdminRiskLines({
        'mode': 'server',
        'identity': {'protection': 'measured'},
      }),
      [
        'identity protection measured — its keys released only to the '
            'measured enclave image',
      ],
    );
  });

  test('the expected protection of a server set up here', () {
    expect(
      tsmExpectedProtection(systemInstall: true),
      TomSecretsIdentityProtection.system,
    );
    expect(
      tsmExpectedProtection(systemInstall: false, root: true),
      TomSecretsIdentityProtection.system,
    );
    expect(
      tsmExpectedProtection(systemInstall: false),
      Platform.isMacOS
          ? TomSecretsIdentityProtection.signature
          : Platform.isWindows
          ? TomSecretsIdentityProtection.user
          : TomSecretsIdentityProtection.file,
    );
  });

  test('the warning of a service\'s status: level, ad-hoc signature, '
      'hardening and its vaults', () {
    final w = tsmWarningOfStatus({
      'identity': {
        'kept': 'keychain',
        'protection': 'signature',
        'adHocSigned': true,
      },
      'hardeningWarnings': [
        {'kind': 'swap', 'message': '...'},
      ],
      'adminRisk': {
        'vaults': ['ci'],
      },
    }, host: 'mac1');
    expect(w.vaults, ['ci']);
    expect(w.protection, TomSecretsIdentityProtection.signature);
    expect(
      [for (final x in w.weakenings) x.id],
      ['identity_signature', 'swap'],
    );
  });

  test('tsm status lines: the level, and an acknowledgement due', () {
    expect(
      tsmAdminRiskLines({
        'identity': {'protection': 'system'},
      }),
      ['identity protection system'],
    );
    expect(
      tsmAdminRiskLines({
        'mode': 'primary',
        'identity': {'protection': 'file'},
      }),
      ['identity protection file'],
      reason: 'a desktop: no server remark',
    );
    expect(
      tsmAdminRiskLines({
        'mode': 'server',
        'identity': {'protection': 'user'},
        'adminRisk': {'needed': true, 'reason': 'vaults'},
      }),
      [
        'identity protection user — only the user\'s account protects it',
        'admin risk not acknowledged (vaults): tsm server acknowledge-risk',
      ],
    );
  });

  test('tsm doctor: a weak server, an acknowledgement due, the servers a '
      'desktop approves for', () {
    final server = tsmAdminRiskFindings(
      status: {
        'mode': 'server',
        'identity': {'kept': 'dpapi', 'protection': 'user'},
        'adminRisk': {'needed': true, 'reason': 'unacknowledged'},
      },
    );
    expect([for (final f in server) f.kind], ['identity_store', 'admin_risk']);
    expect(server.last.fix, 'tsm server acknowledge-risk');

    final ack = {
      'acknowledged': true,
      'by': 'mbp',
      'level': 'system',
      'vaults': ['ci'],
    };
    final desktop = tsmAdminRiskFindings(
      status: {
        'mode': 'primary',
        'identity': {'protection': 'signature'},
      },
      devices: [
        {'device': 'ok1', 'serverMode': true, 'adminRisk': ack},
        {'device': 'none1', 'serverMode': true},
        {
          'device': 'weak1',
          'serverMode': true,
          'adminRisk': ack,
          'identityProtection': 'file',
        },
        {
          'device': 'lower1',
          'serverMode': true,
          'adminRisk': ack,
          'identityProtection': 'signature',
        },
        {'device': 'desk1'},
        {'device': 'gone1', 'serverMode': true, 'revoked': '2026-12-01'},
      ],
    );
    expect(
      [for (final f in desktop) '${f.host}: ${f.message}'],
      [
        'none1: none1: the admin-breach warning is not acknowledged '
            '(unacknowledged)',
        'weak1: weak1: only the user\'s account protects its identity key '
            '(file)',
        'lower1: lower1: the admin-breach warning is not acknowledged '
            '(level)',
      ],
    );
  });
}
