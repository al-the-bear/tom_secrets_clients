// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The admin-breach warning at every server setup `tsm` runs (`tsm pair
/// --server`, `tsm server make`, `tsm server switch`, `tsm install
/// --system`, `tsm server acknowledge-risk`; protocol.md 6.11): shown, and
/// acknowledged with `--accept-admin-risk` or an interactive "yes", never by
/// default.
library;

import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'commands.dart' show TsmArgs;
import 'tsm_context.dart';

/// Shows [warning] and takes its acknowledgement: `--accept-admin-risk`, or
/// "yes" typed at a terminal. Answers the acknowledgement; a measured key
/// release's is the reduced warning, at its level. Throws [TsmFailure]
/// (`denied`) when it is not given; [note] is printed after the warning.
Future<Map<String, Object?>> tsmAcknowledgeAdminRisk(
  TsmContext c,
  TsmArgs a,
  TomSecretsAdminRiskWarning warning, {
  String? note,
}) async {
  c.io.err
    ..writeln()
    ..writeln(warning.text);
  if (note != null) c.io.err.writeln(note);
  c.io.err.writeln();
  if (!a.flag('accept-admin-risk')) {
    if (!c.io.stdinIsTerminal()) {
      throw TsmFailure(
        TsmExit.of('denied'),
        'the admin-breach warning must be acknowledged: pass '
        '--accept-admin-risk, or run it at a terminal and answer yes',
      );
    }
    c.io.err.write('Type yes to accept this and go on: ');
    final answer = (await c.io.readLine())?.trim().toLowerCase();
    if (answer != 'yes') {
      throw TsmFailure(
        TsmExit.of('denied'),
        'not acknowledged: nothing was changed',
      );
    }
  }
  return warning.acknowledgement(by: tsmAcknowledgedBy(c), at: c.io.clock());
}

/// Who acknowledges: `<user>@<machine>`.
String tsmAcknowledgedBy(TsmContext c) {
  final env = c.io.environment;
  final user = env['SUDO_USER'] ?? env['USER'] ?? env['USERNAME'] ?? 'user';
  return '$user@${Platform.localHostname.split('.').first.toLowerCase()}';
}

/// The protection a server set up on this machine will give its identity
/// key, before its service runs: the system install's ([systemInstall]),
/// a root service's file, the macOS keychain, Windows DPAPI per user, or a
/// plain file.
TomSecretsIdentityProtection tsmExpectedProtection({
  required bool systemInstall,
  bool root = false,
}) {
  if (systemInstall || root) return TomSecretsIdentityProtection.system;
  if (Platform.isMacOS) return TomSecretsIdentityProtection.signature;
  if (Platform.isWindows) return TomSecretsIdentityProtection.user;
  return TomSecretsIdentityProtection.file;
}

/// The warning a running service's `status` [status] describes for this
/// machine [host]: its protection level, ad-hoc signature, hardening
/// warnings and (in server mode) the vaults it serves, or [vaults].
TomSecretsAdminRiskWarning tsmWarningOfStatus(
  Map<Object?, Object?> status, {
  required String host,
  Iterable<String>? vaults,
}) {
  final identity = (status['identity'] as Map?) ?? const {};
  final risk = status['adminRisk'] as Map?;
  return TomSecretsAdminRiskWarning(
    host: host,
    vaults:
        vaults ??
        [for (final v in (risk?['vaults'] as List? ?? const [])) '$v'],
    protection:
        TomSecretsIdentityProtection.of(identity['protection'] as String?) ??
        TomSecretsIdentityProtection.fromKept(identity['kept'] as String?),
    adHocSigned: identity['adHocSigned'] == true,
    hardening: [
      for (final w in (status['hardeningWarnings'] as List? ?? const []))
        if (w is Map) '${w['kind']}',
    ],
  );
}

/// The lines `tsm status` prints for [status]'s identity protection and,
/// in server mode, whether the admin-breach warning is acknowledged.
List<String> tsmAdminRiskLines(Map<Object?, Object?> status) {
  final identity = (status['identity'] as Map?) ?? const {};
  final level = identity['protection'];
  final risk = status['adminRisk'] as Map?;
  return [
    if (level != null)
      'identity protection $level'
          '${identity['adHocSigned'] == true ? ' (ad-hoc signed)' : ''}'
          '${status['mode'] == 'server' && (level == 'user' || level == 'file') ? ' — only the user\'s account protects it' : ''}'
          '${level == 'measured' ? ' — its keys released only to the measured enclave image' : ''}'
          '${level == 'confidential' ? ' — its slot key released only to its attested launch measurement' : ''}',
    if (risk?['needed'] == true)
      'admin risk not acknowledged (${risk!['reason']}): '
          'tsm server acknowledge-risk',
  ];
}

/// What `tsm doctor` flags about identity protection and the admin-breach
/// warning (protocol.md 6.11): on a server, its own `identity_store` (only
/// the user's account protects its identity key) and `admin_risk` (the
/// warning not acknowledged for what it serves now); on a desktop, each
/// server of [devices] (`pair.list`) whose record has no acknowledgement
/// covering its vaults and level, or whose level is `user` or `file`
/// (`server_admin_risk`).
List<TomSecretsControlFinding> tsmAdminRiskFindings({
  required Map<Object?, Object?> status,
  List<Map<String, Object?>> devices = const [],
}) {
  final identity = (status['identity'] as Map?) ?? const {};
  final level = TomSecretsIdentityProtection.of(
    identity['protection'] as String?,
  );
  final risk = status['adminRisk'] as Map?;
  return [
    if (status['mode'] == 'server' && (level?.weak ?? false))
      TomSecretsControlFinding(
        kind: 'identity_store',
        message:
            'only the user\'s account protects this server\'s identity key '
            '(${identity['kept']}): root, an administrator or any program of '
            'the user reads what it serves',
        fix: Platform.isWindows
            ? 'tsm install --system --user <name> (elevated), then tsm pair '
                  '--system'
            : 'sudo tsm install --system',
      ),
    if (risk?['needed'] == true)
      TomSecretsControlFinding(
        kind: 'admin_risk',
        message:
            'the admin-breach warning is not acknowledged for what this '
            'server serves now (${risk!['reason']})',
        fix: 'tsm server acknowledge-risk',
      ),
    for (final d in devices)
      if (d['serverMode'] == true && d['revoked'] == null)
        if (_serverRisk(d) case final why?)
          TomSecretsControlFinding(
            kind: 'server_admin_risk',
            host: '${d['device']}',
            message: '${d['device']}: $why',
            fix:
                'manager app: Pairing, the server, Make it a server… or '
                'Change… (the warning acknowledged); for a weak key the '
                'system install on it',
          ),
  ];
}

/// Why a server's record [d] needs attention, or null.
String? _serverRisk(Map<String, Object?> d) {
  final level = TomSecretsIdentityProtection.of(
    d['identityProtection'] as String?,
  );
  if (level != null && level.weak) {
    return 'only the user\'s account protects its identity key '
        '(${level.id})';
  }
  // The record names its vaults by identity, the acknowledgement by name:
  // here only whether there is one and its level still holds (the app's
  // Change… asks again when vaults are added).
  final ack = (d['adminRisk'] as Map?)?.cast<String, Object?>();
  final raised = tomSecretsAdminRiskRaised(
    ack,
    vaults: [for (final v in ack?['vaults'] as List? ?? const []) '$v'],
    protection: level ?? TomSecretsIdentityProtection.system,
  );
  return raised == null
      ? null
      : 'the admin-breach warning is not acknowledged ($raised)';
}
