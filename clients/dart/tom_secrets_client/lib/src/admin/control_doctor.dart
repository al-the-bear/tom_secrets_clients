// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What `tsm doctor` (and the manager app) flags about the servers'
/// control locations (protocol.md 6.14), from what the service answers:
/// `pair.list` on an approver, `status` on a server.
library;

/// One finding of [tomSecretsControlFindings].
final class TomSecretsControlFinding {
  /// A finding of [kind] about [host] (null: this machine), [message] for
  /// people and [fix], what to do.
  const TomSecretsControlFinding({
    required this.kind,
    required this.message,
    required this.fix,
    this.host,
    this.hosts = const [],
  });

  /// `control_beside_primary` (a server on L0), `token_reaches_primary`,
  /// `token_writes` (a server's own warnings) or
  /// `control_shared_with_writable` (a control location several servers
  /// share while one of them may write there).
  final String kind;

  /// The server it is about, or null for this machine (a server's own
  /// status).
  final String? host;

  /// For `control_shared_with_writable`: the servers sharing it.
  final List<String> hosts;

  /// What is wrong.
  final String message;

  /// What to do.
  final String fix;

  /// The finding as `tsm doctor --json` prints it.
  Map<String, Object?> toJson() => {
    'kind': kind,
    'host': ?host,
    if (hosts.isNotEmpty) 'hosts': hosts,
    'message': message,
    'fix': fix,
  };
}

/// The findings about the servers' control locations: from the device
/// records [devices] of `pair.list` (an approver's view of its servers)
/// and the service's own `status` [status] (a server's `control`).
List<TomSecretsControlFinding> tomSecretsControlFindings({
  List<Map<String, Object?>> devices = const [],
  Map<String, Object?>? status,
}) {
  final findings = <TomSecretsControlFinding>[];
  final byControl = <String, List<Map<String, Object?>>>{};
  for (final d in devices) {
    if (d['serverMode'] != true || d['revoked'] != null) continue;
    final host = '${d['device']}';
    final control = d['control'];
    if (control is! String || d['layout'] == 'beside_primary') {
      findings.add(
        TomSecretsControlFinding(
          kind: 'control_beside_primary',
          host: host,
          message:
              '$host keeps its control files beside the primary vault (L0): '
              'its token reaches the primary\'s repository',
          fix:
              'move them to a control location of its own: '
              'tsm server move-control $host --to <locator> --layout '
              'per_server (or Pairing in the manager app)',
        ),
      );
      continue;
    }
    byControl.putIfAbsent(control, () => []).add(d);
  }
  for (final MapEntry(key: control, value: sharing) in byControl.entries) {
    if (sharing.length < 2) continue;
    // A server writes there unless its key file says it is read-only.
    final writable = [
      for (final d in sharing)
        if (d['readOnly'] != true) '${d['device']}',
    ];
    if (writable.isEmpty) continue;
    final hosts = [for (final d in sharing) '${d['device']}']..sort();
    findings.add(
      TomSecretsControlFinding(
        kind: 'control_shared_with_writable',
        hosts: hosts,
        message:
            '$control is shared by ${hosts.join(', ')}, and '
            '${(writable..sort()).join(', ')} may write there: its token can '
            'delete the other servers\' files',
        fix:
            'give each server a control location of its own (L1), or make '
            'the servers sharing it read-only',
      ),
    );
  }
  final control = status?['control'];
  if (control is Map) {
    for (final w in (control['warnings'] as List? ?? const [])) {
      findings.add(switch ('$w') {
        'control_beside_primary' => const TomSecretsControlFinding(
          kind: 'control_beside_primary',
          message:
              'this server keeps its control files beside the primary vault '
              '(L0)',
          fix:
              'on a desktop that approves for it: tsm server move-control '
              '<host> --to <locator>, or Pairing › Move its control files',
        ),
        'token_reaches_primary' => const TomSecretsControlFinding(
          kind: 'token_reaches_primary',
          message:
              'this server\'s GitHub token reaches the primary\'s '
              'repository',
          fix: 'give it a token for its own repositories only',
        ),
        'token_writes' => const TomSecretsControlFinding(
          kind: 'token_writes',
          message: 'this read-only server\'s GitHub token can write',
          fix: 'give it a token with read access only',
        ),
        final other => TomSecretsControlFinding(
          kind: other,
          message: 'the service warns: $other',
          fix: 'see the server guide',
        ),
      });
    }
  }
  return findings;
}
