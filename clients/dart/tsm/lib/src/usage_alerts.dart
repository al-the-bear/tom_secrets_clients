// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm alerts` (protocol.md 7.8, alerts on unusual use): on a trusted
/// device with command-line approvals on, the alerts this device computes
/// from the audit its paired hosts shipped to it (a secret served to a
/// program for the first time, unusual volume, repeated refusals), the
/// same as the app's Clients › Alerts and with the same state file. `tsm
/// alerts` lists them; `--watch` polls every `--interval` and prints the
/// new ones numbered, answered by `N expected` or `N revoke`;
/// `--expected ID` and `--revoke ID` answer one without watching; `--json`
/// prints JSON lines.
library;

import 'dart:async';
import 'dart:convert';

import 'package:tom_secrets_client/admin.dart';

import 'approval_watch.dart';
import 'commands.dart';
import 'tsm_context.dart';

/// The poll interval of `tsm alerts --watch` by default.
const Duration tsmAlertsInterval = Duration(seconds: 30);

String _time(DateTime t) {
  final l = t.toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${l.year}-${two(l.month)}-${two(l.day)} '
      '${two(l.hour)}:${two(l.minute)}';
}

/// What a decision is called in the listing.
String _decided(TomSecretsAlertDecision? d) => switch (d) {
  null => '',
  TomSecretsAlertDecision.expected => '  [expected]',
  TomSecretsAlertDecision.revoked => '  [grant revoked]',
  TomSecretsAlertDecision.compromised => '  [device compromised]',
};

/// The alerts' grant labels, from `grants.list` of their hosts: `store
/// grant`, `grant for every secret`, `reference grant`.
Future<String? Function(String)> _grantLabels(
  TsmAdminRequest request,
  Iterable<TomSecretsUsageAlert> alerts,
) async {
  final labels = <String, String>{};
  for (final host in {for (final a in alerts) a.host}) {
    try {
      final answer = await request('grants.list', {'host': host});
      for (final g in (answer['grants'] as List? ?? const []).cast<Map>()) {
        final id = g['id'];
        final secret = '${g['secret'] ?? ''}';
        if (id is! String) continue;
        labels[id] = secret == 'all'
            ? 'grant for every secret'
            : secret.startsWith('store ')
            ? 'store grant'
            : 'reference grant';
      }
    } on TomSecretsAdminException {
      // The grants of a host this device cannot read: their ids are named.
    }
  }
  return (id) => labels[id];
}

/// Prints [alert] as [number] (or unnumbered).
void _print(
  void Function(String) out,
  TomSecretsUsageAlert alert,
  TomSecretsAlertDecision? decision,
  String? Function(String) grantLabel, {
  int? number,
  bool json = false,
}) {
  if (json) {
    out(
      jsonEncode({
        'number': ?number,
        ...alert.toJson(),
        'decision': ?decision?.wireName,
        'message': alert.message(grantLabel: grantLabel),
      }),
    );
    return;
  }
  final n = number == null ? '' : '[$number] ';
  out(
    '$n${_time(alert.time)}  ${alert.message(grantLabel: grantLabel)}'
    '${_decided(decision)}',
  );
  out('      ${alert.id}, records ${_seqs(alert)}');
}

String _seqs(TomSecretsUsageAlert a) {
  final seqs = {for (final i in a.items) i.seq}.toList()..sort();
  if (seqs.length <= 6) return seqs.join(', ');
  return '${seqs.take(3).join(', ')} … ${seqs.last} (${seqs.length})';
}

/// An answer typed in the watch, `N expected` or `N revoke`; null when it
/// is none.
({int number, String action})? tsmParseAlertAnswer(String line) {
  final words = line.trim().split(RegExp(r'\s+'));
  if (words.length != 2) return null;
  final number = int.tryParse(words[0]);
  if (number == null || !const ['expected', 'revoke'].contains(words[1])) {
    return null;
  }
  return (number: number, action: words[1]);
}

/// Revokes the grants behind [alert] (`grants.revokeMany`) and records it;
/// answers what to print.
Future<String> _revoke(
  TsmAdminRequest request,
  TomSecretsUsageWatch watch,
  TomSecretsUsageAlert alert,
) async {
  final grants = alert.grantIds;
  if (alert.store) {
    // A tsm server realm's device: its client admins take it off the
    // realm's device lists (the app's Pairing screen).
    return 'a device of ${alert.host}: take it off the realm\'s device '
        'lists to revoke it';
  }
  if (grants.isEmpty) {
    return 'no grant served it; to stop the host: tsm devices compromised '
        '${alert.host}';
  }
  await request('grants.revokeMany', {
    'grants': [
      for (final id in grants) {'host': alert.host, 'grantId': id},
    ],
  });
  watch.decide(alert, TomSecretsAlertDecision.revoked);
  return 'revoked ${grants.join(', ')} on ${alert.host}';
}

/// `tsm alerts [--watch] [--expected ID | --revoke ID] [--json] [--all]`
/// over [request], with the state in [state].
Future<int> tsmAlertsLoop({
  required TsmAdminRequest request,
  required TomSecretsAlertState state,
  required void Function(String) out,
  required void Function(String) err,
  required Future<String?> Function() readLine,
  bool watch = false,
  bool json = false,
  bool all = false,
  String? expected,
  String? revoke,
  Duration interval = tsmAlertsInterval,
  DateTime Function()? now,
}) async {
  final alerts = TomSecretsUsageWatch(
    (op, [args = const {}]) => request(op, args),
    state: state,
    now: now,
  );
  await alerts.poll();
  final answerId = expected ?? revoke;
  if (answerId != null) {
    final alert = alerts.alerts.where((a) => a.id == answerId).firstOrNull;
    if (alert == null) {
      throw TsmFailure(TsmExit.of('not_found'), 'no alert $answerId');
    }
    if (expected != null) {
      alerts.decide(alert, TomSecretsAlertDecision.expected);
      out('$answerId: expected');
    } else {
      out(await _revoke(request, alerts, alert));
    }
    return TsmExit.ok;
  }
  final shown = all ? alerts.alerts : alerts.open;
  var labels = await _grantLabels(request, shown);
  if (!watch) {
    for (final a in shown) {
      _print(out, a, alerts.decisionOf(a), labels, json: json);
    }
    if (shown.isEmpty && !json) {
      out(all ? 'no alert' : 'no open alert');
    }
    return TsmExit.ok;
  }
  final numbered = <int, TomSecretsUsageAlert>{};
  var next = 1;
  void list(Iterable<TomSecretsUsageAlert> items) {
    // Oldest first, so the numbers grow with time.
    for (final a in items.toList().reversed) {
      final n = next++;
      numbered[n] = a;
      _print(out, a, alerts.decisionOf(a), labels, number: n, json: json);
    }
  }

  if (!json) {
    out(
      'watching the alerts every ${interval.inSeconds}s; answer with '
      'N expected or N revoke, q to quit',
    );
  }
  list(alerts.open);
  Future<String?>? pendingLine;
  while (true) {
    pendingLine ??= readLine();
    final got = await Future.any([
      pendingLine.then((l) => (line: l, typed: true)),
      Future<({String? line, bool typed})>.delayed(
        interval,
        () => (line: null, typed: false),
      ),
    ]);
    if (!got.typed) {
      final told = await alerts.poll();
      if (told.isNotEmpty) {
        labels = await _grantLabels(request, told);
        list(told.reversed);
      }
      continue;
    }
    pendingLine = null;
    final line = got.line;
    if (line == null || line.trim() == 'q') return TsmExit.ok;
    if (line.trim().isEmpty) continue;
    final parsed = tsmParseAlertAnswer(line);
    if (parsed == null) {
      err('tsm: N expected, N revoke, or q');
      continue;
    }
    final alert = numbered[parsed.number];
    if (alert == null) {
      err('tsm: no alert [${parsed.number}]');
      continue;
    }
    try {
      if (parsed.action == 'expected') {
        alerts.decide(alert, TomSecretsAlertDecision.expected);
        out('[${parsed.number}] expected');
      } else {
        out('[${parsed.number}] ${await _revoke(request, alerts, alert)}');
      }
    } on TomSecretsAdminException catch (e) {
      err('tsm: [${parsed.number}] ${e.kind}: ${e.message}');
    }
  }
}

/// `tsm alerts`: refused unless command-line approvals are on (the alerts
/// lead to revoking grants, an approver's act).
Future<int> tsmAlertsOn(
  TsmContext c,
  TomSecretsAdminClient admin,
  TsmArgs a,
) async {
  final settings = await admin.request('settings.get');
  if (settings['cliApprovals'] != true) {
    throw TsmFailure(
      TsmExit.of('denied'),
      'tsm alerts runs on a trusted device with command-line approvals on '
      '(the app: Settings › Command-line approvals)',
    );
  }
  return tsmAlertsLoop(
    request: admin.request,
    state: TomSecretsAlertState.forUser(environment: c.io.environment),
    out: c.io.outln,
    err: c.io.err.writeln,
    readLine: c.io.readLine,
    watch: a.flag('watch'),
    json: a.flag('json'),
    all: a.flag('all'),
    expected: a.option('expected'),
    revoke: a.option('revoke'),
    interval: a.option('interval') == null
        ? tsmAlertsInterval
        : tsmWatchIntervalOf(a.option('interval')),
  );
}
