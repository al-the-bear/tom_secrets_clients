// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm approvals --watch --host <host>` (protocol.md 7.5, the approval
/// watch): on a trusted device, the requests a paired host publishes beside
/// the primary vault while they wait with an approval code, polled every
/// `--interval` and listed as they come, grouped by program; each answered
/// by a line typed here. The answer is a grant and an approval record this
/// device signs into the primary vault, which the host takes at its next
/// fast refresh: nothing is typed on the host. `--once` lists and ends,
/// `--json` prints JSON lines; `--answer <approvalId> --decision ...`
/// answers one request without watching.
library;

import 'dart:async';
import 'dart:convert';

import 'package:tom_secrets_client/admin.dart';

import 'commands.dart';
import 'tsm_context.dart';

/// The poll interval by default.
const Duration tsmWatchInterval = Duration(seconds: 15);

/// The shortest poll interval.
const Duration tsmWatchMinInterval = Duration(seconds: 5);

/// The longest poll interval.
const Duration tsmWatchMaxInterval = Duration(minutes: 5);

/// The decisions an answer takes.
const List<String> tsmWatchDecisions = [
  'once',
  'always',
  'confirm',
  'folder',
  'never',
];

/// [text] (`15s`, `30`, `1m`) as an interval between the limits, or a
/// usage failure.
Duration tsmWatchIntervalOf(String? text) {
  if (text == null) return tsmWatchInterval;
  final m = RegExp(r'^(\d+)(s|m)?$').firstMatch(text.trim());
  if (m == null) {
    throw TsmFailure.usage('--interval is seconds (15s) or minutes (1m)');
  }
  final n = int.parse(m[1]!);
  final d = m[2] == 'm' ? Duration(minutes: n) : Duration(seconds: n);
  if (d < tsmWatchMinInterval || d > tsmWatchMaxInterval) {
    throw TsmFailure.usage('--interval is 5s to 5m');
  }
  return d;
}

/// An answer typed in the watch, `N DECISION [ref|store|all] [nopin]
/// [nounit] [group]`, a folder decision `N folder PATH [nopin] [nounit]`;
/// null when it is none. A lasting answer holds only in the systemd unit
/// the program was measured in (protocol.md 7.3) unless `nounit` says
/// otherwise; `group` makes it hold on every member of the host's server
/// group (protocol.md 6.28).
({int number, Map<String, Object?> answer})? tsmParseWatchAnswer(String line) {
  final words = line.trim().split(RegExp(r'\s+'));
  if (words.length < 2) return null;
  final number = int.tryParse(words[0]);
  final decision = words[1];
  if (number == null || !tsmWatchDecisions.contains(decision)) return null;
  var rest = words.sublist(2);
  String? folder;
  if (decision == 'folder') {
    if (rest.isEmpty) return null;
    folder = rest.first;
    rest = rest.sublist(1);
  }
  var secret = 'ref';
  var pin = 'hash';
  var unit = true;
  var group = false;
  for (final w in rest) {
    if (const ['ref', 'store', 'all'].contains(w)) {
      secret = w;
    } else if (w == 'nopin') {
      pin = 'off';
    } else if (w == 'nounit') {
      unit = false;
    } else if (w == 'group') {
      group = true;
    } else {
      return null;
    }
  }
  return (
    number: number,
    answer: {
      'decision': decision,
      'secret': secret,
      'folder': ?folder,
      // Pinned by default: the program's file and its folder as they are.
      if (decision != 'once' && decision != 'never') 'pin': pin,
      // The service pins it only where the program runs in a unit.
      if (decision != 'once' && decision != 'never' && unit) 'unit': true,
      // For every member of the host's server group, pinned by the
      // member's measured hash written into the group key file (6.28).
      if (decision != 'once' && decision != 'never' && group) 'forGroup': true,
    },
  );
}

/// The program a request names, as the watch groups by it: the script
/// with its interpreter, else the executable, with the first 12 hex digits
/// of its SHA-256, and who started it.
String tsmWatchProgram(Map<String, Object?> request) {
  final identity = (request['identity'] as Map?) ?? const {};
  final parent = (identity['parent'] as Map?) ?? const {};
  final what = identity['script'] != null
      ? '${identity['interpreter'] ?? identity['exe']} ${identity['script']}'
      : '${identity['exe']}';
  final hash = '${identity['scriptHash'] ?? identity['exeHash'] ?? ''}';
  final command = identity['command'];
  final started = parent['script'] ?? parent['exe'];
  final unit = identity['unit'];
  // A program in a pod (K-A): its pod names it, its path is the container's.
  final pod = identity['pod'];
  return [
    if (pod is Map)
      'pod ${pod['namespace']}/${pod['pod']} (service account '
          '${pod['serviceAccount']}, container ${pod['container']}'
          '${pod['imageDigest'] == null ? '' : ', image ${pod['imageDigest']}'}'
          ')',
    hash.length < 12 ? what : '$what (sha256 ${hash.substring(0, 12)})',
    if (command != null) 'starts $command',
    if (started != null) 'started by $started',
    if (unit != null) 'in $unit',
  ].join(', ');
}

String _what(Map<String, Object?> r) {
  final ssh = r['ssh'];
  return ssh is Map
      ? 'SSH key ${ssh['title'] ?? ssh['key']}'
            '${ssh['host'] == null ? '' : ' for ${ssh['host']}'}'
      : ((r['refs'] as List?) ?? const []).join(', ');
}

String _time(Object? iso) {
  final t = DateTime.tryParse('$iso')?.toLocal();
  if (t == null) return '?';
  String two(int n) => n.toString().padLeft(2, '0');
  return '${two(t.hour)}:${two(t.minute)}';
}

/// `tsm approvals --host <host> --answer <approvalId> --decision ...`.
Future<int> tsmAnswerWatched(
  TsmContext c,
  TomSecretsAdminClient admin,
  String host,
  String approvalId,
  TsmArgs a,
) async {
  final decision = a.option('decision');
  if (decision == null || !tsmWatchDecisions.contains(decision)) {
    throw TsmFailure.usage('--decision is ${tsmWatchDecisions.join(', ')}');
  }
  final folder = a.option('folder');
  if (decision == 'folder' && folder == null) {
    throw TsmFailure.usage('a folder decision names --folder');
  }
  final pin = a.option('pin') ?? 'hash';
  if (pin != 'hash' && pin != 'off') {
    throw TsmFailure.usage('--pin is hash or off');
  }
  final unit = a.option('unit') ?? 'on';
  if (unit != 'on' && unit != 'off') {
    throw TsmFailure.usage('--unit is on or off');
  }
  final lasting = decision != 'once' && decision != 'never';
  await admin.request('approvals.watch.answer', {
    'host': host,
    'approvalId': approvalId,
    'decision': decision,
    'secret': a.option('secret') ?? 'ref',
    'folder': ?folder,
    if (lasting) 'pin': pin,
    // Only inside the systemd unit the program runs in (protocol.md 7.3).
    if (lasting && unit == 'on') 'unit': true,
    // For every member of the host's server group (protocol.md 6.28).
    if (lasting && a.flag('for-group')) 'forGroup': true,
  });
  c.io.outln('answered $approvalId on $host: $decision');
  return TsmExit.ok;
}

/// An admin request: [op] with [arguments], its answer.
typedef TsmAdminRequest =
    Future<Map<String, Object?>> Function(
      String op,
      Map<String, Object?> arguments,
    );

/// `tsm approvals --watch --host <host>`: polls until `q`, the end of the
/// input, or (`--once`) after one listing.
Future<int> tsmWatchApprovals(
  TsmContext c,
  TomSecretsAdminClient admin,
  String host,
  TsmArgs a,
) => tsmWatchLoop(
  request: admin.request,
  out: c.io.outln,
  err: c.io.err.writeln,
  readLine: c.io.readLine,
  host: host,
  interval: tsmWatchIntervalOf(a.option('interval')),
  json: a.flag('json'),
  once: a.flag('once'),
);

/// The watch over [request]: every [interval] the requests [host]
/// published, the new ones printed with [out] (grouped by program,
/// numbered; [json]: one JSON object a line), the answers read with
/// [readLine] and sent; refusals and typing errors to [err]. Ends at `q`
/// or the end of the input, or after one listing when [once].
Future<int> tsmWatchLoop({
  required TsmAdminRequest request,
  required void Function(String) out,
  required void Function(String) err,
  required Future<String?> Function() readLine,
  required String host,
  Duration interval = tsmWatchInterval,
  bool json = false,
  bool once = false,
}) async {
  final seen = <String>{};
  final numbered = <int, Map<String, Object?>>{};
  var next = 1;
  if (!json && !once) {
    out(
      'watching $host every ${interval.inSeconds}s; answer with '
      'N once|always|confirm|never [ref|store|all] [nopin] [nounit] '
      '[group], N folder PATH, q to quit',
    );
  }
  Future<String?>? pendingLine;
  while (true) {
    final answer = await request('approvals.watch', {'host': host});
    final requests = [
      for (final r in (answer['requests'] as List?) ?? const [])
        (r as Map).cast<String, Object?>(),
    ];
    final current = {for (final r in requests) r['approvalId']};
    numbered.removeWhere((_, r) => !current.contains(r['approvalId']));
    final groups = <String, List<Map<String, Object?>>>{};
    for (final r in requests) {
      if (seen.contains('${r['approvalId']}')) continue;
      (groups[tsmWatchProgram(r)] ??= []).add(r);
    }
    for (final MapEntry(key: program, value: items) in groups.entries) {
      if (!json) out(program);
      for (final r in items) {
        final n = next++;
        numbered[n] = r;
        seen.add('${r['approvalId']}');
        if (json) {
          out(jsonEncode({'number': n, 'host': host, ...r}));
        } else {
          out(
            '  [$n] ${_what(r)}  (code ${r['approvalCode']}, waiting since '
            '${_time(r['since'])}, until ${_time(r['expires'])})',
          );
        }
      }
    }
    if (once) {
      if (!json && requests.isEmpty) out('no request waits on $host');
      return TsmExit.ok;
    }
    pendingLine ??= readLine();
    final got = await Future.any([
      pendingLine.then((l) => (line: l, typed: true)),
      Future<({String? line, bool typed})>.delayed(
        interval,
        () => (line: null, typed: false),
      ),
    ]);
    if (!got.typed) continue;
    pendingLine = null;
    final line = got.line;
    if (line == null || line.trim() == 'q') return TsmExit.ok;
    if (line.trim().isEmpty) continue;
    final parsed = tsmParseWatchAnswer(line);
    if (parsed == null) {
      err(
        'tsm: N once|always|confirm|never [ref|store|all] [nopin] '
        '[nounit] [group], N folder PATH, or q',
      );
      continue;
    }
    final chosen = numbered[parsed.number];
    if (chosen == null) {
      err('tsm: no request [${parsed.number}] waits');
      continue;
    }
    try {
      await request('approvals.watch.answer', {
        'host': host,
        'approvalId': chosen['approvalId'],
        ...parsed.answer,
      });
      numbered.remove(parsed.number);
      out('[${parsed.number}] ${parsed.answer['decision']}');
    } on TomSecretsAdminException catch (e) {
      err('tsm: [${parsed.number}] ${e.kind}: ${e.message}');
    }
  }
}
