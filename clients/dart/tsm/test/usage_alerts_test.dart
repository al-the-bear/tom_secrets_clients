// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm alerts` (protocol.md 7.8) over a recorded audit stream: the list,
/// `--expected`, `--revoke`, and the watch's answers.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

final _t0 = DateTime.utc(2026, 12, 6, 10);

Map<String, Object?> _record(int seconds, String ref, {String? grantId}) => {
  'time': _t0.add(Duration(seconds: seconds)).toIso8601String(),
  'identity': {
    'kind': 'script',
    'exe': '/usr/bin/python3',
    'interpreter': '/usr/bin/python3',
    'script': '/srv/deploy.py',
  },
  'refs': [ref],
  'outcome': 'allowed',
  'grantId': grantId ?? 'g-store',
};

void main() {
  late Directory dir;
  late List<Map<String, Object?>> held;
  late List<(String, Map<String, Object?>)> sent;

  setUp(() {
    dir = Directory.systemTemp.createTempSync('tsm_alerts_');
    held = [];
    sent = [];
  });
  tearDown(() => dir.deleteSync(recursive: true));

  Future<Map<String, Object?>> request(
    String op, [
    Map<String, Object?> args = const {},
  ]) async {
    sent.add((op, args));
    return switch (op) {
      'settings.get' => {'device': <String, Object?>{}, 'cliApprovals': true},
      'pair.list' => {'devices': <Object?>[]},
      'audit.hosts' => {
        'hosts': [
          // Watching begins before the first record.
          {'host': 'bigbeast', 'seq': 0},
        ],
      },
      'audit.host.query' => {
        'records': [
          for (var i = 0; i < held.length; i++) {...held[i], 'seq': i + 1},
        ],
      },
      'grants.list' => {
        'grants': [
          {'id': 'g-store', 'secret': 'store fleet'},
        ],
      },
      'grants.revokeMany' => {'revoked': 1},
      _ => throw StateError(op),
    };
  }

  TomSecretsAlertState state() =>
      TomSecretsAlertState(File('${dir.path}/alerts.json'));

  Future<(int, String)> run({
    bool watch = false,
    bool json = false,
    bool all = false,
    String? expected,
    String? revoke,
    List<String> lines = const [],
  }) async {
    final out = StringBuffer();
    final input = lines.iterator;
    final code = await tsmAlertsLoop(
      request: request,
      state: state(),
      out: out.writeln,
      err: (l) => out.writeln('ERR $l'),
      readLine: () async => input.moveNext() ? input.current : null,
      watch: watch,
      json: json,
      all: all,
      expected: expected,
      revoke: revoke,
      interval: const Duration(seconds: 5),
      now: () => _t0.add(const Duration(minutes: 5)),
    );
    return (code, '$out');
  }

  test('tsm alerts lists the open alerts with the grant named; --expected '
      'answers one, which --all still shows', () async {
    held.add(_record(0, 'fleet/Db/main'));
    // The first call begins watching at seq 0: the record is new.
    var (code, text) = await run();
    expect(code, TsmExit.ok);
    expect(
      text,
      contains(
        'bigbeast served `fleet/Db/main` to `/usr/bin/python3 '
        '/srv/deploy.py` for the first time (store grant).',
      ),
    );
    expect(text, contains('bigbeast:firstUse:1, records 1'));

    (code, text) = await run(expected: 'bigbeast:firstUse:1');
    expect(text, 'bigbeast:firstUse:1: expected\n');
    (code, text) = await run();
    expect(text, 'no open alert\n');
    (code, text) = await run(all: true, json: true);
    final line = jsonDecode(text.trim()) as Map;
    expect(line['decision'], 'expected');
    expect(line['kind'], 'firstUse');
    expect(line['grants'], ['g-store']);

    await expectLater(
      run(expected: 'bigbeast:firstUse:9'),
      throwsA(isA<TsmFailure>()),
    );
  });

  test('--revoke revokes the grants behind the alert', () async {
    held.add(_record(0, 'fleet/Db/main'));
    final (_, text) = await run(revoke: 'bigbeast:firstUse:1');
    expect(text, 'revoked g-store on bigbeast\n');
    final revoke = sent.lastWhere((s) => s.$1 == 'grants.revokeMany').$2;
    expect(revoke['grants'], [
      {'host': 'bigbeast', 'grantId': 'g-store'},
    ]);
    final (_, after) = await run(all: true);
    expect(after, contains('[grant revoked]'));
  });

  test(
    'the watch numbers the alerts and takes N expected and N revoke',
    () async {
      held.add(_record(0, 'fleet/Db/main'));
      held.add(_record(120, 'fleet/Db/replica'));
      final (code, text) = await run(
        watch: true,
        lines: ['1 expected', 'what', '7 revoke', '2 revoke', 'q'],
      );
      expect(code, TsmExit.ok);
      expect(text, contains('[1] '));
      expect(text, contains('[2] '));
      expect(text, contains('[1] expected'));
      expect(text, contains('ERR tsm: N expected, N revoke, or q'));
      expect(text, contains('ERR tsm: no alert [7]'));
      expect(text, contains('[2] revoked g-store on bigbeast'));
    },
  );

  test('an answer is N expected or N revoke', () {
    expect(tsmParseAlertAnswer(' 3 expected '), (
      number: 3,
      action: 'expected',
    ));
    expect(tsmParseAlertAnswer('12 revoke'), (number: 12, action: 'revoke'));
    expect(tsmParseAlertAnswer('3 always'), isNull);
    expect(tsmParseAlertAnswer('x expected'), isNull);
    expect(tsmParseAlertAnswer('3'), isNull);
  });
}
