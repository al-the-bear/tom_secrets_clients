// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The unusual-use alerts (protocol.md 7.8) over recorded audit streams: a
/// first use alerts once and "Expected" silences it, a burst over the
/// threshold alerts, repeated refusals alert, a development secret on a
/// development profile does not alert while a personal one on the same
/// device does, first uses are grouped per minute, and the watch keeps what
/// was told and decided across a restart.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

final _t0 = DateTime.utc(2026, 12, 6, 10);

Map<String, Object?> _record(
  int seconds, {
  String exe = '/usr/bin/python3',
  String? script = '/srv/deploy.py',
  List<String> refs = const ['fleet/Db/main'],
  String outcome = 'allowed',
  String? grantId = 'g1',
  String? approver,
  String host = 'bigbeast',
}) => {
  'time': _t0.add(Duration(seconds: seconds)).toIso8601String(),
  'host': host,
  'identity': {
    'kind': script == null ? 'exe' : 'script',
    'exe': exe,
    'interpreter': ?(script == null ? null : exe),
    'script': ?script,
  },
  'refs': refs,
  'outcome': outcome,
  'grantId': ?grantId,
  'approver': ?approver,
};

/// Feeds [records] (seq from [first]) to [analyzer] for [host] and answers
/// every alert raised, the open first-use group closed at the end.
List<TomSecretsUsageAlert> _feed(
  TomSecretsUsageAnalyzer analyzer,
  List<Map<String, Object?>> records, {
  String host = 'bigbeast',
  int first = 1,
  bool baseline = false,
  bool flush = true,
}) {
  final out = <TomSecretsUsageAlert>[];
  for (var i = 0; i < records.length; i++) {
    out.addAll(analyzer.add(host, first + i, records[i], baseline: baseline));
  }
  if (flush) out.addAll(analyzer.flush(_t0.add(const Duration(days: 365))));
  return out;
}

void main() {
  group('first use', () {
    test('a secret served to a program for the first time under a grant '
        'alerts once, naming host, secret, program and grant', () {
      final analyzer = TomSecretsUsageAnalyzer();
      final alerts = _feed(analyzer, [_record(0), _record(5), _record(600)]);
      expect(alerts, hasLength(1));
      final a = alerts.single;
      expect(a.kind, TomSecretsUsageAlertKind.firstUse);
      expect(a.id, 'bigbeast:firstUse:1');
      expect(a.grantIds, ['g1']);
      expect(
        a.message(grantLabel: (id) => id == 'g1' ? 'store grant' : null),
        'bigbeast served `fleet/Db/main` to `/usr/bin/python3 '
        '/srv/deploy.py` for the first time (store grant).',
      );
    });

    test('another grant, another program (path or hash) or another secret '
        'is a new first use', () {
      final analyzer = TomSecretsUsageAnalyzer();
      final alerts = _feed(analyzer, [
        _record(0),
        _record(100, grantId: 'g2'),
        _record(200, script: '/srv/other.py'),
        _record(300, refs: ['fleet/Db/replica']),
        _record(400, exe: '/usr/bin/curl', script: null),
      ]);
      expect(alerts, hasLength(5));
      expect(alerts.map((a) => a.items.single.seq), [1, 2, 3, 4, 5]);
    });

    test('a value a person approved at a prompt is no first use, and is '
        'known afterwards', () {
      // "Always": the answer names the grant it wrote, whose uses follow.
      expect(
        _feed(TomSecretsUsageAnalyzer(), [
          _record(0, approver: 'mbp'),
          _record(100),
        ]),
        isEmpty,
      );
      // "Once", then a broad grant serves the same secret: a new
      // combination under that grant.
      final alerts = _feed(TomSecretsUsageAnalyzer(), [
        _record(0, approver: 'mbp', grantId: null),
        _record(100),
      ]);
      expect(alerts.single.items.single.seq, 2);
    });

    test('the records from before watching began are learnt from, never '
        'alerted', () {
      final analyzer = TomSecretsUsageAnalyzer();
      expect(_feed(analyzer, [_record(0)], baseline: true), isEmpty);
      expect(_feed(analyzer, [_record(100)], first: 2), isEmpty);
      expect(
        _feed(analyzer, [
          _record(200, refs: ['fleet/Db/new']),
        ], first: 3),
        hasLength(1),
      );
    });

    test('first uses within a minute make one alert; a later one its own', () {
      final analyzer = TomSecretsUsageAnalyzer();
      final alerts = _feed(analyzer, [
        _record(0, refs: ['fleet/a']),
        _record(10, refs: ['fleet/b', 'fleet/c']),
        _record(59, refs: ['fleet/d']),
        _record(90, refs: ['fleet/e']),
      ]);
      expect(alerts, hasLength(2));
      expect(alerts.first.items.map((i) => i.ref), [
        'fleet/a',
        'fleet/b',
        'fleet/c',
        'fleet/d',
      ]);
      expect(
        alerts.first.message(),
        startsWith('bigbeast served 4 secrets to programs for the first time'),
      );
      expect(alerts.last.items.single.ref, 'fleet/e');
    });

    test('a group stays open until its minute has passed', () {
      final analyzer = TomSecretsUsageAnalyzer();
      expect(_feed(analyzer, [_record(0)], flush: false), isEmpty);
      expect(analyzer.flush(_t0.add(const Duration(seconds: 30))), isEmpty);
      expect(
        analyzer.flush(_t0.add(const Duration(seconds: 60))),
        hasLength(1),
      );
      expect(analyzer.flush(_t0.add(const Duration(seconds: 120))), isEmpty);
    });
  });

  group('volume', () {
    List<Map<String, Object?>> burst(int n, {int start = 0, int step = 10}) => [
      for (var i = 0; i < n; i++)
        _record(start + i * step, refs: ['fleet/s$i']),
    ];

    // A program reading 8 secrets every hour for the week before _t0: its
    // hourly limit is 24, above the 10 minutes' 20 (its bursts below begin
    // an hour after its last reads).
    final week = <Map<String, Object?>>[
      for (var h = -7 * 24; h < 0; h++)
        for (var i = 0; i < 8; i++)
          _record(h * 3600 + i * 400, refs: ['fleet/w$i']),
    ];

    test('more than 20 distinct secrets in 10 minutes alert once', () {
      final analyzer = TomSecretsUsageAnalyzer();
      _feed(analyzer, week, baseline: true);
      final volume = _feed(
        analyzer,
        burst(25, start: 3600),
        first: week.length + 1,
      ).where((a) => a.kind == TomSecretsUsageAlertKind.volume).toList();
      expect(volume, hasLength(1));
      final a = volume.single;
      expect(a.seq, week.length + 21);
      expect(a.count, 21);
      expect(a.threshold, 20);
      expect(a.window, const Duration(minutes: 10));
      expect(a.items, hasLength(21));
      expect(
        a.message(),
        'bigbeast served 21 distinct secrets to `/usr/bin/python3 '
        '/srv/deploy.py` in 10 minutes (more than 20).',
      );
    });

    test('20 in 10 minutes, and the same secret again and again, do not', () {
      final analyzer = TomSecretsUsageAnalyzer();
      _feed(analyzer, week, baseline: true);
      expect(
        _feed(
          analyzer,
          burst(20, start: 3600),
          first: week.length + 1,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
      expect(
        _feed(TomSecretsUsageAnalyzer(), [
          for (var i = 0; i < 100; i++) _record(i),
        ]).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
    });

    test('an hour over 3 times the 7-day hourly median (at least 10) '
        'alerts', () {
      // 11 secrets in an hour, never more than 2 in 10 minutes: over the
      // floor of 10 for a program without history.
      final fresh = _feed(
        TomSecretsUsageAnalyzer(),
        burst(11, step: 300),
      ).where((a) => a.kind == TomSecretsUsageAlertKind.volume).toList();
      expect(fresh.single.window, const Duration(hours: 1));
      expect(fresh.single.threshold, 10);

      // A program reading 8 secrets every hour for a week has a limit of
      // 24 an hour: 11 is usual for it.
      final analyzer = TomSecretsUsageAnalyzer();
      _feed(analyzer, week, baseline: true);
      final next = week.length + 1;
      expect(
        _feed(
          analyzer,
          burst(11, step: 300),
          first: next,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
    });

    test('"Expected" raises the baseline for 7 days', () {
      final analyzer = TomSecretsUsageAnalyzer();
      final first = _feed(
        analyzer,
        burst(25),
      ).firstWhere((a) => a.kind == TomSecretsUsageAlertKind.volume);
      // Raised at the 11th secret in the hour (no history: the floor of
      // 10); "Expected" covers the whole burst of 25.
      expect(first.seq, 11);
      analyzer.decide(first, TomSecretsAlertDecision.expected);
      // The same burst a day later is expected now.
      expect(
        _feed(
          analyzer,
          burst(21, start: 86400),
          first: 26,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
      // More than it did is not.
      expect(
        _feed(
          analyzer,
          burst(40, start: 2 * 86400),
          first: 47,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        hasLength(1),
      );
      // Eight days later the raise is gone (the hourly median of the two
      // bursts keeps the hour's limit above the 10 minutes' 20).
      final late = _feed(
        analyzer,
        burst(25, start: 8 * 86400),
        first: 87,
      ).where((a) => a.kind == TomSecretsUsageAlertKind.volume).toList();
      expect(late.single.threshold, 20);
    });
  });

  group('refusals', () {
    test('a program refused 5 times in 10 minutes alerts once', () {
      final analyzer = TomSecretsUsageAnalyzer();
      final alerts = _feed(analyzer, [
        for (var i = 0; i < 7; i++)
          _record(i * 60, outcome: 'denied:not_granted', grantId: null),
      ]);
      expect(alerts, hasLength(1));
      final a = alerts.single;
      expect(a.kind, TomSecretsUsageAlertKind.refusals);
      expect(a.seq, 5);
      expect(a.count, 5);
      expect(
        a.message(),
        'bigbeast refused `/usr/bin/python3 /srv/deploy.py` 5 times in 10 '
        'minutes.',
      );
    });

    test('4 refusals in 10 minutes, or 5 spread over an hour, do not', () {
      expect(
        _feed(TomSecretsUsageAnalyzer(), [
          for (var i = 0; i < 4; i++) _record(i * 60, outcome: 'denied:x'),
        ]),
        isEmpty,
      );
      expect(
        _feed(TomSecretsUsageAnalyzer(), [
          for (var i = 0; i < 5; i++) _record(i * 900, outcome: 'denied:x'),
        ]),
        isEmpty,
      );
    });
  });

  group('profiles and settings', () {
    TomSecretsUsageAnalyzer devAnalyzer({
      TomSecretsAlertRules rules = const TomSecretsAlertRules(),
    }) => TomSecretsUsageAnalyzer(
      rules: rules,
      profiles: {'devbox': 'dev-workstation'},
      developmentStores: {'devv'},
    );

    test('on a development profile a development secret does not alert, '
        'a personal secret on the same device does', () {
      final analyzer = devAnalyzer();
      final alerts = _feed(analyzer, host: 'devbox', [
        _record(0, refs: ['devv/Db/local'], host: 'devbox'),
        _record(100, refs: ['main/Mail/work'], host: 'devbox'),
      ]);
      expect(alerts.single.items.single.ref, 'main/Mail/work');
      // A key reference names no vault: production rules.
      expect(
        _feed(analyzer, host: 'devbox', first: 3, [
          _record(200, refs: ['db.password'], host: 'devbox'),
        ]),
        hasLength(1),
      );
    });

    test('development secrets on a development profile have 5 times the '
        'volume limits; the same secrets on a production host do not', () {
      final records = [
        for (var i = 0; i < 30; i++) _record(i * 10, refs: ['devv/s$i']),
      ];
      expect(
        _feed(
          devAnalyzer(),
          host: 'devbox',
          records,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
      final production = TomSecretsUsageAnalyzer(developmentStores: {'devv'});
      expect(
        _feed(
          production,
          records,
        ).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        hasLength(1),
      );
      // Development and other secrets count apart: 15 + 9 is neither.
      expect(
        _feed(devAnalyzer(), host: 'devbox', [
          for (var i = 0; i < 15; i++) _record(i * 10, refs: ['devv/s$i']),
          for (var i = 0; i < 9; i++) _record(200 + i * 10, refs: ['main/s$i']),
        ]).where((a) => a.kind == TomSecretsUsageAlertKind.volume),
        isEmpty,
      );
    });

    test('the approver\'s settings make the rules stricter, never looser', () {
      final strict = TomSecretsAlertRules.fromSettings({
        'security': {
          'alerts': {
            'firstUse': true,
            'volumeLimit': 8,
            'volumeFactor': 30,
            'refusals': 2,
            'developmentFactor': 2,
          },
        },
      });
      expect(strict.firstUseDevelopment, isTrue);
      expect(strict.volumeLimit, 8);
      expect(strict.volumeFactor, 3);
      expect(strict.refusals, 2);
      expect(strict.developmentFactor, 2);
      final off = TomSecretsAlertRules.fromSettings({
        'security': {'quieterAlerts': false},
      });
      expect(off.firstUseDevelopment, isTrue);
      expect(off.developmentFactor, 1);
      final analyzer = devAnalyzer(rules: strict);
      expect(
        _feed(analyzer, host: 'devbox', [
          _record(0, refs: ['devv/Db/local'], host: 'devbox'),
        ]),
        hasLength(1),
      );
    });

    test('the setting keys take only stricter values', () {
      for (final (key, max) in [
        ('security.alerts.volumeLimit', 20),
        ('security.alerts.volumeFactor', 3),
        ('security.alerts.volumeFloor', 10),
        ('security.alerts.developmentFactor', 5),
        ('security.alerts.refusals', 5),
      ]) {
        final k = tomSecretsSettingKey(key)!;
        expect(k.parse('$max'), max);
        expect(() => k.parse('${max + 1}'), throwsFormatException);
        expect(() => k.parse('0'), throwsFormatException);
      }
      expect(
        tomSecretsApplySettings({}, [
          'security.alerts.firstUse=true',
          'security.alerts.refusals=3',
        ]),
        {
          'security': {
            'alerts': {'firstUse': true, 'refusals': 3},
          },
        },
      );
    });
  });

  group('the watch', () {
    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('tsm_alerts_'));
    tearDown(() => dir.deleteSync(recursive: true));

    test('tells each alert once, keeps "Expected" across a restart, and '
        'starts from the records held when it first watched', () async {
      final held = <Map<String, Object?>>[_record(-3600)];
      final requests = <String>[];
      Future<Map<String, Object?>> request(
        String op, [
        Map<String, Object?> args = const {},
      ]) async {
        requests.add(op);
        return switch (op) {
          'settings.get' => {'device': <String, Object?>{}, 'development': []},
          'pair.list' => {
            'devices': [
              {'device': 'bigbeast', 'profile': 'production'},
            ],
          },
          'audit.hosts' => {
            'hosts': [
              {'host': 'bigbeast', 'seq': held.length},
            ],
          },
          'audit.host.query' => {
            'records': [
              for (var i = 0; i < held.length; i++) {...held[i], 'seq': i + 1},
            ],
          },
          _ => throw StateError(op),
        };
      }

      var now = _t0.add(const Duration(minutes: 5));
      final file = File('${dir.path}/alerts.json');
      TomSecretsUsageWatch watch() => TomSecretsUsageWatch(
        request,
        state: TomSecretsAlertState(file),
        now: () => now,
      );

      final first = watch();
      // The record held before watching began is learnt from.
      expect(await first.poll(), isEmpty);
      held.add(_record(0, refs: ['fleet/Db/new']));
      final told = await first.poll();
      expect(told.single.id, 'bigbeast:firstUse:2');
      expect(await first.poll(), isEmpty);
      first.decide(told.single, TomSecretsAlertDecision.expected);
      expect(first.open, isEmpty);
      expect(first.alerts, hasLength(1));

      // A restart reads every record again: nothing is told again, the
      // decision holds, and the state file names no program or secret.
      final again = watch();
      expect(await again.poll(), isEmpty);
      expect(again.alerts.single.id, 'bigbeast:firstUse:2');
      expect(
        again.decisionOf(again.alerts.single),
        TomSecretsAlertDecision.expected,
      );
      final text = file.readAsStringSync();
      expect(text, isNot(contains('fleet/')));
      expect(text, isNot(contains('python')));
      if (!Platform.isWindows) {
        expect(file.statSync().modeString(), 'rw-------');
      }

      // A burst after it is told as a volume alert.
      now = now.add(const Duration(hours: 1));
      for (var i = 0; i < 21; i++) {
        held.add(_record(3600 + i, refs: ['fleet/Db/main'], grantId: 'g$i'));
      }
      for (var i = 0; i < 21; i++) {
        held.add(_record(3700 + i, refs: ['fleet/burst/$i']));
      }
      final burst = await again.poll();
      expect(burst.map((a) => a.kind).toSet(), {
        TomSecretsUsageAlertKind.firstUse,
        TomSecretsUsageAlertKind.volume,
      });
      expect(requests, contains('audit.host.query'));
    });

    test('the state file lies beside the pin file', () {
      expect(
        tomSecretsAlertStateFile(
          environment: const {'TSM_CONFIG_DIR': '/t'},
          operatingSystem: 'linux',
        ),
        '/t/alerts.json',
      );
      expect(
        tomSecretsAlertStateFile(
          environment: const {'APPDATA': r'C:\Users\demo\AppData\Roaming'},
          operatingSystem: 'windows',
        ),
        r'C:\Users\demo\AppData\Roaming\tsm\alerts.json',
      );
    });
  });

  group('tsm server realms (protocol.md 6.17)', () {
    const realm = 'https://tsm.example.org/acme/main';
    final t0 = DateTime.utc(2026, 12, 21, 10);
    var seq = 0;
    Map<String, Object?> rec(
      String event,
      String device, {
      Duration at = Duration.zero,
      String? vault,
      String? reason,
      List<String>? removed,
    }) => {
      'seq': ++seq,
      'at': t0.add(at).toIso8601String(),
      'event': event,
      'device': device,
      'keyId': 'k-$device',
      'vault': ?vault,
      'reason': ?reason,
      'removed': ?removed,
      'address': '192.0.2.7',
    };

    setUp(() => seq = 0);

    test('a revoked device trying again raises revokedDevice, once in ten '
        'minutes', () {
      final a = TomSecretsStoreUsageAnalyzer();
      a.add(realm, rec('fetched', 'phone', vault: 'p.kdbx'), baseline: true);
      a.add(
        realm,
        rec('devices_set', 'mbp', vault: 'p.kdbx', removed: ['phone']),
      );
      final first = a.add(
        realm,
        rec(
          'refused',
          'phone',
          at: const Duration(minutes: 1),
          reason: 'not_listed',
        ),
      );
      expect(first.single.kind, TomSecretsUsageAlertKind.revokedDevice);
      expect(first.single.program, 'phone/k-phone');
      expect(first.single.store, isTrue);
      expect(first.single.message(), contains('revoked device'));
      expect(
        a
            .add(
              realm,
              rec(
                'refused',
                'phone',
                at: const Duration(minutes: 2),
                reason: 'not_listed',
              ),
            )
            .where((x) => x.kind == TomSecretsUsageAlertKind.revokedDevice),
        isEmpty,
      );
      // A stranger never listed is a refusal, not a revoked device.
      expect(
        a.add(
          realm,
          rec(
            'refused',
            'stranger',
            at: const Duration(minutes: 3),
            reason: 'not_listed',
          ),
        ),
        isEmpty,
      );
    });

    test('a vault a device never fetched raises newVault, grouped per '
        'minute; what the baseline taught raises nothing', () {
      final a = TomSecretsStoreUsageAnalyzer();
      a.add(realm, rec('fetched', 'laptop', vault: 'p.kdbx'), baseline: true);
      expect(
        a.add(
          realm,
          rec(
            'fetched',
            'laptop',
            vault: 'p.kdbx',
            at: const Duration(seconds: 5),
          ),
        ),
        isEmpty,
      );
      a.add(
        realm,
        rec(
          'fetched',
          'laptop',
          vault: 'q.kdbx',
          at: const Duration(seconds: 10),
        ),
      );
      a.add(
        realm,
        rec(
          'fetched',
          'laptop',
          vault: 'r.kdbx',
          at: const Duration(seconds: 20),
        ),
      );
      final alerts = a.flush(t0.add(const Duration(minutes: 2)));
      expect(alerts.single.kind, TomSecretsUsageAlertKind.newVault);
      expect(alerts.single.items.map((i) => i.ref), ['q.kdbx', 'r.kdbx']);
      expect(alerts.single.message(), contains('2 vaults'));
    });

    test('more distinct vaults than the limit in ten minutes raise volume; '
        'five refusals raise refusals', () {
      final a = TomSecretsStoreUsageAnalyzer(
        rules: const TomSecretsAlertRules(volumeLimit: 3),
      );
      final raised = <TomSecretsUsageAlert>[];
      for (var i = 0; i < 4; i++) {
        raised.addAll(
          a.add(
            realm,
            rec(
              'fetched',
              'laptop',
              vault: 'v$i.kdbx',
              at: Duration(seconds: i),
            ),
          ),
        );
      }
      final volume = raised.where(
        (x) => x.kind == TomSecretsUsageAlertKind.volume,
      );
      expect(volume.single.count, 4);
      expect(volume.single.message(), contains('distinct vaults'));
      final refusals = <TomSecretsUsageAlert>[];
      for (var i = 0; i < 5; i++) {
        refusals.addAll(
          a.add(
            realm,
            rec(
              'refused',
              'other',
              reason: 'bad_signature',
              at: Duration(minutes: 1, seconds: i),
            ),
          ),
        );
      }
      final burst = refusals.where(
        (x) => x.kind == TomSecretsUsageAlertKind.refusals,
      );
      expect(burst.single.count, 5);
      // The fetches of new vaults closed as their group, once.
      expect(
        refusals.where((x) => x.kind == TomSecretsUsageAlertKind.newVault),
        hasLength(1),
      );
    });
  });

  test('[D] a machine that joined a group by an enrollment policy raises a '
      'first-use alert; one before the watch raises nothing', () {
    Map<String, Object?> enrolled() => _record(
      0,
      script: null,
      exe: 'service',
      refs: const [
        'group:web-api',
        'policy:pol-web-api-1',
        'kubernetes',
        'system:serviceaccount:web:web-api',
      ],
      outcome: 'enrolled:policy',
      grantId: null,
    );
    final alerts = _feed(TomSecretsUsageAnalyzer(), [
      enrolled(),
    ], host: 'web-api-7f3k');
    expect(alerts.single.kind, TomSecretsUsageAlertKind.firstUse);
    expect(alerts.single.items.single.outcome, 'enrolled:policy');
    expect(alerts.single.items.single.ref, contains('policy:pol-web-api-1'));
    expect(
      _feed(
        TomSecretsUsageAnalyzer(),
        [enrolled()],
        host: 'web-api-7f3k',
        baseline: true,
      ),
      isEmpty,
    );
  });
  test('[D] a member that replaced another (members as cattle) takes its '
      'first uses: the group\'s program raises none on it; its enrollment '
      'alert names the member it replaced', () {
    final analyzer = TomSecretsUsageAnalyzer();
    // The old member served the program under the group's grant.
    final before = _feed(analyzer, [
      _record(0, grantId: 'g-group'),
    ], host: 'web-api-a');
    expect(before.single.kind, TomSecretsUsageAlertKind.firstUse);
    analyzer.inherit('web-api-b', 'web-api-a');
    final after = _feed(analyzer, [
      _record(
        10,
        script: null,
        exe: 'service',
        refs: const ['group:web-api', 'policy:pol-web-api-1'],
        outcome: 'enrolled:policy',
        grantId: null,
      ),
      _record(20, grantId: 'g-group'),
    ], host: 'web-api-b');
    // The enrollment alone, naming whom it replaced; no first use of the
    // program.
    expect(after.single.items.single.outcome, 'enrolled:policy');
    expect(after.single.items.single.ref, contains('replaces: web-api-a'));
    // Another program on the new member still raises one.
    expect(
      _feed(
        analyzer,
        [_record(30, script: '/srv/other.py', grantId: 'g-group')],
        host: 'web-api-b',
        first: 3,
      ).single.kind,
      TomSecretsUsageAlertKind.firstUse,
    );
  });
  test('[D] a new build a release statement carried onto its grant raises '
      'a first-use alert that names the release; one approved ahead says '
      'so', () {
    Map<String, Object?> served(int t, String hash) => {
      ..._record(t, script: null, exe: '/opt/web-api/server', grantId: 'g7'),
      'identity': {
        'kind': 'exe',
        'exe': '/opt/web-api/server',
        'exeHash': hash,
      },
    };
    final analyzer = TomSecretsUsageAnalyzer();
    _feed(analyzer, [served(0, 'h1')], host: 'srv');
    final released = _feed(
      analyzer,
      [
        {
          ..._record(
            60,
            script: null,
            exe: '/opt/web-api/server',
            grantId: 'g7',
            outcome: 'release',
            refs: const ['program: /opt/web-api/server', 'release: 2.0.0'],
          ),
        },
        served(61, 'h2'),
      ],
      host: 'srv',
      first: 2,
    );
    expect(released.single.kind, TomSecretsUsageAlertKind.firstUse);
    expect(released.single.items.single.carried, 'release 2.0.0');
    expect(released.single.message(), contains('carried by release 2.0.0'));
    final prepared = _feed(
      analyzer,
      [
        _record(
          120,
          script: null,
          exe: '/opt/web-api/server',
          grantId: 'g7',
          outcome: 'next_version',
          refs: const ['state: h3'],
        ),
        served(121, 'h3'),
      ],
      host: 'srv',
      first: 4,
    );
    expect(prepared.single.message(), contains('approved ahead'));
  });
}
