// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Alerts on unusual use (protocol.md 7.8): what an approver device reads
/// from the audit its hosts shipped to it (7.7) and tells the user about,
/// computed on the approver, never on the host, so a compromised host can
/// suppress them only by stopping its audit, which shows as lag.
///
/// - **First use**: a host served a secret to a program (its measured
///   identity) that never received it before under the same grant, with no
///   person answering a prompt for it; grouped per host and minute.
/// - **Volume**: a program read more distinct secrets in 10 minutes, or in
///   an hour, than the rules allow (an hour's limit follows the program's
///   own 7-day hourly median).
/// - **Refusals**: a program was refused 5 times in 10 minutes.
///
/// **[D]** The same for the vaults on a tsm server (protocol.md 6.17), from
/// the realm's audit the server signs and pushes to its client admins'
/// devices ([TomSecretsStoreUsageAnalyzer], the host the realm
/// `server/client/realm`, the program the device `<device>/<keyId>`):
///
/// - **Revoked device**: a device that was listed (it read or wrote before,
///   or a device-list change removed it) is refused as not listed;
/// - **New vault**: a device fetched a vault it never fetched before
///   (grouped per realm and minute);
/// - **Volume**: a device fetched more distinct vaults in 10 minutes than
///   the rules allow;
/// - **Refusals**: a device was refused 5 times in 10 minutes.
///
/// [TomSecretsUsageAnalyzer] is the pure analysis over a host's records in
/// `seq` order; [TomSecretsUsageWatch] reads them through the admin
/// endpoint (`audit.hosts`, `audit.host.query`, `settings.get`,
/// `pair.list`) and keeps what the user decided in [TomSecretsAlertState].
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import '../reference.dart';
import 'device_settings_keys.dart';
import 'service_identity.dart';

/// What an alert is about.
enum TomSecretsUsageAlertKind {
  /// A secret served to a program for the first time.
  firstUse('firstUse'),

  /// More distinct secrets than the rules allow.
  volume('volume'),

  /// A program refused again and again.
  refusals('refusals'),

  /// **[D]** A revoked device of a tsm server realm tried again.
  revokedDevice('revokedDevice'),

  /// **[D]** A device fetched a vault it never fetched before.
  newVault('newVault');

  const TomSecretsUsageAlertKind(this.wireName);

  /// The name in JSON and alert ids.
  final String wireName;

  /// The kind named [name], or null.
  static TomSecretsUsageAlertKind? of(String? name) {
    for (final k in values) {
      if (k.wireName == name) return k;
    }
    return null;
  }
}

/// What the user decided about an alert (the app's Clients › Alerts, `tsm
/// alerts`).
enum TomSecretsAlertDecision {
  /// "Expected": the first use is not alerted again, and the program's
  /// volume (or refusal) baseline is raised to what it did for 7 days.
  expected('expected'),

  /// "Revoke this grant": the grant behind it was revoked.
  revoked('revoked'),

  /// "This device was compromised…" was started for its host.
  compromised('compromised');

  const TomSecretsAlertDecision(this.wireName);

  /// The name in the state file.
  final String wireName;

  /// The decision named [name], or null.
  static TomSecretsAlertDecision? of(String? name) {
    for (final d in values) {
      if (d.wireName == name) return d;
    }
    return null;
  }
}

/// The thresholds an approver applies (protocol.md 7.8). The defaults are
/// the production rules; [TomSecretsAlertRules.fromSettings] makes them
/// stricter from the approver's device settings (`security.alerts.*`,
/// `security.quieterAlerts`), never looser.
final class TomSecretsAlertRules {
  /// Rules; every default is the production rule.
  const TomSecretsAlertRules({
    this.firstUseDevelopment = false,
    this.volumeLimit = defaultVolumeLimit,
    this.volumeFactor = defaultVolumeFactor,
    this.volumeFloor = defaultVolumeFloor,
    this.developmentFactor = defaultDevelopmentFactor,
    this.refusals = defaultRefusals,
  });

  /// More distinct secrets than this in [window] alert.
  static const defaultVolumeLimit = 20;

  /// More than this many times the hourly median in an hour alert.
  static const defaultVolumeFactor = 3;

  /// The hourly limit is at least this.
  static const defaultVolumeFloor = 10;

  /// How many times higher a development secret's volume limits are on a
  /// host of a development profile.
  static const defaultDevelopmentFactor = 5;

  /// This many refusals in [window] alert.
  static const defaultRefusals = 5;

  /// The short window of the volume and refusal rules.
  static const window = Duration(minutes: 10);

  /// The long window of the volume rule.
  static const hour = Duration(hours: 1);

  /// How far back the hourly median looks, and how long "Expected" raises
  /// a baseline.
  static const baselineDays = Duration(days: 7);

  /// The first uses of one host within this time make one alert.
  static const grouping = Duration(minutes: 1);

  /// The rules of the approver whose `settings.get` answered [device]:
  /// `security.alerts.firstUse` true alerts first uses of development
  /// secrets on development profiles too; `security.alerts.volumeLimit`,
  /// `volumeFactor`, `volumeFloor`, `developmentFactor` and `refusals`
  /// lower the thresholds (a value above the default is ignored);
  /// `security.quieterAlerts` false takes the production rules for
  /// development secrets as well.
  factory TomSecretsAlertRules.fromSettings(Map<String, Object?> device) {
    int lower(String key, int fallback) {
      final v = tomSecretsSettingValue(device, 'security.alerts.$key');
      return v is int && v >= 1 && v < fallback ? v : fallback;
    }

    final quieter =
        tomSecretsSettingValue(device, 'security.quieterAlerts') != false;
    return TomSecretsAlertRules(
      firstUseDevelopment:
          !quieter ||
          tomSecretsSettingValue(device, 'security.alerts.firstUse') == true,
      volumeLimit: lower('volumeLimit', defaultVolumeLimit),
      volumeFactor: lower('volumeFactor', defaultVolumeFactor),
      volumeFloor: lower('volumeFloor', defaultVolumeFloor),
      developmentFactor: quieter
          ? lower('developmentFactor', defaultDevelopmentFactor)
          : 1,
      refusals: lower('refusals', defaultRefusals),
    );
  }

  /// Whether first uses of development secrets alert on a development
  /// profile too.
  final bool firstUseDevelopment;

  /// Distinct secrets in [window] above which a program alerts.
  final int volumeLimit;

  /// The multiple of the hourly median above which an hour alerts.
  final int volumeFactor;

  /// The hourly limit's floor.
  final int volumeFloor;

  /// The development secrets' factor on a development profile.
  final int developmentFactor;

  /// Refusals in [window] that alert.
  final int refusals;
}

/// A program as the audit measured it (protocol.md 7.1): its executable
/// and hash, or its interpreter and script with the script's hash; the
/// command `tsm run` started; the browser extension a browser host served.
final class TomSecretsAuditProgram {
  /// A program by its identity [key] and what is shown ([label]).
  const TomSecretsAuditProgram(this.key, this.label);

  /// The program of a record's `identity`.
  factory TomSecretsAuditProgram.of(Map<String, Object?> identity) {
    String? text(String name) =>
        identity[name] is String ? identity[name]! as String : null;
    final exe = text('exe') ?? '?';
    final script = text('script');
    final command = text('command');
    final extension = text('browserExtension');
    var label = script == null ? exe : '${text('interpreter') ?? exe} $script';
    if (command != null) label = '$label (runs $command)';
    if (extension != null) label = '$label (extension $extension)';
    return TomSecretsAuditProgram(
      jsonEncode([
        exe,
        text('exeHash'),
        text('interpreter'),
        script,
        text('scriptHash'),
        command,
        extension,
      ]),
      label,
    );
  }

  /// What tells two programs apart: path and hash.
  final String key;

  /// The program as a person reads it.
  final String label;
}

/// One audit record behind an alert.
final class TomSecretsUsageAlertItem {
  /// The record [seq] at [time] by [program], about [ref] (a first use or a
  /// volume) under [grantId], ending in [outcome].
  const TomSecretsUsageAlertItem({
    required this.seq,
    required this.time,
    required this.program,
    required this.outcome,
    this.ref,
    this.grantId,
    this.carried,
  });

  /// **[D]** The update that brought this build onto its grant (protocol.md
  /// 6.31, 7.3): `release <id>` (a release statement), `prepared` (the next
  /// version approved ahead), or null.
  final String? carried;

  /// The record's place in its host's chain.
  final int seq;

  /// When.
  final DateTime time;

  /// The program's label.
  final String program;

  /// The record's outcome.
  final String outcome;

  /// The secret, where one is meant.
  final String? ref;

  /// The grant that served it.
  final String? grantId;

  /// As JSON.
  Map<String, Object?> toJson() => {
    'seq': seq,
    'time': time.toUtc().toIso8601String(),
    'program': program,
    'outcome': outcome,
    'ref': ?ref,
    'grantId': ?grantId,
    'carried': ?carried,
  };
}

/// One alert. Its [id] (`<host>:<kind>:<seq>`) is the same every time the
/// host's records are read again, so what the user decided about it holds.
final class TomSecretsUsageAlert {
  /// An alert of [kind] about [host] at [time].
  const TomSecretsUsageAlert({
    required this.kind,
    required this.host,
    required this.time,
    required this.items,
    this.program,
    this.programKey,
    this.count = 0,
    this.threshold = 0,
    this.window,
    this.development = false,
    this.tenMinutes = 0,
    this.hour = 0,
    this.store = false,
  });

  /// What it is about.
  final TomSecretsUsageAlertKind kind;

  /// The host whose audit shows it.
  final String host;

  /// When it happened (the record that raised it; a first-use group's
  /// first record).
  final DateTime time;

  /// The audit records behind it, in `seq` order.
  final List<TomSecretsUsageAlertItem> items;

  /// The program a volume or refusal alert is about.
  final String? program;

  /// That program's identity key ([TomSecretsAuditProgram.key]).
  final String? programKey;

  /// The distinct secrets (volume) or refusals counted.
  final int count;

  /// The limit it went over (volume) or reached (refusals).
  final int threshold;

  /// The window counted.
  final Duration? window;

  /// Whether a volume alert counts development secrets on a development
  /// profile (the higher limits).
  final bool development;

  /// A volume alert's distinct secrets in 10 minutes and in the hour, as
  /// "Expected" raises the baseline to them.
  final int tenMinutes, hour;

  /// **[D]** Whether it is about a tsm server realm ([host] the realm,
  /// [program] the device): vaults rather than secrets.
  final bool store;

  /// The record that raised it.
  int get seq => items.first.seq;

  /// `<host>:<kind>:<seq>`.
  String get id => '$host:${kind.wireName}:$seq';

  /// The grants behind it.
  List<String> get grantIds => [
    ...{
      for (final i in items)
        if (i.grantId != null) i.grantId!,
    },
  ];

  /// The alert in one sentence; [grantLabel] names a grant (`store grant`),
  /// else its id is named.
  String message({String? Function(String grantId)? grantLabel}) {
    String grant(String? id) =>
        id == null ? 'no grant' : (grantLabel?.call(id) ?? 'grant $id');
    switch (kind) {
      case TomSecretsUsageAlertKind.firstUse:
        // A new build a release statement or a preparation brought onto
        // its grant is a first use too (6.31): said so.
        String update(TomSecretsUsageAlertItem i) => switch (i.carried) {
          null => '',
          'prepared' => ', a new build approved ahead',
          final c => ', a new build carried by $c',
        };
        if (items.length == 1) {
          final i = items.single;
          return '$host served `${i.ref}` to `${i.program}` for the first '
              'time (${grant(i.grantId)}${update(i)}).';
        }
        final shown = [
          for (final i in items.take(5))
            '`${i.ref}` to `${i.program}` (${grant(i.grantId)}${update(i)})',
        ];
        final more = items.length > 5 ? ', and ${items.length - 5} more' : '';
        return '$host served ${items.length} secrets to programs for the '
            'first time: ${shown.join(', ')}$more.';
      case TomSecretsUsageAlertKind.volume when store:
        return '$host served $count distinct vaults to device `$program` in '
            '${window?.inMinutes ?? 10} minutes (more than $threshold).';
      case TomSecretsUsageAlertKind.refusals when store:
        return '$host refused device `$program` $count times in '
            '${(window ?? TomSecretsAlertRules.window).inMinutes} minutes.';
      case TomSecretsUsageAlertKind.revokedDevice:
        final i = items.first;
        return '$host refused the revoked device `$program` '
            '(${i.outcome}${i.ref == null ? '' : ', `${i.ref}`'}).';
      case TomSecretsUsageAlertKind.newVault:
        final vaults = {for (final i in items) '`${i.ref}` to `${i.program}`'};
        return '$host served ${vaults.length == 1 ? 'a vault' : '${vaults.length} vaults'} '
            'to a device for the first time: ${vaults.take(5).join(', ')}'
            '${vaults.length > 5 ? ', and ${vaults.length - 5} more' : ''}.';
      case TomSecretsUsageAlertKind.volume:
        final minutes = window?.inMinutes ?? 10;
        final span = minutes >= 60 ? 'an hour' : '$minutes minutes';
        final dev = development ? ' development' : '';
        return '$host served $count distinct$dev secrets to `$program` in '
            '$span (more than $threshold).';
      case TomSecretsUsageAlertKind.refusals:
        return '$host refused `$program` $count times in '
            '${(window ?? TomSecretsAlertRules.window).inMinutes} minutes.';
    }
  }

  /// As JSON (`tsm alerts --json`).
  Map<String, Object?> toJson() => {
    'id': id,
    'kind': kind.wireName,
    'host': host,
    'time': time.toUtc().toIso8601String(),
    'program': ?program,
    if (kind != TomSecretsUsageAlertKind.firstUse) ...{
      'count': count,
      'threshold': threshold,
      'windowSeconds': ?window?.inSeconds,
    },
    if (development) 'development': true,
    if (store) 'store': true,
    'grants': grantIds,
    'items': [for (final i in items) i.toJson()],
  };
}

/// A served or refused record of a program, kept for its windows.
typedef _Use = ({DateTime time, int seq, String ref, String? grantId});

/// One crossing of a rule's base limits: what it raised, its peak, and
/// what "Expected" raised the limits to. A crossing raises one alert; the
/// next comes after the counts fell back under the limits.
final class _Episode {
  bool over = false;
  String? alertId;
  List<int> peak = const [];
  List<int>? raised;
  DateTime? until;

  /// Whether "Expected" was said of this crossing: the raised limits follow
  /// its counts while it lasts, so one decision covers the whole burst.
  bool following = false;

  /// Takes [counts] and whether they cross the base limits.
  void take(List<int> counts, {required bool overBase}) {
    if (overBase && !over) {
      peak = counts;
      alertId = null;
      following = false;
    } else if (overBase) {
      peak = [
        for (var i = 0; i < counts.length; i++) math.max(peak[i], counts[i]),
      ];
    }
    over = overBase;
    if (!overBase) following = false;
    if (following) {
      raised = [
        for (var i = 0; i < counts.length; i++) math.max(raised![i], counts[i]),
      ];
    }
  }

  /// The limits at [time]: [base], raised by "Expected" until its end.
  List<int> limits(List<int> base, DateTime time) {
    final r = raised;
    if (r == null || !time.isBefore(until!)) return base;
    return [for (var i = 0; i < base.length; i++) math.max(base[i], r[i])];
  }

  /// "Expected" of the alert [id], which counted [counts], until [end]:
  /// the limits rise to them, or to the peak of the crossing it raised.
  void expect(String id, List<int> counts, DateTime end) {
    final current = id == alertId;
    // A raise still in force when this alert came is kept.
    final before =
        until != null &&
            until!.isAfter(end.subtract(TomSecretsAlertRules.baselineDays))
        ? raised
        : null;
    raised = [
      for (var i = 0; i < counts.length; i++)
        [
          counts[i],
          if (current) peak[i],
          if (before != null) before[i],
        ].reduce(math.max),
    ];
    if (until == null || end.isAfter(until!)) until = end;
    following = current && over;
  }
}

/// One window's distinct secrets: the records in it and how often each
/// secret appears.
final class _Window {
  _Window(this.length);

  final Duration length;
  final List<_Use> uses = [];
  final Map<String, int> counts = {};

  int get distinct => counts.length;

  void add(_Use use) {
    uses.add(use);
    counts.update(use.ref, (n) => n + 1, ifAbsent: () => 1);
    _expire(use.time);
  }

  void _expire(DateTime now) {
    final start = now.subtract(length);
    var drop = 0;
    while (drop < uses.length && !uses[drop].time.isAfter(start)) {
      final ref = uses[drop].ref;
      final left = counts[ref]! - 1;
      if (left == 0) {
        counts.remove(ref);
      } else {
        counts[ref] = left;
      }
      drop++;
    }
    if (drop > 0) uses.removeRange(0, drop);
  }
}

/// A program's counters for one class of secrets (production rules, or
/// development secrets on a development profile).
final class _Counters {
  final _Window tenMinutes = _Window(TomSecretsAlertRules.window);
  final _Window hour = _Window(TomSecretsAlertRules.hour);

  /// Distinct secrets per clock hour (hours since the epoch, UTC).
  final Map<int, Set<String>> hours = {};
  final _Episode episode = _Episode();

  void add(_Use use) {
    tenMinutes.add(use);
    hour.add(use);
    final h = _hourOf(use.time);
    (hours[h] ??= <String>{}).add(use.ref);
    hours.removeWhere(
      (k, _) => k < h - TomSecretsAlertRules.baselineDays.inHours,
    );
  }

  /// The median of the distinct secrets per hour over the 7 days before
  /// [time]'s hour, the hours the program was served in only.
  double medianBefore(DateTime time) {
    final h = _hourOf(time);
    final sizes = [
      for (final MapEntry(:key, :value) in hours.entries)
        if (key < h && key >= h - TomSecretsAlertRules.baselineDays.inHours)
          value.length,
    ]..sort();
    if (sizes.isEmpty) return 0;
    final mid = sizes.length ~/ 2;
    return sizes.length.isOdd
        ? sizes[mid].toDouble()
        : (sizes[mid - 1] + sizes[mid]) / 2;
  }

  static int _hourOf(DateTime t) =>
      t.toUtc().millisecondsSinceEpoch ~/ Duration.millisecondsPerHour;
}

final class _Program {
  _Program(this.program);

  final TomSecretsAuditProgram program;
  final _Counters production = _Counters();
  final _Counters development = _Counters();
  final _Window refused = _Window(TomSecretsAlertRules.window);
  final _Episode refusals = _Episode();
}

final class _FirstUseGroup {
  _FirstUseGroup(this.start);

  final DateTime start;
  final List<TomSecretsUsageAlertItem> items = [];
}

final class _Host {
  int seq = 0;

  /// **[D]** Grants a release statement or a preparation carried to a new
  /// build, by grant id: what carried it.
  final Map<String, String> carried = {};
  final Set<String> seen = {};
  final Map<String, _Program> programs = {};
  _FirstUseGroup? group;
}

/// The analysis over the hosts' audit records (protocol.md 7.8). Feed each
/// host's records in `seq` order with [add]; [flush] closes the first-use
/// groups whose minute has passed. Both answer the alerts raised. A record
/// added with `baseline: true` (one from before this device watched the
/// host) is learnt from but raises nothing.
final class TomSecretsUsageAnalyzer {
  /// An analyzer under [rules]. [profiles] maps a host to its verified
  /// security profile (`pair.list`'s `profile`; a host not named is
  /// `production`); [developmentStores] are the development vaults this
  /// approver knows (`settings.get`'s `development`): a secret counts as a
  /// development secret only when its reference names one of them.
  /// [decisions] are the user's (an "Expected" one raises the baseline when
  /// its alert is raised again).
  TomSecretsUsageAnalyzer({
    this.rules = const TomSecretsAlertRules(),
    Map<String, String> profiles = const {},
    Set<String> developmentStores = const {},
    Map<String, TomSecretsAlertDecision> decisions = const {},
  }) : profiles = Map.of(profiles),
       developmentStores = Set.of(developmentStores),
       _decisions = Map.of(decisions);

  /// The thresholds; changed by the next record.
  TomSecretsAlertRules rules;

  /// The hosts' profiles.
  final Map<String, String> profiles;

  /// The development vaults known.
  final Set<String> developmentStores;

  final Map<String, TomSecretsAlertDecision> _decisions;
  final Map<String, _Host> _hosts = {};

  /// The highest `seq` taken of [host], 0 before the first.
  int seqOf(String host) => _hosts[host]?.seq ?? 0;

  /// **[D]** The members that replaced another (protocol.md 6.28, members
  /// as cattle): new member to the one it replaced.
  final Map<String, String> _replaces = {};

  /// **[D]** [host] replaced the server group member [from] (`audit.hosts`'
  /// `replaces`): it takes [from]'s first uses as its own, so a program the
  /// group's grants served on the old member raises no first-use alert on
  /// the new one, and its enrollment's alert names [from]. Call it before
  /// [host]'s first record.
  void inherit(String host, String from) {
    if (host == from) return;
    final h = _hosts.putIfAbsent(host, _Host.new);
    final old = _hosts[from];
    if (old != null) {
      // Its first-use keys hold no host: the program, the secret and the
      // grant, which the group's grants share across its members.
      h.seen.addAll(old.seen);
    }
    _replaces[host] = from;
  }

  bool _developmentProfile(String host) =>
      const {'dev-server', 'dev-workstation'}.contains(profiles[host]);

  /// Whether [ref] is a development secret of [host] under the relaxed
  /// rules: in a development vault, on a host of a development profile. A
  /// key reference names no vault, so it keeps the production rules.
  bool _relaxed(String host, String ref) {
    if (!_developmentProfile(host)) return false;
    final TomSecretReference parsed;
    try {
      parsed = TomSecretReference.parse(ref);
    } on Object {
      return false;
    }
    final store = switch (parsed.target) {
      TomSecretPathTarget(:final store) => store,
      TomSecretUuidTarget(:final store) => store,
      _ => null,
    };
    return store != null && developmentStores.contains(store);
  }

  static bool _isSecret(String ref) {
    try {
      TomSecretReference.parse(ref);
      return true;
    } on Object {
      return false;
    }
  }

  /// Takes [host]'s record [seq] (`audit.host.query`'s form); a `seq` at or
  /// below one taken is skipped. Answers the alerts it raised.
  List<TomSecretsUsageAlert> add(
    String host,
    int seq,
    Map<String, Object?> record, {
    bool baseline = false,
  }) {
    final h = _hosts.putIfAbsent(host, _Host.new);
    if (seq <= h.seq) return const [];
    h.seq = seq;
    final out = <TomSecretsUsageAlert>[];
    final time = DateTime.tryParse(record['time'] as String? ?? '')?.toUtc();
    final identity = record['identity'];
    final outcome = record['outcome'];
    if (time == null || identity is! Map || outcome is! String) return out;
    // A first-use group whose minute has passed closes before this record.
    out.addAll(_closeGroup(host, h, time));
    final program = TomSecretsAuditProgram.of(identity.cast());
    final p = h.programs.putIfAbsent(program.key, () => _Program(program));
    final refs = [
      for (final r in (record['refs'] as List? ?? const []))
        if (r is String && _isSecret(r)) r,
    ];
    final grantId = record['grantId'] as String?;
    if (outcome == 'allowed' && refs.isNotEmpty) {
      final byPerson = record['approver'] != null;
      final classes = <bool>{};
      for (final ref in refs) {
        final relaxed = _relaxed(host, ref);
        classes.add(relaxed);
        final use = (time: time, seq: seq, ref: ref, grantId: grantId);
        (relaxed ? p.development : p.production).add(use);
        final key = '${program.key}\u0000$ref\u0000${grantId ?? ''}';
        if (!h.seen.add(key) || byPerson || baseline) continue;
        if (relaxed && !rules.firstUseDevelopment) continue;
        (h.group ??= _FirstUseGroup(time)).items.add(
          TomSecretsUsageAlertItem(
            seq: seq,
            time: time,
            program: program.label,
            outcome: outcome,
            ref: ref,
            grantId: grantId,
            carried: grantId == null ? null : h.carried[grantId],
          ),
        );
      }
      for (final relaxed in classes) {
        final alert = _volume(host, p, relaxed, time);
        if (alert != null && !baseline) out.add(_taken(alert));
      }
    } else if ((outcome == 'release' || outcome == 'next_version') &&
        grantId != null) {
      // [D] A new build brought onto its grant (protocol.md 6.31, 7.3): the
      // first uses under the new build say so.
      final release = [
        for (final r in (record['refs'] as List? ?? const []))
          if (r is String && r.startsWith('release: ')) r.substring(9),
      ].firstOrNull;
      h.carried[grantId] = release == null ? 'prepared' : 'release $release';
    } else if (outcome == 'enrolled:policy' && !baseline) {
      // [D] A machine that joined a group by an enrollment policy, without
      // a person (protocol.md 6.27): its first use of the realm, alerted on
      // every approver that holds its audit.
      final named = [
        for (final r in (record['refs'] as List? ?? const []))
          if (r is String) r,
        // A member as cattle: whom it replaced (protocol.md 6.28).
        if (_replaces[host] case final from?) 'replaces: $from',
      ];
      (h.group ??= _FirstUseGroup(time)).items.add(
        TomSecretsUsageAlertItem(
          seq: seq,
          time: time,
          program: program.label,
          outcome: outcome,
          ref: named.isEmpty ? null : named.join(' '),
        ),
      );
    } else if (outcome.startsWith('denied')) {
      p.refused.add((time: time, seq: seq, ref: outcome, grantId: grantId));
      final alert = _refusals(host, p, time);
      if (alert != null && !baseline) out.add(_taken(alert));
    }
    return out;
  }

  /// Closes every first-use group whose minute has passed at [now].
  List<TomSecretsUsageAlert> flush(DateTime now) => [
    for (final MapEntry(:key, :value) in _hosts.entries)
      ..._closeGroup(key, value, now.toUtc()),
  ];

  List<TomSecretsUsageAlert> _closeGroup(String host, _Host h, DateTime now) {
    final group = h.group;
    if (group == null ||
        now.difference(group.start) < TomSecretsAlertRules.grouping) {
      return const [];
    }
    h.group = null;
    if (group.items.isEmpty) return const [];
    return [
      _taken(
        TomSecretsUsageAlert(
          kind: TomSecretsUsageAlertKind.firstUse,
          host: host,
          time: group.start,
          items: List.unmodifiable(group.items),
        ),
      ),
    ];
  }

  TomSecretsUsageAlert? _volume(
    String host,
    _Program p,
    bool relaxed,
    DateTime time,
  ) {
    final c = relaxed ? p.development : p.production;
    final factor = relaxed ? rules.developmentFactor : 1;
    final base = [
      rules.volumeLimit * factor,
      math.max(
        rules.volumeFloor * factor,
        (rules.volumeFactor * factor * c.medianBefore(time)).floor(),
      ),
    ];
    final counts = [c.tenMinutes.distinct, c.hour.distinct];
    final e = c.episode;
    e.take(counts, overBase: counts[0] > base[0] || counts[1] > base[1]);
    final limits = e.limits(base, time);
    final overTen = counts[0] > limits[0];
    if ((!overTen && counts[1] <= limits[1]) || e.alertId != null) {
      return null;
    }
    final window = overTen ? c.tenMinutes : c.hour;
    final alert = TomSecretsUsageAlert(
      kind: TomSecretsUsageAlertKind.volume,
      host: host,
      time: time,
      program: p.program.label,
      programKey: p.program.key,
      count: window.distinct,
      threshold: overTen ? limits[0] : limits[1],
      window: window.length,
      development: relaxed,
      tenMinutes: counts[0],
      hour: counts[1],
      items: _items(p.program, window.uses),
    );
    e.alertId = alert.id;
    return alert;
  }

  TomSecretsUsageAlert? _refusals(String host, _Program p, DateTime time) {
    // Alerted at `refusals` or more: over `refusals - 1`.
    final base = [rules.refusals - 1];
    final count = p.refused.uses.length;
    final e = p.refusals;
    e.take([count], overBase: count > base[0]);
    final limit = e.limits(base, time)[0];
    if (count <= limit || e.alertId != null) return null;
    final alert = TomSecretsUsageAlert(
      kind: TomSecretsUsageAlertKind.refusals,
      host: host,
      time: time,
      program: p.program.label,
      programKey: p.program.key,
      count: count,
      threshold: limit + 1,
      window: TomSecretsAlertRules.window,
      items: _items(p.program, p.refused.uses, refusal: true),
    );
    e.alertId = alert.id;
    return alert;
  }

  /// The records of [uses], one item per record and secret: the newest
  /// (the one that raised the alert) first, then the others in `seq` order.
  List<TomSecretsUsageAlertItem> _items(
    TomSecretsAuditProgram program,
    Iterable<_Use> uses, {
    bool refusal = false,
  }) {
    final items = [
      for (final u in uses)
        TomSecretsUsageAlertItem(
          seq: u.seq,
          time: u.time,
          program: program.label,
          // A refusal keeps its outcome where a use keeps its secret.
          outcome: refusal ? u.ref : 'allowed',
          ref: refusal ? null : u.ref,
          grantId: u.grantId,
        ),
    ]..sort((a, b) => a.seq.compareTo(b.seq));
    // The alert's seq is the record that raised it: the newest one.
    final newest = items.removeLast();
    return List.unmodifiable([newest, ...items]);
  }

  /// [alert] with an "Expected" decision taken into account.
  TomSecretsUsageAlert _taken(TomSecretsUsageAlert alert) {
    if (_decisions[alert.id] == TomSecretsAlertDecision.expected) {
      _raise(alert);
    }
    return alert;
  }

  /// Takes the user's [decision] about [alert]: "Expected" raises the
  /// program's baseline to what it did, for 7 days from the alert (a first
  /// use is never alerted twice anyway).
  void decide(TomSecretsUsageAlert alert, TomSecretsAlertDecision decision) {
    _decisions[alert.id] = decision;
    if (decision == TomSecretsAlertDecision.expected) _raise(alert);
  }

  void _raise(TomSecretsUsageAlert alert) {
    final key = alert.programKey;
    if (key == null) return;
    final p = _hosts[alert.host]?.programs[key];
    if (p == null) return;
    final until = alert.time.add(TomSecretsAlertRules.baselineDays);
    switch (alert.kind) {
      case TomSecretsUsageAlertKind.volume:
        final c = alert.development ? p.development : p.production;
        c.episode.expect(alert.id, [alert.tenMinutes, alert.hour], until);
      case TomSecretsUsageAlertKind.refusals:
        p.refusals.expect(alert.id, [alert.count], until);
      case TomSecretsUsageAlertKind.firstUse ||
          TomSecretsUsageAlertKind.revokedDevice ||
          TomSecretsUsageAlertKind.newVault:
        break;
    }
  }
}

/// **[D]** The unusual use of a tsm server realm's vaults, from the
/// realm's audit (protocol.md 6.17) in `seq` order: revoked devices that
/// try again, vaults a device never fetched before, fetch volume and
/// refusal bursts. A record taken as [add]'s `baseline` (from before the
/// watch began) teaches what devices were listed and fetched, and raises
/// nothing.
final class TomSecretsStoreUsageAnalyzer {
  /// The analyzer, with the [rules]' volume limit and refusals.
  TomSecretsStoreUsageAnalyzer({
    this.rules = const TomSecretsAlertRules(),
    Map<String, TomSecretsAlertDecision> decisions = const {},
  }) : _decisions = Map.of(decisions);

  /// The thresholds.
  TomSecretsAlertRules rules;

  final Map<String, TomSecretsAlertDecision> _decisions;
  final Map<String, _Realm> _realms = {};

  /// The highest `seq` taken of [realm], 0 before the first.
  int seqOf(String realm) => _realms[realm]?.seq ?? 0;

  /// Takes the record [record] of [realm]; one at or below a `seq` taken is
  /// skipped. Answers the alerts it raised.
  List<TomSecretsUsageAlert> add(
    String realm,
    Map<String, Object?> record, {
    bool baseline = false,
  }) {
    final r = _realms.putIfAbsent(realm, _Realm.new);
    final seq = record['seq'];
    if (seq is! int || seq <= r.seq) return const [];
    r.seq = seq;
    final time =
        DateTime.tryParse(record['at'] as String? ?? '')?.toUtc() ??
        DateTime.now().toUtc();
    final event = record['event'];
    final device = record['device'] is String
        ? '${record['device']}/${record['keyId']}'
        : null;
    final out = <TomSecretsUsageAlert>[];
    out.addAll(_closeGroup(realm, r, time));
    switch (event) {
      case 'devices_set' || 'admins_set':
        for (final d in (record['removed'] as List? ?? const [])) {
          r.removed.add('$d'.split('/').first);
        }
        for (final d in (record['added'] as List? ?? const [])) {
          r.removed.remove('$d'.split('/').first);
        }
      case 'head' || 'fetched' || 'written':
        if (device == null) break;
        r.listed.add(record['device']! as String);
        r.removed.remove(record['device']);
        if (event != 'fetched') break;
        final vault = '${record['vault']}';
        final seen = r.fetched.putIfAbsent(device, () => {});
        final item = TomSecretsUsageAlertItem(
          seq: seq,
          time: time,
          program: device,
          outcome: 'fetched',
          ref: vault,
        );
        if (seen.add(vault) && !baseline) {
          (r.group ??= []).add(item);
          r.groupStart ??= time;
        }
        if (baseline) break;
        final w = r.fetches.putIfAbsent(device, () => []);
        w.add((time: time, vault: vault, item: item));
        w.removeWhere(
          (x) => time.difference(x.time) > TomSecretsAlertRules.window,
        );
        final distinct = {for (final x in w) x.vault}.length;
        if (distinct > rules.volumeLimit) {
          if (!r.overVolume.contains(device)) {
            r.overVolume.add(device);
            out.add(
              _raise(
                TomSecretsUsageAlert(
                  kind: TomSecretsUsageAlertKind.volume,
                  host: realm,
                  time: time,
                  items: [for (final x in w) x.item],
                  program: device,
                  count: distinct,
                  threshold: rules.volumeLimit,
                  window: TomSecretsAlertRules.window,
                  tenMinutes: distinct,
                  store: true,
                ),
              ),
            );
          }
        } else {
          r.overVolume.remove(device);
        }
      case 'refused':
        if (device == null || baseline) break;
        final name = record['device']! as String;
        final item = TomSecretsUsageAlertItem(
          seq: seq,
          time: time,
          program: device,
          outcome: '${record['op'] ?? 'refused'}: ${record['reason']}',
          ref: record['vault'] as String?,
        );
        if (record['reason'] == 'not_listed' &&
            (r.removed.contains(name) || r.listed.contains(name))) {
          final last = r.revokedTold[device];
          if (last == null ||
              time.difference(last) > TomSecretsAlertRules.window) {
            r.revokedTold[device] = time;
            out.add(
              _raise(
                TomSecretsUsageAlert(
                  kind: TomSecretsUsageAlertKind.revokedDevice,
                  host: realm,
                  time: time,
                  items: [item],
                  program: device,
                  store: true,
                ),
              ),
            );
          }
        }
        final w = r.refusals.putIfAbsent(device, () => []);
        w.add(item);
        w.removeWhere(
          (x) => time.difference(x.time) > TomSecretsAlertRules.window,
        );
        if (w.length >= rules.refusals && !r.refusing.contains(device)) {
          r.refusing.add(device);
          out.add(
            _raise(
              TomSecretsUsageAlert(
                kind: TomSecretsUsageAlertKind.refusals,
                host: realm,
                time: time,
                items: List.of(w),
                program: device,
                count: w.length,
                threshold: rules.refusals,
                window: TomSecretsAlertRules.window,
                store: true,
              ),
            ),
          );
        } else if (w.length < rules.refusals) {
          r.refusing.remove(device);
        }
    }
    return out;
  }

  /// Closes the new-vault groups older than a minute at [now].
  List<TomSecretsUsageAlert> flush(DateTime now) => [
    for (final e in _realms.entries) ..._closeGroup(e.key, e.value, now),
  ];

  List<TomSecretsUsageAlert> _closeGroup(String realm, _Realm r, DateTime now) {
    final start = r.groupStart;
    final group = r.group;
    if (start == null || group == null) return const [];
    if (now.difference(start) < TomSecretsAlertRules.grouping) return const [];
    r
      ..group = null
      ..groupStart = null;
    return [
      _raise(
        TomSecretsUsageAlert(
          kind: TomSecretsUsageAlertKind.newVault,
          host: realm,
          time: start,
          items: group,
          program: group.first.program,
          store: true,
        ),
      ),
    ];
  }

  TomSecretsUsageAlert _raise(TomSecretsUsageAlert alert) => alert;

  /// Records the user's [decision] about [alert].
  void decide(TomSecretsUsageAlert alert, TomSecretsAlertDecision decision) =>
      _decisions[alert.id] = decision;
}

/// What the store analyzer keeps of one realm.
final class _Realm {
  int seq = 0;
  final Set<String> listed = {};
  final Set<String> removed = {};
  final Map<String, Set<String>> fetched = {};
  final Map<
    String,
    List<({DateTime time, String vault, TomSecretsUsageAlertItem item})>
  >
  fetches = {};
  final Map<String, List<TomSecretsUsageAlertItem>> refusals = {};
  final Set<String> overVolume = {};
  final Set<String> refusing = {};
  final Map<String, DateTime> revokedTold = {};
  List<TomSecretsUsageAlertItem>? group;
  DateTime? groupStart;
}

/// What an approver keeps about the alerts, in `alerts.json` beside the pin
/// file (the app and `tsm` share it): per host the `seq` it began to watch
/// at (the records before are learnt from, never alerted), the alerts told,
/// and the user's decisions. It names hosts, alert ids and times, never a
/// program or a secret.
final class TomSecretsAlertState {
  /// The state in [file].
  TomSecretsAlertState(this.file);

  /// The state file of this user ([tomSecretsAlertStateFile]).
  factory TomSecretsAlertState.forUser({Map<String, String>? environment}) =>
      TomSecretsAlertState(
        File(tomSecretsAlertStateFile(environment: environment)),
      );

  /// Where it is kept.
  final File file;

  /// Per host, the `seq` watching began after.
  final Map<String, int> since = {};

  /// The alerts told (by id), with when.
  final Map<String, DateTime> told = {};

  /// The user's decisions by alert id.
  final Map<String, ({TomSecretsAlertDecision decision, DateTime at})>
  decisions = {};

  /// Reads the file; a missing or unreadable one is an empty state.
  void load() {
    since.clear();
    told.clear();
    decisions.clear();
    if (!file.existsSync()) return;
    Object? json;
    try {
      json = jsonDecode(file.readAsStringSync());
    } on FormatException {
      return;
    }
    if (json is! Map) return;
    for (final MapEntry(:key, :value)
        in (json['since'] as Map? ?? const {}).entries) {
      if (key is String && value is int) since[key] = value;
    }
    for (final MapEntry(:key, :value)
        in (json['told'] as Map? ?? const {}).entries) {
      final at = value is String ? DateTime.tryParse(value) : null;
      if (key is String && at != null) told[key] = at;
    }
    for (final MapEntry(:key, :value)
        in (json['decisions'] as Map? ?? const {}).entries) {
      if (key is! String || value is! Map) continue;
      final decision = TomSecretsAlertDecision.of(value['decision'] as String?);
      final at = DateTime.tryParse(value['at'] as String? ?? '');
      if (decision != null && at != null) {
        decisions[key] = (decision: decision, at: at);
      }
    }
  }

  /// Writes the file (0600 in a 0700 folder), the told alerts older than
  /// 30 days left out.
  void save({DateTime? now}) {
    final cutoff = (now ?? DateTime.now()).toUtc().subtract(
      const Duration(days: 30),
    );
    told.removeWhere((_, at) => at.isBefore(cutoff));
    final dir = file.parent;
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
      if (!Platform.isWindows) Process.runSync('chmod', ['700', dir.path]);
    }
    final temp = File('${file.path}.tmp');
    temp.writeAsStringSync(
      '${const JsonEncoder.withIndent('  ').convert({
        'version': 1,
        'since': since,
        'told': {for (final MapEntry(:key, :value) in told.entries) key: value.toUtc().toIso8601String()},
        'decisions': {
          for (final MapEntry(:key, :value) in decisions.entries) key: {'decision': value.decision.wireName, 'at': value.at.toUtc().toIso8601String()},
        },
      })}\n',
    );
    if (!Platform.isWindows) Process.runSync('chmod', ['600', temp.path]);
    temp.renameSync(file.path);
  }
}

/// Where the alert state is: `alerts.json` beside the pin file
/// ([tomSecretsPinFile]).
String tomSecretsAlertStateFile({
  Map<String, String>? environment,
  String? operatingSystem,
}) {
  final pins = tomSecretsPinFile(
    environment: environment,
    operatingSystem: operatingSystem,
  );
  return '${pins.substring(0, pins.length - 'services'.length)}alerts.json';
}

/// Sends an admin request (`TomSecretsAdminClient.request`, the app's
/// connection).
typedef TomSecretsAdminRequest =
    Future<Map<String, Object?>> Function(
      String op, [
      Map<String, Object?> args,
    ]);

/// The alerts of this approver's hosts, read through the admin endpoint
/// and kept current by [poll] (the app's Clients › Alerts, `tsm alerts
/// --watch`).
final class TomSecretsUsageWatch {
  /// A watch sending its requests with [request], keeping its state in
  /// [state].
  TomSecretsUsageWatch(
    this._request, {
    required this.state,
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  final TomSecretsAdminRequest _request;
  final DateTime Function() _now;

  /// The decisions and what was told.
  final TomSecretsAlertState state;

  TomSecretsUsageAnalyzer? _analyzer;
  final Map<String, DateTime> _lastTime = {};
  final List<TomSecretsUsageAlert> _alerts = [];

  /// Every alert raised since watching began, newest first.
  List<TomSecretsUsageAlert> get alerts => List.unmodifiable(_alerts.reversed);

  /// The user's decision about [alert], or null.
  TomSecretsAlertDecision? decisionOf(TomSecretsUsageAlert alert) =>
      state.decisions[alert.id]?.decision;

  /// The alerts no decision was taken about, newest first.
  List<TomSecretsUsageAlert> get open => [
    for (final a in alerts)
      if (decisionOf(a) == null) a,
  ];

  /// Reads the records new since the last call (every record the first
  /// time), the rules, profiles and development vaults again, and answers
  /// the alerts not told before, which it marks told.
  Future<List<TomSecretsUsageAlert>> poll() async {
    final now = _now().toUtc();
    final settings = await _request('settings.get');
    final device = (settings['device'] as Map? ?? const {})
        .cast<String, Object?>();
    final profiles = <String, String>{};
    for (final d
        in ((await _request('pair.list'))['devices'] as List? ?? const [])
            .cast<Map>()) {
      final profile = d['profile'];
      if (profile is! String) continue;
      for (final name in [d['host'], d['device']]) {
        if (name is String) profiles[name] = profile;
      }
    }
    final development = {
      for (final s in (settings['development'] as List? ?? const []))
        if (s is String) s,
    };
    var analyzer = _analyzer;
    if (analyzer == null) {
      state.load();
      analyzer = _analyzer = TomSecretsUsageAnalyzer(
        decisions: {
          for (final MapEntry(:key, :value) in state.decisions.entries)
            key: value.decision,
        },
      );
    }
    analyzer.rules = TomSecretsAlertRules.fromSettings(device);
    analyzer.profiles
      ..clear()
      ..addAll(profiles);
    analyzer.developmentStores
      ..clear()
      ..addAll(development);
    final raised = <TomSecretsUsageAlert>[];
    final hosts = ((await _request('audit.hosts'))['hosts'] as List? ?? [])
        .cast<Map>();
    // A member that replaced another (protocol.md 6.28) after the one it
    // replaced, whose first uses it takes.
    hosts.sort(
      (a, b) =>
          (a['replaces'] == null ? 0 : 1) - (b['replaces'] == null ? 0 : 1),
    );
    var stateChanged = false;
    for (final entry in hosts) {
      final host = entry['host'];
      if (host is! String) continue;
      if (entry['replaces'] case final String from
          when analyzer.seqOf(host) == 0) {
        analyzer.inherit(host, from);
      }
      final head = entry['seq'] is int ? entry['seq']! as int : 0;
      if (!state.since.containsKey(host)) {
        state.since[host] = head;
        stateChanged = true;
      }
      final since = state.since[host]!;
      final from =
          _lastTime[host]?.subtract(const Duration(minutes: 1)) ??
          DateTime.utc(1970);
      final answer = await _request('audit.host.query', {
        'host': host,
        'from': from.toIso8601String(),
        'to': now.add(const Duration(days: 1)).toIso8601String(),
      });
      final records =
          [
            for (final r
                in (answer['records'] as List? ?? const []).cast<Map>())
              r.cast<String, Object?>(),
          ]..sort(
            (a, b) => (a['seq'] as int? ?? 0).compareTo(b['seq'] as int? ?? 0),
          );
      for (final r in records) {
        final seq = r['seq'];
        if (seq is! int) continue;
        raised.addAll(analyzer.add(host, seq, r, baseline: seq <= since));
        final time = DateTime.tryParse(r['time'] as String? ?? '')?.toUtc();
        if (time != null &&
            (_lastTime[host] == null || time.isAfter(_lastTime[host]!))) {
          _lastTime[host] = time;
        }
      }
    }
    raised.addAll(analyzer.flush(now));
    raised.addAll(await _pollStores(now));
    _alerts.addAll(raised);
    // What is older than the told list keeps (30 days) is not told again
    // when the records are read anew after a restart.
    final recent = now.subtract(const Duration(days: 30));
    final tell = [
      for (final a in raised)
        if (!state.told.containsKey(a.id) &&
            decisionOf(a) == null &&
            a.time.isAfter(recent))
          a,
    ];
    for (final a in tell) {
      state.told[a.id] = now;
    }
    if (tell.isNotEmpty || stateChanged) state.save(now: now);
    return tell;
  }

  TomSecretsStoreUsageAnalyzer? _stores;
  final Map<String, int> _storeSeq = {};

  /// **[D]** The tsm server realms whose audit this client admin's device
  /// keeps (`audit.stores`, `audit.store.query`): their records since the
  /// last call through [TomSecretsStoreUsageAnalyzer].
  Future<List<TomSecretsUsageAlert>> _pollStores(DateTime now) async {
    final Map<String, Object?> listed;
    try {
      listed = await _request('audit.stores');
    } on Object {
      // A service before the realms' audit: nothing to read.
      return const [];
    }
    final stores = _stores ??= TomSecretsStoreUsageAnalyzer(
      decisions: {
        for (final MapEntry(:key, :value) in state.decisions.entries)
          key: value.decision,
      },
    );
    stores.rules = _analyzer?.rules ?? stores.rules;
    final raised = <TomSecretsUsageAlert>[];
    for (final entry in (listed['stores'] as List? ?? const []).cast<Map>()) {
      // The realm by its audit id, `<address>/<client>/<realm>`.
      final realm = entry['audit'];
      if (realm is! String) continue;
      final key = 'store:$realm';
      final head = entry['records'] is int ? entry['records']! as int : 0;
      if (!state.since.containsKey(key)) {
        state.since[key] = head;
        state.save(now: now);
      }
      final since = state.since[key]!;
      final answer = await _request('audit.store.query', {
        'audit': realm,
        'from': _storeSeq[realm] ?? 0,
      });
      for (final r in (answer['records'] as List? ?? const []).cast<Map>()) {
        final record = r.cast<String, Object?>();
        final seq = record['seq'];
        if (seq is! int) continue;
        raised.addAll(stores.add(realm, record, baseline: seq <= since));
        if (seq > (_storeSeq[realm] ?? 0)) _storeSeq[realm] = seq;
      }
    }
    raised.addAll(stores.flush(now));
    return raised;
  }

  /// Records the user's [decision] about [alert] (after its action, such
  /// as a revoked grant, succeeded).
  void decide(TomSecretsUsageAlert alert, TomSecretsAlertDecision decision) {
    if (alert.store) _stores?.decide(alert, decision);
    _analyzer?.decide(alert, decision);
    state.decisions[alert.id] = (decision: decision, at: _now().toUtc());
    state.save(now: _now());
  }
}
