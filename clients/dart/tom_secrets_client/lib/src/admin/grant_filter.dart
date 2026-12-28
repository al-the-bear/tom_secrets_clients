// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Grant maintenance (protocol.md 7.3): the grants of the allow list read as
/// `grants.list` answers them, and one filter model the manager app, `tsm`
/// and the service share to select them: by device (one or several, an
/// address range, a label), the kind of subject, the program, the secret or
/// store, the decision, the approver, age and use, and the pin.
library;

import 'dart:io' show InternetAddress, InternetAddressType;

/// What kind of client a grant names, read from its subject (and, for the
/// ssh-agent, its secret).
enum TomSecretsGrantKind {
  /// The service's own `tsm run` (`tsm-run`).
  tsmRun('tsm-run', 'tsm run'),

  /// **[D]** The service's own `tsm env` with an environment profile
  /// (`tsm-env`, protocol.md 5.9).
  tsmEnv('tsm-env', 'tsm env'),

  /// The service's own `tsm get` (`tsm-get`).
  tsmGet('tsm-get', 'tsm get'),

  /// A helper's call: git's or Docker's credential helper, the AWS and
  /// kubectl helpers (`exe-from-chain`).
  helper('helper', 'Helper'),

  /// The browser host for its extension (`exe-from-extension`).
  browser('browser', 'Browser'),

  /// A program by its executable (`exe`, `exe-from`).
  program('program', 'Program'),

  /// A script run by its interpreter (`script`).
  script('script', 'Script'),

  /// Everything below a folder (`folder`).
  folder('folder', 'Folder'),

  /// Every script of an interpreter (`interpreter`).
  interpreter('interpreter', 'Interpreter'),

  /// A program with its client token (`exe-token`).
  clientToken('client-token', 'Client token'),

  /// The ssh-agent's use of a key (an `ssh-key …` secret).
  sshAgent('ssh-agent', 'ssh-agent');

  const TomSecretsGrantKind(this.id, this.label);

  /// The id `tsm --kind` and the wire use.
  final String id;

  /// The name the app shows.
  final String label;

  /// The kind of [id], or null.
  static TomSecretsGrantKind? of(String id) =>
      values.where((k) => k.id == id.trim()).firstOrNull;
}

/// The kind of the grant with [subject] and [secret].
TomSecretsGrantKind tomSecretsGrantKindOf(String subject, String secret) {
  if (secret.startsWith('ssh-key')) return TomSecretsGrantKind.sshAgent;
  return switch (subject.split(' ').first) {
    'tsm-run' => TomSecretsGrantKind.tsmRun,
    'tsm-env' => TomSecretsGrantKind.tsmEnv,
    'tsm-get' => TomSecretsGrantKind.tsmGet,
    'exe-from-chain' => TomSecretsGrantKind.helper,
    'exe-from-extension' => TomSecretsGrantKind.browser,
    'script' => TomSecretsGrantKind.script,
    'folder' => TomSecretsGrantKind.folder,
    'interpreter' => TomSecretsGrantKind.interpreter,
    'exe-token' => TomSecretsGrantKind.clientToken,
    _ => TomSecretsGrantKind.program,
  };
}

/// The paths a grant's [subject] names: the program, its script or
/// interpreter, its folder, the command `tsm run` starts, the caller of
/// `tsm get`, the parent or launcher, the browser.
List<String> tomSecretsGrantPrograms(String subject) {
  final space = subject.indexOf(' ');
  if (space < 0) return const [];
  final kind = subject.substring(0, space);
  final rest = subject.substring(space + 1);
  List<String> chain(String text) => [
    for (final part in text.split(' => '))
      if (part.isNotEmpty && part != '-') part,
  ];
  switch (kind) {
    case 'script':
      final cut = rest.indexOf(' ');
      return cut < 0
          ? [rest]
          : [rest.substring(0, cut), rest.substring(cut + 1)];
    case 'folder':
      // `folder <path> [interpreter]`: the interpreter is a path too.
      final cut = rest.lastIndexOf(' /');
      return cut <= 0
          ? [rest]
          : [rest.substring(0, cut), rest.substring(cut + 1)];
    case 'exe-token':
      final cut = rest.lastIndexOf(' ');
      return [cut < 0 ? rest : rest.substring(0, cut)];
    case 'tsm-run':
      // `<tsm> => <folder> => <command> => <arguments>`: not the arguments.
      final parts = rest.split(' => ');
      return chain(parts.take(3).join(' => '));
    case 'tsm-env':
      // `<digest> <tsm> => <folder> => <command> => <arguments>`.
      final cut = rest.indexOf(' ');
      if (cut < 0) return const [];
      return chain(rest.substring(cut + 1).split(' => ').take(3).join(' => '));
    case 'exe-from-extension':
      // `<family>:<id> <browser> => <host>`.
      final cut = rest.indexOf(' ');
      return cut < 0 ? const [] : chain(rest.substring(cut + 1));
    default:
      return chain(rest);
  }
}

/// One grant of the allow list as `grants.list` answers it.
final class TomSecretsGrantInfo {
  /// The grant [json] (the signed object with `lastUsed`, `accepted` and,
  /// for the host's own pinned grants, `pinHolds`).
  TomSecretsGrantInfo(Map<String, Object?> json)
    : json = Map.unmodifiable(json);

  /// The grant as answered.
  final Map<String, Object?> json;

  String _text(String key) => json[key] as String? ?? '';

  DateTime? _time(String key) => switch (json[key]) {
    final String t => DateTime.tryParse(t)?.toUtc(),
    _ => null,
  };

  /// Its id.
  String get id => _text('id');

  /// The host it holds on.
  String get host => _text('host');

  /// Who it names.
  String get subject => _text('subject');

  /// What it covers: a reference, `store <name>`, `all`, or `ssh-key …`.
  String get secret => _text('secret');

  /// `allow`, `confirm` or `never`.
  String get decision => _text('decision');

  /// The device that approved it, or null.
  String? get approver => json['approver'] as String?;

  /// When it was made, or null.
  DateTime? get created => _time('created');

  /// When it ends, or null (made before grants ended).
  DateTime? get expires => _time('expires');

  /// When it was last used, or null (never).
  DateTime? get lastUsed => _time('lastUsed');

  /// Its pin as written (`hash`, `off`, `{relaxedUntil}`), or null.
  Object? get pin => json['pin'];

  /// Whether it is pinned.
  bool get pinned => pin != null && pin != 'off';

  /// The systemd unit it holds in (protocol.md 7.3), or null.
  String? get unit => json['unit'] as String?;

  /// For a pinned grant of the answering host: whether the program is still
  /// the one pinned; null where the host could not tell (another host's
  /// grant, a grant never used).
  bool? get pinHolds => json['pinHolds'] as bool?;

  /// Whether its signatures verify for the answering device.
  bool get accepted => json['accepted'] != false;

  /// The kind of client it names.
  TomSecretsGrantKind get kind => tomSecretsGrantKindOf(subject, secret);

  /// The paths its subject names.
  List<String> get programs => tomSecretsGrantPrograms(subject);

  /// The store its secret names (`store <name>`, a reference with a store,
  /// an ssh-agent target of one), or null (`all`, a reference without one).
  String? get store {
    var target = secret;
    if (target.startsWith('ssh-key')) target = target.split(' ').last;
    if (target.startsWith('store ')) return target.substring(6);
    if (target == 'all') return null;
    final slash = target.indexOf('/');
    return slash > 0 ? target.substring(0, slash) : null;
  }
}

/// What a grant filter knows of a device: its addresses and labels (its
/// record in the primary, `pair.list`).
final class TomSecretsGrantDevice {
  /// The device [host] with [addresses] and [labels].
  const TomSecretsGrantDevice(
    this.host, {
    this.addresses = const [],
    this.labels = const [],
  });

  /// The device of a `pair.list` record [json].
  factory TomSecretsGrantDevice.fromJson(Map<String, Object?> json) =>
      TomSecretsGrantDevice(
        json['device'] as String? ?? '',
        addresses: [
          for (final a in (json['addresses'] as List? ?? const [])) '$a',
        ],
        labels: [for (final l in (json['labels'] as List? ?? const [])) '$l'],
      );

  /// Its name (a grant's host).
  final String host;

  /// Its network addresses.
  final List<String> addresses;

  /// Its labels.
  final List<String> labels;
}

/// Whether [address] lies in the range [cidr] (`10.8.0.0/24`,
/// `fd00::/8`; a bare address is a range of one). Throws [FormatException]
/// for a range that does not read.
bool tomSecretsAddressInRange(String address, String cidr) {
  final slash = cidr.indexOf('/');
  final base = InternetAddress.tryParse(
    slash < 0 ? cidr.trim() : cidr.substring(0, slash).trim(),
  );
  if (base == null) throw FormatException('not an address range', cidr);
  final bits = base.rawAddress.length * 8;
  final prefix = slash < 0 ? bits : int.tryParse(cidr.substring(slash + 1));
  if (prefix == null || prefix < 0 || prefix > bits) {
    throw FormatException('not an address range', cidr);
  }
  final a = InternetAddress.tryParse(address.split('%').first);
  if (a == null || a.type != base.type) return false;
  final x = a.rawAddress;
  final y = base.rawAddress;
  for (var i = 0; i < prefix; i++) {
    final byte = i ~/ 8;
    final mask = 0x80 >> (i % 8);
    if ((x[byte] & mask) != (y[byte] & mask)) return false;
  }
  return true;
}

/// Whether [cidr] reads as an address range.
bool tomSecretsIsAddressRange(String cidr) {
  try {
    tomSecretsAddressInRange(
      InternetAddress.tryParse(cidr.split('/').first.trim())?.type ==
              InternetAddressType.IPv6
          ? '::'
          : '0.0.0.0',
      cidr,
    );
    return true;
  } on FormatException {
    return false;
  }
}

/// A selection of grants: every criterion given must hold (one of several
/// values of a criterion is enough). The same in the app, in `tsm` and on
/// the wire (`grants.list {filter}`).
final class TomSecretsGrantFilter {
  /// A filter of the criteria given.
  const TomSecretsGrantFilter({
    this.hosts = const {},
    this.hostsIn = const [],
    this.labels = const {},
    this.kinds = const {},
    this.program,
    this.secret,
    this.store,
    this.decisions = const {},
    this.approver,
    this.createdBefore,
    this.unusedSince,
    this.neverUsed = false,
    this.expiringWithin,
    this.pinned,
    this.pinBroken = false,
    this.text,
  });

  /// The filter of [json] as [toJson] writes it. Throws [FormatException]
  /// for a criterion that does not read.
  factory TomSecretsGrantFilter.fromJson(Map<String, Object?> json) {
    List<String> strings(String key) {
      final v = json[key];
      if (v == null) return const [];
      if (v is! List || v.any((e) => e is! String)) {
        throw FormatException('$key is a list of strings');
      }
      return v.cast<String>();
    }

    String? string(String key) {
      final v = json[key];
      if (v == null) return null;
      if (v is! String) throw FormatException('$key is a string');
      return v;
    }

    DateTime? time(String key) {
      final v = string(key);
      if (v == null) return null;
      return DateTime.tryParse(v)?.toUtc() ??
          (throw FormatException('$key is a time', v));
    }

    final kinds = <TomSecretsGrantKind>{};
    for (final id in strings('kinds')) {
      kinds.add(
        TomSecretsGrantKind.of(id) ??
            (throw FormatException('not a grant kind', id)),
      );
    }
    final ranges = strings('hostsIn');
    for (final r in ranges) {
      if (!tomSecretsIsAddressRange(r)) {
        throw FormatException('not an address range', r);
      }
    }
    final decisions = strings('decisions');
    for (final d in decisions) {
      if (!const {'allow', 'confirm', 'never'}.contains(d)) {
        throw FormatException('not a decision', d);
      }
    }
    final within = json['expiringWithinDays'];
    if (within != null && (within is! int || within < 0)) {
      throw const FormatException('expiringWithinDays is a whole number');
    }
    final pinned = json['pinned'];
    if (pinned != null && pinned is! bool) {
      throw const FormatException('pinned is true or false');
    }
    return TomSecretsGrantFilter(
      hosts: strings('hosts').toSet(),
      hostsIn: ranges,
      labels: strings('labels').toSet(),
      kinds: kinds,
      program: string('program'),
      secret: string('secret'),
      store: string('store'),
      decisions: decisions.toSet(),
      approver: string('approver'),
      createdBefore: time('createdBefore'),
      unusedSince: time('unusedSince'),
      neverUsed: json['neverUsed'] == true,
      expiringWithin: within == null ? null : Duration(days: within as int),
      pinned: pinned as bool?,
      pinBroken: json['pinBroken'] == true,
      text: string('text'),
    );
  }

  /// The hosts (devices) the grants hold on; empty: every host.
  final Set<String> hosts;

  /// Address ranges (CIDR): the grants of the devices with an address in
  /// one of them.
  final List<String> hostsIn;

  /// Device labels: the grants of the devices with one of them.
  final Set<String> labels;

  /// The kinds of client.
  final Set<TomSecretsGrantKind> kinds;

  /// A path or path prefix: the grants whose subject names a program,
  /// script, folder, command, caller, parent or launcher under it.
  final String? program;

  /// The secret exactly as the grant names it: a canonical reference,
  /// `store <name>`, `all`.
  final String? secret;

  /// A store: the grants naming it (`store <name>`, its references); not
  /// the `all` grants.
  final String? store;

  /// `allow`, `confirm`, `never`.
  final Set<String> decisions;

  /// The device that approved the grant.
  final String? approver;

  /// Made before this time.
  final DateTime? createdBefore;

  /// Not used since this time (never used included).
  final DateTime? unusedSince;

  /// Never used.
  final bool neverUsed;

  /// Ending within this time from now.
  final Duration? expiringWithin;

  /// Pinned (true) or not (false); null: either.
  final bool? pinned;

  /// Pinned to a program that changed since (the host's own grants only).
  final bool pinBroken;

  /// A text anywhere in the grant's id, host, subject or secret.
  final String? text;

  /// Whether it selects every grant.
  bool get isEmpty => toJson().isEmpty;

  /// Whether it needs the devices' addresses or labels.
  bool get needsDevices => hostsIn.isNotEmpty || labels.isNotEmpty;

  /// Whether [grant] is selected, the devices' addresses and labels being
  /// [devices] (by host), at [now].
  bool matches(
    TomSecretsGrantInfo grant, {
    Map<String, TomSecretsGrantDevice> devices = const {},
    required DateTime now,
  }) {
    if (hosts.isNotEmpty && !hosts.contains(grant.host)) return false;
    final device = devices[grant.host];
    if (hostsIn.isNotEmpty &&
        !(device?.addresses.any(
              (a) => hostsIn.any((r) => tomSecretsAddressInRange(a, r)),
            ) ??
            false)) {
      return false;
    }
    if (labels.isNotEmpty && !(device?.labels.any(labels.contains) ?? false)) {
      return false;
    }
    if (kinds.isNotEmpty && !kinds.contains(grant.kind)) return false;
    final program = this.program;
    if (program != null && !grant.programs.any((p) => p.startsWith(program))) {
      return false;
    }
    if (secret != null && grant.secret != secret) return false;
    if (store != null && grant.store != store) return false;
    if (decisions.isNotEmpty && !decisions.contains(grant.decision)) {
      return false;
    }
    if (approver != null && grant.approver != approver) return false;
    final created = grant.created;
    if (createdBefore != null &&
        (created == null || !created.isBefore(createdBefore!))) {
      return false;
    }
    final used = grant.lastUsed;
    if (neverUsed && used != null) return false;
    if (unusedSince != null && used != null && !used.isBefore(unusedSince!)) {
      return false;
    }
    final expires = grant.expires;
    if (expiringWithin != null &&
        (expires == null || expires.isAfter(now.add(expiringWithin!)))) {
      return false;
    }
    if (pinned != null && grant.pinned != pinned) return false;
    if (pinBroken && grant.pinHolds != false) return false;
    final text = this.text?.toLowerCase();
    if (text != null &&
        text.isNotEmpty &&
        ![
          grant.id,
          grant.host,
          grant.subject,
          grant.secret,
        ].any((s) => s.toLowerCase().contains(text))) {
      return false;
    }
    return true;
  }

  /// The grants of [grants] it selects.
  List<TomSecretsGrantInfo> select(
    Iterable<TomSecretsGrantInfo> grants, {
    Map<String, TomSecretsGrantDevice> devices = const {},
    required DateTime now,
  }) => [
    for (final g in grants)
      if (matches(g, devices: devices, now: now)) g,
  ];

  /// The filter as the wire carries it (`grants.list {filter}`); the
  /// criteria not given are left out.
  Map<String, Object?> toJson() => {
    if (hosts.isNotEmpty) 'hosts': [...hosts]..sort(),
    if (hostsIn.isNotEmpty) 'hostsIn': hostsIn,
    if (labels.isNotEmpty) 'labels': [...labels]..sort(),
    if (kinds.isNotEmpty) 'kinds': [for (final k in kinds) k.id]..sort(),
    'program': ?program,
    'secret': ?secret,
    'store': ?store,
    if (decisions.isNotEmpty) 'decisions': [...decisions]..sort(),
    'approver': ?approver,
    if (createdBefore != null)
      'createdBefore': createdBefore!.toUtc().toIso8601String(),
    if (unusedSince != null)
      'unusedSince': unusedSince!.toUtc().toIso8601String(),
    if (neverUsed) 'neverUsed': true,
    if (expiringWithin != null) 'expiringWithinDays': expiringWithin!.inDays,
    'pinned': ?pinned,
    if (pinBroken) 'pinBroken': true,
    if (text != null && text!.isNotEmpty) 'text': text,
  };
}
