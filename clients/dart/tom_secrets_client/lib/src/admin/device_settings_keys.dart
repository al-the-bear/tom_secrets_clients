// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device settings as keys and values (protocol.md 6.3, `settings.get`
/// / `settings.set`): every setting a person may change, by its dotted key
/// (`serviceLock.idleSeconds`), with its type and range, so `tsm settings`
/// and the app read `key=value` the same way and refuse an unknown key or a
/// wrong value with the keys there are. The service checks the same ranges
/// again before it writes.
library;

import 'injection_variables.dart';

/// The kind of value a setting takes.
enum TomSecretsSettingType {
  /// A whole number in a range.
  integer,

  /// `true` or `false`.
  boolean,

  /// A text.
  text,

  /// One of a fixed set of words.
  choice,

  /// A comma-separated list of names (`servedStores`); empty: every store.
  list,
}

/// One device setting.
final class TomSecretsSettingKey {
  /// A setting [key] of [type], [min]..[max] for an integer, one of
  /// [choices] for a choice; [optional]: may be cleared (`key=`).
  const TomSecretsSettingKey(
    this.key,
    this.type,
    this.description, {
    this.min,
    this.max,
    this.choices = const [],
    this.choiceLabels = const {},
    this.optional = false,
    required this.label,
  });

  /// Its name for a person, in English (the app's labels; `tsm` takes the
  /// key).
  final String label;

  /// A person's word for each of [choices], in English; a choice without
  /// one is shown as written.
  final Map<String, String> choiceLabels;

  /// The person's word for the choice [value].
  String choiceLabel(String value) => choiceLabels[value] ?? value;

  /// The dotted key (`serviceLock.mode`).
  final String key;

  /// Its type.
  final TomSecretsSettingType type;

  /// What it does, in one line.
  final String description;

  /// The smallest and largest integer.
  final int? min, max;

  /// The words a choice takes.
  final List<String> choices;

  /// Whether `key=` clears it (back to its default).
  final bool optional;

  /// The values it takes, for the user: `60..604800`, `never|idle|osUnlock`.
  String get domain => switch (type) {
    TomSecretsSettingType.integer => '$min..$max',
    TomSecretsSettingType.boolean => 'true|false',
    TomSecretsSettingType.text => 'text',
    TomSecretsSettingType.choice => choices.join('|'),
    TomSecretsSettingType.list => 'names, comma-separated',
  };

  /// [text] as this setting's value; throws [FormatException] when it is
  /// not one (null clears an optional setting).
  Object? parse(String text) {
    final t = text.trim();
    if (t.isEmpty) {
      if (optional) return null;
      throw FormatException('$key needs a value ($domain)');
    }
    switch (type) {
      case TomSecretsSettingType.integer:
        final v = int.tryParse(t);
        if (v == null || v < min! || v > max!) {
          throw FormatException('$key is a whole number $min..$max, not "$t"');
        }
        return v;
      case TomSecretsSettingType.boolean:
        if (t == 'true') return true;
        if (t == 'false') return false;
        throw FormatException('$key is true or false, not "$t"');
      case TomSecretsSettingType.text:
        return t;
      case TomSecretsSettingType.choice:
        if (!choices.contains(t)) {
          throw FormatException('$key is one of $domain, not "$t"');
        }
        return t;
      case TomSecretsSettingType.list:
        final names = [
          for (final s in t.split(','))
            if (s.trim().isNotEmpty) s.trim(),
        ];
        if (key == 'allowedInjectionVariables') {
          final unknown = [
            for (final n in names)
              if (!tomSecretsIsInjectionVariable(n)) n,
          ];
          if (unknown.isNotEmpty) {
            throw FormatException(
              '${unknown.join(', ')} is no injection variable; they are '
              '${(tomSecretsInjectionVariables.toList()..sort()).join(', ')} '
              'and DYLD_*',
            );
          }
        }
        return names;
    }
  }
}

const _lockModes = ['never', 'idle', 'osUnlock'];
const _lockModeLabels = {
  'never': '(a) never',
  'idle': '(b) when idle',
  'osUnlock': '(c) idle or screen lock',
};
const _week = 7 * 24 * 3600;

/// The device settings a person may change (configuration.md, the device
/// settings), in the order they are shown. The quick unlock's switch is not
/// among them: it follows the PIN.
const List<TomSecretsSettingKey> tomSecretsSettingKeys = [
  TomSecretsSettingKey(
    'serviceLock.mode',
    TomSecretsSettingType.choice,
    'how the service locks itself',
    choices: _lockModes,
    choiceLabels: _lockModeLabels,
    label: 'Service lock',
  ),
  TomSecretsSettingKey(
    'serviceLock.idleSeconds',
    TomSecretsSettingType.integer,
    'idle time before the service locks',
    min: 60,
    max: _week,
    label: 'Service: idle seconds before it locks',
  ),
  TomSecretsSettingKey(
    'serviceLock.maxUnlockedSeconds',
    TomSecretsSettingType.integer,
    'longest the service stays unlocked, whatever the input',
    min: 60,
    max: _week,
    optional: true,
    label: 'Service: longest unlocked time, seconds',
  ),
  TomSecretsSettingKey(
    'serviceLock.lockOnSleep',
    TomSecretsSettingType.boolean,
    'the app locks the service when the machine sleeps',
    label: 'Service: lock when the system sleeps',
  ),
  TomSecretsSettingKey(
    'appLock.mode',
    TomSecretsSettingType.choice,
    'how the app locks itself',
    choices: _lockModes,
    choiceLabels: _lockModeLabels,
    label: 'App lock',
  ),
  TomSecretsSettingKey(
    'appLock.idleSeconds',
    TomSecretsSettingType.integer,
    'idle time before the app locks',
    min: 60,
    max: _week,
    label: 'App: idle seconds before it locks',
  ),
  TomSecretsSettingKey(
    'appLock.maxUnlockedSeconds',
    TomSecretsSettingType.integer,
    'longest the app stays unlocked',
    min: 60,
    max: _week,
    optional: true,
    label: 'App: longest unlocked time, seconds',
  ),
  TomSecretsSettingKey(
    'appLock.lockOnSleep',
    TomSecretsSettingType.boolean,
    'the app locks when the machine sleeps',
    label: 'App: lock when the system sleeps',
  ),
  TomSecretsSettingKey(
    'defaultEnvironment',
    TomSecretsSettingType.text,
    'the environment a reference without one resolves in (next unlock)',
    optional: true,
    label: 'Default environment',
  ),
  TomSecretsSettingKey(
    'servedStores',
    TomSecretsSettingType.list,
    'the vaults beside the primary this machine serves; empty: every one '
        '(next unlock)',
    optional: true,
    label: 'Vaults served beside the primary',
  ),
  TomSecretsSettingKey(
    'servePrimary',
    TomSecretsSettingType.boolean,
    'whether this machine serves the primary vault\'s own entries; false on '
        'a server (next unlock)',
    label: 'Serve the primary vault\'s own entries',
  ),
  TomSecretsSettingKey(
    'refreshMinutes',
    TomSecretsSettingType.integer,
    'minutes between refreshes from GitHub; 0: off',
    min: 0,
    max: 24 * 60,
    label: 'Minutes between pulls of the GitHub vaults',
  ),
  TomSecretsSettingKey(
    'offlineCache',
    TomSecretsSettingType.boolean,
    'keep encrypted copies of the vaults on this disk',
    label: 'Offline copies on this disk',
  ),
  TomSecretsSettingKey(
    'keyExpiryWarningDays',
    TomSecretsSettingType.integer,
    'days before a GitHub token expires that it is reminded',
    min: 1,
    max: 365,
    label: 'Days before a GitHub token expires that the reminders start',
  ),
  TomSecretsSettingKey(
    'otherKeyWarningDays',
    TomSecretsSettingType.integer,
    'days before another key is due that it is reminded',
    min: 1,
    max: 365,
    label: 'Days before another key is due that the reminders start',
  ),
  TomSecretsSettingKey(
    'secretMaxAgeDays',
    TomSecretsSettingType.integer,
    'the longest a system secret may go unchanged here (shortens a '
        "vault's tsm.maxAgeDays, never lengthens it)",
    min: 1,
    max: 3650,
    label: 'Longest a system secret may go unchanged, days',
  ),
  TomSecretsSettingKey(
    'approvalTimeoutSeconds',
    TomSecretsSettingType.integer,
    'how long a prompt waits for an answer',
    min: 5,
    max: 3600,
    label: 'Seconds a request waits for an approval',
  ),
  TomSecretsSettingKey(
    'codeTimeoutSeconds',
    TomSecretsSettingType.integer,
    'how long an approval code is valid',
    min: 60,
    max: 3600,
    label: 'Seconds an approval code is valid',
  ),
  TomSecretsSettingKey(
    'approvalLink',
    TomSecretsSettingType.text,
    'address:port this machine listens on for approvers (next unlock)',
    optional: true,
    label: 'Approval link: address and port',
  ),
  TomSecretsSettingKey(
    'remoteAdmin',
    TomSecretsSettingType.text,
    'address:port a standalone service listens on for paired remote '
        'admins (at once)',
    optional: true,
    label: 'Remote admin: address and port',
  ),
  TomSecretsSettingKey(
    'keyPairAgeMonths',
    TomSecretsSettingType.integer,
    'months before this device\'s key pairs are due',
    min: 1,
    max: 120,
    label: 'Months before this device\'s key pairs are due',
  ),
  TomSecretsSettingKey(
    'primaryKeyAgeMonths',
    TomSecretsSettingType.integer,
    'months before the primary\'s keys are due',
    min: 1,
    max: 120,
    label: 'Months before the primary\'s keys are due',
  ),
  TomSecretsSettingKey(
    'vaultKeyAgeMonths',
    TomSecretsSettingType.integer,
    'months before a further vault\'s keys are due',
    min: 1,
    max: 120,
    label: 'Months before a further vault\'s keys are due',
  ),
  TomSecretsSettingKey(
    'memberKeyAgeMonths',
    TomSecretsSettingType.integer,
    'months before the member key is due',
    min: 1,
    max: 120,
    label: 'Months before the member key is due',
  ),
  TomSecretsSettingKey(
    'allowedInjectionVariables',
    TomSecretsSettingType.list,
    'injection variables (LD_PRELOAD, PYTHONPATH, NODE_OPTIONS, ...) a '
        'requesting program may carry; empty: none',
    optional: true,
    label: 'Injection variables allowed for development secrets',
  ),
  TomSecretsSettingKey(
    'browserDevelopmentExtension',
    TomSecretsSettingType.boolean,
    'a development build admits the browser extension\'s development '
        'build, whose key is public (a release build never does)',
    label: 'Trust the browser extension\'s development build',
  ),
  TomSecretsSettingKey(
    'security.injectionVariables',
    TomSecretsSettingType.boolean,
    'a development secret is served to a program carrying an injection variable; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: allow injection variables',
  ),
  TomSecretsSettingKey(
    'security.folderPin',
    TomSecretsSettingType.boolean,
    'a pinned grant for a development secret pins the program file only; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: pin the program file only',
  ),
  TomSecretsSettingKey(
    'security.pins',
    TomSecretsSettingType.boolean,
    'lasting grants for development secrets are written without a pin; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: grants without a pin',
  ),
  TomSecretsSettingKey(
    'security.tsmRunCommand',
    TomSecretsSettingType.boolean,
    'a tsm run grant for development secrets does not pin its command; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: tsm run grants don\'t pin the command',
  ),
  TomSecretsSettingKey(
    'security.prompts',
    TomSecretsSettingType.boolean,
    'prompts for development secrets wait longer and are not rate limited; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: prompts wait longer, no rate limit',
  ),
  TomSecretsSettingKey(
    'security.folderDecision',
    TomSecretsSettingType.boolean,
    'the prompt for a development secret preselects "Always for this folder"; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: preselect "Always for this folder"',
  ),
  TomSecretsSettingKey(
    'security.serveDerivationSource',
    TomSecretsSettingType.boolean,
    'a development derivation source may be served directly when its entry allows it; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: serve derivation sources directly',
  ),
  TomSecretsSettingKey(
    'security.quieterAlerts',
    TomSecretsSettingType.boolean,
    'the unusual-use alerts this approver computes for development secrets '
        'of its hosts on a development profile are quieter (no first-use '
        'alert, higher volume limits); false turns it off',
    optional: true,
    label: 'Development: quieter unusual-use alerts',
  ),
  TomSecretsSettingKey(
    'security.alerts.firstUse',
    TomSecretsSettingType.boolean,
    'true: a first use of a development secret alerts on a development '
        'profile too',
    optional: true,
    label: 'Alerts: a first use of a development secret alerts',
  ),
  TomSecretsSettingKey(
    'security.alerts.volumeLimit',
    TomSecretsSettingType.integer,
    'distinct secrets a program may read in 10 minutes before it alerts '
        '(default 20, only lower)',
    min: 1,
    max: 20,
    optional: true,
    label: 'Alerts: distinct secrets in 10 minutes',
  ),
  TomSecretsSettingKey(
    'security.alerts.volumeFactor',
    TomSecretsSettingType.integer,
    'times its 7-day hourly median a program may read in an hour before it '
        'alerts (default 3, only lower)',
    min: 1,
    max: 3,
    optional: true,
    label: 'Alerts: times the hourly median',
  ),
  TomSecretsSettingKey(
    'security.alerts.volumeFloor',
    TomSecretsSettingType.integer,
    'the hourly limit is at least this (default 10, only lower)',
    min: 1,
    max: 10,
    optional: true,
    label: 'Alerts: smallest hourly limit',
  ),
  TomSecretsSettingKey(
    'security.alerts.developmentFactor',
    TomSecretsSettingType.integer,
    'how many times higher the volume limits of development secrets are on '
        'a development profile (default 5, only lower)',
    min: 1,
    max: 5,
    optional: true,
    label: 'Alerts: factor for development secrets',
  ),
  TomSecretsSettingKey(
    'security.alerts.refusals',
    TomSecretsSettingType.integer,
    'refusals of one program in 10 minutes that alert (default 5, only '
        'lower)',
    min: 1,
    max: 5,
    optional: true,
    label: 'Alerts: refusals in 10 minutes',
  ),
  TomSecretsSettingKey(
    'security.ageReminders',
    TomSecretsSettingType.boolean,
    'false: no age reminders for development secrets; only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: age reminders',
  ),
  TomSecretsSettingKey(
    'security.auditShipDevelopment',
    TomSecretsSettingType.boolean,
    'false: the audit of development secrets stays on the device (dev-workstation); only on a development profile, false turns it off '
        '(a looser value than the profile allows is ignored)',
    optional: true,
    label: 'Development: ship the audit of development secrets',
  ),
];

/// The setting [key], or null.
TomSecretsSettingKey? tomSecretsSettingKey(String key) {
  for (final k in tomSecretsSettingKeys) {
    if (k.key == key) return k;
  }
  return null;
}

/// The value of the dotted [key] in [device] (`settings.get`'s `device`),
/// or null when it is not set.
Object? tomSecretsSettingValue(Map<String, Object?> device, String key) {
  Object? at = device;
  for (final part in key.split('.')) {
    if (at is! Map) return null;
    at = at[part];
  }
  return at;
}

/// [value] as `key=value` writes it (a list comma-separated, null empty).
String tomSecretsSettingText(Object? value) => switch (value) {
  null => '',
  List() => value.join(','),
  _ => '$value',
};

/// [device] with the [assignments] (`key=value` texts) made: a copy, the
/// nested settings copied too. Throws [FormatException] for a text without
/// `=`, an unknown key (naming the keys there are) or a value the key does
/// not take; nothing is changed then.
Map<String, Object?> tomSecretsApplySettings(
  Map<String, Object?> device,
  Iterable<String> assignments,
) {
  final out = _deepCopy(device);
  for (final a in assignments) {
    final at = a.indexOf('=');
    if (at <= 0) throw FormatException('"$a" is not key=value');
    final name = a.substring(0, at).trim();
    final key = tomSecretsSettingKey(name);
    if (key == null) {
      throw FormatException(
        'no setting "$name"; the settings are: '
        '${tomSecretsSettingKeys.map((k) => k.key).join(', ')}',
      );
    }
    final value = key.parse(a.substring(at + 1));
    final parts = name.split('.');
    var map = out;
    for (final p in parts.take(parts.length - 1)) {
      final next = map[p];
      map = map[p] = next is Map<String, Object?> ? next : <String, Object?>{};
    }
    if (value == null) {
      map.remove(parts.last);
    } else {
      map[parts.last] = value;
    }
  }
  return out;
}

Map<String, Object?> _deepCopy(Map<String, Object?> m) => {
  for (final e in m.entries)
    e.key: switch (e.value) {
      final Map<Object?, Object?> v => _deepCopy(v.cast<String, Object?>()),
      final List<Object?> v => [...v],
      final v => v,
    },
};
