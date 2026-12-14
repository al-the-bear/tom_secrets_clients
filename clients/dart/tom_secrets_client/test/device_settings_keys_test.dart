// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device settings as `key=value` (protocol.md 6.3): what `tsm settings`
/// and the app read, and what they refuse.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  test('every setting has a label for a person, which is not its key; '
      'every choice of a lock mode has one (tsm_ux12)', () {
    for (final k in tomSecretsSettingKeys) {
      expect(k.label.trim(), isNotEmpty, reason: k.key);
      expect(k.label, isNot(k.key), reason: k.key);
      expect(
        k.label,
        isNot(contains('.')),
        reason: 'no dotted key in ${k.key}',
      );
      for (final c in k.choices) {
        expect(k.choiceLabel(c), isNot(c), reason: '${k.key} $c');
      }
    }
    final labels = tomSecretsSettingKeys.map((k) => k.label).toList();
    expect(labels.toSet(), hasLength(labels.length), reason: 'unique');
    expect(
      tomSecretsSettingKey('serviceLock.mode')!.choiceLabel('idle'),
      '(b) when idle',
    );
  });

  const device = <String, Object?>{
    'serviceLock': {'mode': 'idle', 'idleSeconds': 1800, 'lockOnSleep': false},
    'refreshMinutes': 5,
    'offlineCache': false,
    'servedStores': ['primary', 'team'],
  };

  test('a dotted key is read and changed; the input is not', () {
    expect(tomSecretsSettingValue(device, 'serviceLock.idleSeconds'), 1800);
    final out = tomSecretsApplySettings(device, [
      'serviceLock.idleSeconds=600',
      'offlineCache=true',
      'servedStores=team, ops',
      'serviceLock.maxUnlockedSeconds=3600',
    ]);
    expect(tomSecretsSettingValue(out, 'serviceLock.idleSeconds'), 600);
    expect(tomSecretsSettingValue(out, 'serviceLock.mode'), 'idle');
    expect(out['offlineCache'], isTrue);
    expect(out['servedStores'], ['team', 'ops']);
    expect(tomSecretsSettingValue(device, 'serviceLock.idleSeconds'), 1800);
    expect(tomSecretsSettingText(out['servedStores']), 'team,ops');
  });

  test('allowedInjectionVariables takes injection variables only '
      '(tsm_vuln8)', () {
    final out = tomSecretsApplySettings(device, [
      'allowedInjectionVariables=PYTHONPATH, DYLD_LIBRARY_PATH',
    ]);
    expect(out['allowedInjectionVariables'], [
      'PYTHONPATH',
      'DYLD_LIBRARY_PATH',
    ]);
    expect(
      () => tomSecretsApplySettings(device, [
        'allowedInjectionVariables=PYTHONPATH,HOME',
      ]),
      throwsA(
        isA<FormatException>().having(
          (e) => e.message,
          'message',
          contains('HOME is no injection variable'),
        ),
      ),
    );
  });

  test('the injection variables of an environment: names only, sorted; '
      'an empty value does not count', () {
    expect(
      tomSecretsInjectionVariablesIn([
        'PATH=/usr/bin',
        'NODE_OPTIONS=--require /x/evil.js',
        'DYLD_INSERT_LIBRARIES=/x/evil.dylib',
        'PYTHONPATH=',
        'LD_PRELOAD=/x/evil.so',
        'BROKEN',
      ]),
      ['DYLD_INSERT_LIBRARIES', 'LD_PRELOAD', 'NODE_OPTIONS'],
    );
  });

  test('servePrimary is true or false (tsm_vuln10)', () {
    final out = tomSecretsApplySettings(device, ['servePrimary=false']);
    expect(out['servePrimary'], isFalse);
    expect(
      () => tomSecretsApplySettings(device, ['servePrimary=']),
      throwsFormatException,
    );
    expect(
      () => tomSecretsApplySettings(device, ['servePrimary=no']),
      throwsFormatException,
    );
  });

  test('an empty value clears an optional setting', () {
    final out = tomSecretsApplySettings(device, ['servedStores=']);
    expect(out.containsKey('servedStores'), isFalse);
    expect(
      () => tomSecretsApplySettings(device, ['refreshMinutes=']),
      throwsFormatException,
    );
  });

  test('an unknown key is refused naming the keys there are', () {
    expect(
      () => tomSecretsApplySettings(device, ['refreshMinute=5']),
      throwsA(
        isA<FormatException>().having(
          (e) => e.message,
          'message',
          allOf(contains('refreshMinutes'), contains('serviceLock.mode')),
        ),
      ),
    );
    expect(
      () => tomSecretsApplySettings(device, ['quickUnlockPin=true']),
      throwsFormatException,
      reason: 'the quick unlock follows the PIN',
    );
  });

  test('a wrong type or range is refused, and nothing changes', () {
    for (final bad in [
      'refreshMinutes=often',
      'refreshMinutes=2000',
      'offlineCache=yes',
      'serviceLock.mode=sometimes',
      'serviceLock.idleSeconds=10',
      'no-equals',
    ]) {
      expect(
        () => tomSecretsApplySettings(device, ['offlineCache=true', bad]),
        throwsFormatException,
        reason: bad,
      );
    }
    expect(device['offlineCache'], isFalse);
  });

  test('the security switches (protocol.md 6.12): one per relaxation, '
      'true or false, cleared with an empty value', () {
    final keys = [
      // The alerts' thresholds (`security.alerts.*`, 7.8) are no
      // relaxations: tested in usage_alerts_test.dart.
      for (final k in tomSecretsSettingKeys)
        if (k.key.startsWith('security.') &&
            !k.key.startsWith('security.alerts.'))
          k.key,
    ];
    expect(keys, hasLength(10));
    expect(keys, contains('security.auditShipDevelopment'));
    var next = tomSecretsApplySettings(device, [
      'security.injectionVariables=false',
      'security.auditShipDevelopment=false',
    ]);
    expect(next['security'], {
      'injectionVariables': false,
      'auditShipDevelopment': false,
    });
    next = tomSecretsApplySettings(next, ['security.injectionVariables=']);
    expect(next['security'], {'auditShipDevelopment': false});
    expect(
      () => tomSecretsApplySettings(device, ['security.injectionVariables=1']),
      throwsFormatException,
    );
  });
}
