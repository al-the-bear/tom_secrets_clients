// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  group('TomSecretsIdentityProtection', () {
    test('maps where the key is kept to its level', () {
      TomSecretsIdentityProtection of(String? kept, {bool root = false}) =>
          TomSecretsIdentityProtection.fromKept(kept, rootKeepsFile: root);
      expect(of('keychain'), TomSecretsIdentityProtection.signature);
      expect(of('dpapi'), TomSecretsIdentityProtection.user);
      expect(of('tpm'), TomSecretsIdentityProtection.tpm);
      expect(of('system'), TomSecretsIdentityProtection.system);
      expect(of('measured'), TomSecretsIdentityProtection.measured);
      expect(of('file'), TomSecretsIdentityProtection.file);
      expect(of(null), TomSecretsIdentityProtection.file);
      expect(of('file', root: true), TomSecretsIdentityProtection.system);
    });

    test('only file and user are weak; levels are ordered', () {
      expect(
        [
          for (final p in TomSecretsIdentityProtection.values)
            if (p.weak) p.id,
        ],
        ['file', 'user'],
      );
      expect(
        TomSecretsIdentityProtection.user.isBelow(
          TomSecretsIdentityProtection.signature,
        ),
        isTrue,
      );
      expect(
        TomSecretsIdentityProtection.tpm.isBelow(
          TomSecretsIdentityProtection.system,
        ),
        isTrue,
      );
      expect(
        TomSecretsIdentityProtection.of('tpm'),
        TomSecretsIdentityProtection.tpm,
      );
      expect(TomSecretsIdentityProtection.of('nope'), isNull);
    });
  });

  group('TomSecretsAdminRiskWarning', () {
    test('names the vaults, what stays safe and what helps', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'build1',
        vaults: ['ci', 'deploy'],
        protection: TomSecretsIdentityProtection.system,
      );
      expect(w.measured, isFalse);
      expect(w.strong, isFalse);
      expect(
        w.text,
        startsWith(
          'Anyone who gains root or administrator rights on build1 can read '
          'every secret in the vaults it serves:\n  - ci\n  - deploy',
        ),
      );
      expect(w.text, contains('the primary vault, other servers\' vaults'));
      expect(w.text, contains('approver keys'));
      expect(w.text, contains('per-server vaults'));
      expect(w.text, contains('short-lived derived credentials'));
      expect(w.text, contains('"This device was compromised"'));
      expect(w.text, contains('measured key release'));
      expect(w.text, isNot(contains('WARNING')));
    });

    test('a server without vaults yet says so', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'build1',
        vaults: const [],
        protection: TomSecretsIdentityProtection.system,
      );
      expect(w.text, contains('(none yet'));
    });

    test('is stronger for a weak key, ad-hoc signature and hardening', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'win1',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.user,
        hardening: ['core_dumps', 'attach', 'swap', 'memory_lock'],
      );
      expect(w.strong, isTrue);
      expect(
        [for (final x in w.weakenings) x.id],
        ['identity_user', 'core_dumps', 'attach', 'swap'],
      );
      expect(w.text, contains('WARNING: this setup weakens it further'));
      expect(w.text, contains('tsm install --system --user <name>'));
      final mac = TomSecretsAdminRiskWarning(
        host: 'mac1',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.signature,
        adHocSigned: true,
      );
      expect([for (final x in mac.weakenings) x.id], ['identity_signature']);
      final file = TomSecretsAdminRiskWarning(
        host: 'lin1',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.file,
      );
      expect(file.text, contains('sudo tsm install --system'));
    });

    test('a measured key release reduces it to the values grants give, '
        'asked again when the level drops', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'h',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.measured,
      );
      expect(w.measured, isTrue);
      expect(
        w.text,
        startsWith(
          'Anyone who gains root or administrator rights on h reads the '
          'values its grants give the programs there',
        ),
      );
      expect(w.text, contains('KMS releases only to the measured image'));
      expect(w.text, contains('the vaults\' keys'));
      expect(w.text, isNot(contains('can read every secret')));
      expect(w.text, contains('asked again'));
      // Acknowledged like the others, at its level.
      expect(w.raisedSince(null), 'unacknowledged');
      final ack = w.acknowledgement(by: 'alice', at: DateTime.utc(2026, 12));
      expect(ack['level'], 'measured');
      expect(w.raisedSince(ack), isNull);
      // The keys protected less than the measured release: asked again.
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: ['ci'],
          protection: TomSecretsIdentityProtection.system,
        ),
        'level',
      );
    });

    test('a confidential VM: root inside it reads every vault, the '
        'hypervisor and a disk copy get no key; acknowledged at its level, '
        'asked again when it drops', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'cvm1',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.confidential,
      );
      expect(w.confidential, isTrue);
      expect(w.measured, isFalse);
      expect(
        w.text,
        startsWith(
          'Anyone who gains root or administrator rights inside cvm1\'s '
          'confidential VM can read every secret in the vaults it serves:',
        ),
      );
      expect(w.text, contains('hypervisor'));
      expect(w.text, contains('attested launch measurement'));
      expect(
        TomSecretsIdentityProtection.system.isBelow(w.protection),
        isTrue,
      );
      expect(
        w.protection.isBelow(TomSecretsIdentityProtection.measured),
        isTrue,
      );
      final ack = w.acknowledgement(by: 'alice', at: DateTime.utc(2026, 12));
      expect(ack['level'], 'confidential');
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: ['ci'],
          protection: TomSecretsIdentityProtection.system,
        ),
        'level',
      );
    });

    test('is raised again when vaults grow or the level drops', () {
      final w = TomSecretsAdminRiskWarning(
        host: 'h',
        vaults: ['ci'],
        protection: TomSecretsIdentityProtection.system,
      );
      expect(w.raisedSince(null), 'unacknowledged');
      final ack = w.acknowledgement(by: 'alice', at: DateTime.utc(2026, 12));
      expect(ack, {
        'acknowledged': true,
        'by': 'alice',
        'at': '2026-12-01T00:00:00.000Z',
        'level': 'system',
        'vaults': ['ci'],
      });
      expect(w.raisedSince(ack), isNull);
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: ['ci', 'deploy'],
          protection: TomSecretsIdentityProtection.system,
        ),
        'vaults',
      );
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: const [],
          protection: TomSecretsIdentityProtection.system,
        ),
        isNull,
        reason: 'fewer vaults need nothing new',
      );
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: ['ci'],
          protection: TomSecretsIdentityProtection.user,
        ),
        'level',
      );
      expect(
        tomSecretsAdminRiskRaised(
          ack,
          vaults: ['ci'],
          protection: TomSecretsIdentityProtection.measured,
        ),
        isNull,
        reason: 'a stronger protection needs nothing new',
      );
    });
  });

  test('the acknowledgement file is written and read back', () {
    final dir = Directory.systemTemp.createTempSync('tsm_admin_risk');
    addTearDown(() => dir.deleteSync(recursive: true));
    expect(tomSecretsReadAdminRisk(dir.path), isNull);
    final ack = {'acknowledged': true, 'by': 'op', 'level': 'system'};
    tomSecretsWriteAdminRisk(dir.path, ack);
    expect(tomSecretsReadAdminRisk(dir.path), ack);
    File('${dir.path}/$tomSecretsAdminRiskFile').writeAsStringSync('nope');
    expect(tomSecretsReadAdminRisk(dir.path), isNull);
  });
}
