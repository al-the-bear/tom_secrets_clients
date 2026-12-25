// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Service upgrades in tsm (protocol.md 6.31): what a sealed systemd
/// credential is bound to, read from its header (the layout of systemd's
/// `creds-util.c`: host key, TPM alone, PCR values, signed policy, the null
/// key; binary, base64 and `SetCredentialEncrypted=`); the findings of `tsm
/// doctor --update` (an ad-hoc signed service, headless or not; a seal bound
/// to PCR values; a state newer than the release about to be installed);
/// the `state` line of `tsm status`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/src/commands.dart' show tsmStateLine;
import 'package:tom_secrets_tsm/src/sealed_credential.dart';
import 'package:tom_secrets_tsm/src/update_doctor.dart';

/// A credential's header as systemd writes it: [keys] its id, an IV of 12
/// bytes, the TPM header (PCR mask [pcrs], a blob and a policy hash) and the
/// public key header ([pkPcrs]) where the keys name them, then some sealed
/// bytes.
Uint8List _credential(Set<String> keys, {int pcrs = 0, int pkPcrs = 0}) {
  final out = BytesBuilder();
  void le32(int v) => out.add(
    (ByteData(4)..setUint32(0, v, Endian.little)).buffer.asUint8List(),
  );
  void le64(int v) => out.add(
    (ByteData(8)..setUint64(0, v, Endian.little)).buffer.asUint8List(),
  );
  void pad() {
    while (out.length % 8 != 0) {
      out.addByte(0);
    }
  }

  out.add(tomSecretsSystemdCredentialId(keys));
  le32(32); // key size
  le32(16); // block size
  le32(12); // iv size
  le32(16); // tag size
  out.add(List.filled(12, 7));
  pad();
  if (keys.contains('tpm')) {
    le64(pcrs);
    out.add([0x0b, 0x00, 0x23, 0x00]); // SHA-256 bank, ECC primary
    le32(10); // blob
    le32(32); // policy hash
    out.add(List.filled(42, 1));
    pad();
    if (keys.contains('pk')) {
      le64(pkPcrs);
      le32(4);
      out.add([1, 2, 3, 4]);
      pad();
    }
  }
  out.add(List.filled(48, 9));
  return out.toBytes();
}

void main() {
  group('a sealed credential\'s binding', () {
    test('the TPM and PCR 7 (systemd\'s default), base64 as systemd-creds '
        'writes it', () {
      final c = tomSecretsSystemdCredential(
        Uint8List.fromList(
          utf8.encode(base64.encode(_credential({'tpm'}, pcrs: 1 << 7))),
        ),
      );
      expect(c.tpm2, isTrue);
      expect(c.host, isFalse);
      expect(c.pcrs, [7]);
      expect(c.boundToPcrValues, isTrue);
      expect(c.describe(), 'the TPM and the values of PCR 7');
    });

    test('the TPM alone, binary', () {
      final c = tomSecretsSystemdCredential(_credential({'tpm'}));
      expect(c.boundToPcrValues, isFalse);
      expect(c.describe(), 'the TPM alone');
    });

    test('a signed PCR policy (--tpm2-public-key), with the host key, in '
        'SetCredentialEncrypted= framing', () {
      final c = tomSecretsSystemdCredential(
        Uint8List.fromList(
          utf8.encode(
            'SetCredentialEncrypted=tsm-master: '
            '${base64.encode(_credential({'host', 'tpm', 'pk'}, pkPcrs: 1 << 11))}',
          ),
        ),
      );
      expect(c.publicKey, isTrue);
      expect(c.publicKeyPcrs, [11]);
      expect(c.boundToPcrValues, isFalse);
      expect(
        c.describe(),
        'this machine\'s host key and the TPM and a signed PCR policy (PCR 11)',
      );
    });

    test('the host key alone; the null key; not a credential', () {
      expect(
        tomSecretsSystemdCredential(_credential({'host'})).describe(),
        'this machine\'s host key',
      );
      expect(
        tomSecretsSystemdCredential(_credential({'null'})).unsealed,
        isTrue,
      );
      expect(
        () => tomSecretsSystemdCredential(
          Uint8List.fromList(utf8.encode('not a credential')),
        ),
        throwsFormatException,
      );
    });
  });

  group('tsm doctor --update', () {
    TsmSeal seal(String file, Uint8List bytes) =>
        (file: file, seal: tomSecretsSystemdCredential(bytes), error: null);

    test('nothing stops it: a team-signed service, the TPM alone, a state '
        'the release reads', () {
      expect(
        tsmUpdateFindings(
          macSignature:
              'Authority=Developer ID Application: ...\nTeamIdentifier=76GL2352WM',
          headless: true,
          seals: [
            seal('/etc/tsm/tsm-master.cred', _credential({'tpm'})),
          ],
          manifest: {
            'stateVersion': {'container': 1, 'groupKeys': 1},
          },
          target: {'container': 1, 'groupKeys': 1},
        ),
        isEmpty,
      );
    });

    test('an ad-hoc signed service on a headless Mac stops at the keychain '
        'prompt; at the screen it asks once', () {
      final headless = tsmUpdateFindings(
        macSignature: 'Signature=adhoc\nTeamIdentifier=not set',
        headless: true,
      ).single;
      expect(headless.kind, 'adhoc_signature');
      expect(headless.message, contains('nobody'));
      final atScreen = tsmUpdateFindings(
        macSignature: 'Signature=adhoc',
      ).single;
      expect(atScreen.message, contains('asks once'));
    });

    test('a seal bound to PCR values, with the reseal command', () {
      final f = tsmUpdateFindings(
        seals: [
          seal('/etc/tsm/tsm-master.cred', _credential({'tpm'}, pcrs: 1 << 7)),
        ],
      ).single;
      expect(f.kind, 'seal_pcrs');
      expect(f.fix, contains('--tpm2-pcrs='));
      expect(f.fix, contains('/etc/tsm/tsm-master.cred'));
    });

    test('a state newer than the release about to be installed reads: '
        'roll back while the backups are there', () {
      final withBackups = tsmUpdateFindings(
        manifest: {
          'stateVersion': {'container': 2, 'groupKeys': 1},
          'previous': {'service': '0.100.0'},
        },
        target: {'container': 1, 'groupKeys': 1},
        targetService: '0.100.0',
      ).single;
      expect(withBackups.kind, 'state_newer');
      expect(withBackups.message, contains('container 2 (it reads 1)'));
      expect(withBackups.fix, contains('tsm state rollback'));
      final without = tsmUpdateFindings(
        manifest: {
          'stateVersion': {'container': 2},
        },
        target: {'container': 1},
      ).single;
      expect(without.fix, contains('no backups'));
    });
  });

  test('the state line of tsm status names the migration, whether the '
      'version before reads it, and the way back', () {
    expect(tsmStateLine({'versions': const {}}), isNull);
    expect(
      tsmStateLine({
        'migratedFrom': {
          'service': '0.99.1',
          'at': '2026-12-25T10:00:00.000Z',
          'backups': 1,
          'olderReads': true,
        },
      }),
      'state    migrated from 0.99.1 at 2026-12-25T10:00:00.000Z; the '
      'version before still reads it; 1 backup(s) kept until the next good '
      'start (tsm state rollback goes back)',
    );
  });
}
