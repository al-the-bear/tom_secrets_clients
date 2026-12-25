// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What a sealed systemd credential is bound to (protocol.md 6.11,
/// 6.31), read from its header without opening it: the key (the host's
/// credential secret, the TPM, both, or none), the PCRs its TPM policy
/// names, and whether a signed PCR policy (`--tpm2-public-key`) binds it.
/// The layout is systemd's `encrypted_credential_header` and the headers
/// after it (`src/shared/creds-util.c`), little-endian, each aligned to 8
/// bytes; `systemd-creds encrypt` writes it in base64, which
/// [tomSecretsSystemdCredential] reads, as it reads the binary form and the
/// `SetCredentialEncrypted=` framing of `--pretty`.
library;

import 'dart:convert';
import 'dart:typed_data';

/// What a sealed credential is bound to.
final class TomSecretsSystemdCredential {
  const TomSecretsSystemdCredential._({
    required this.host,
    required this.tpm2,
    required this.pcrs,
    required this.publicKey,
    required this.publicKeyPcrs,
  });

  /// Bound to the host's credential secret
  /// (`/var/lib/systemd/credential.secret`).
  final bool host;

  /// Bound to the TPM.
  final bool tpm2;

  /// The PCRs whose values the TPM policy names (raw PCR values; empty: the
  /// TPM alone, or a signed policy).
  final List<int> pcrs;

  /// A signed PCR policy (`--tpm2-public-key`) binds it.
  final bool publicKey;

  /// The PCRs the signed policy covers.
  final List<int> publicKeyPcrs;

  /// Not encrypted to any key (systemd's null key).
  bool get unsealed => !host && !tpm2;

  /// Bound to raw PCR values, which an update of the firmware, the Secure
  /// Boot keys or the kernel changes: an unattended restart then stops.
  bool get boundToPcrValues => tpm2 && pcrs.isNotEmpty;

  /// In words, e.g. `the TPM alone`, `the TPM and the values of PCR 7`.
  String describe() {
    if (unsealed) return 'no key (systemd\'s null key: not sealed at all)';
    final pk = publicKeyPcrs.isEmpty
        ? ''
        : ' (PCR ${publicKeyPcrs.join(', ')})';
    final parts = <String>[
      if (host) 'this machine\'s host key',
      if (tpm2)
        boundToPcrValues
            ? 'the TPM and the values of PCR ${pcrs.join(', ')}'
            : publicKey
            ? 'the TPM and a signed PCR policy$pk'
            : 'the TPM alone',
    ];
    return parts.join(' and ');
  }
}

// systemd's credential ids (creds-util.h): which keys each one seals with.
const _host = 'host';
const _tpm = 'tpm';
const _pk = 'pk';
const _null = 'null';
const Map<String, Set<String>> _schemes = {
  '5a1c6a86df9d4096b1d5a65e0862f19a': {_host},
  '55b9ed1d38594d43a8319d2ebb332ac6': {_host},
  '0c7cc07b117645919c4b0bea08bc20fe': {_tpm},
  'faf7eb9341e3412ca1a436f95a29362f': {_tpm, _pk},
  '93a894094874449090caf2fc93cab553': {_host, _tpm},
  'ef4ac13679a9480ea7db68897f9f165d': {_host, _tpm},
  'af4950a849134eb1a73846304ff30c05': {_host, _tpm, _pk},
  'adbc4ca3efb64201ba881b6f2e4095ea': {_host, _tpm, _pk},
  'd4062dfb71ad4c86804b40ef1180f1fc': {_tpm},
  '5e2d5c7603724eaf843c6fb5f64098f5': {_tpm, _pk},
  '1414258818a240cd900bce862db5c7b9': {_host, _tpm},
  '2a1f877a4275431ab3f9ed1f5d8f6601': {_host, _tpm},
  'afbfeaaceb6a4a3795419d135c47f37b': {_host, _tpm, _pk},
  '16e492949f94400286758f94b7c52bc7': {_host, _tpm, _pk},
  '058469daf6f54324800549da0f8ea2fb': {_null},
};

/// The 16-byte credential id systemd names [keys] with (`host`, `tpm`,
/// `pk`, `null`), for tests that write a header.
Uint8List tomSecretsSystemdCredentialId(Set<String> keys) {
  final hex = _schemes.entries
      .firstWhere(
        (e) => e.value.length == keys.length && e.value.containsAll(keys),
      )
      .key;
  return Uint8List.fromList([
    for (var i = 0; i < 32; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// Reads the header of the sealed credential [file] (binary, base64, or
/// `SetCredentialEncrypted=name:` framing); throws [FormatException] when
/// it is no systemd credential.
TomSecretsSystemdCredential tomSecretsSystemdCredential(Uint8List file) {
  final bytes = _decode(file);
  if (bytes.length < 32) throw const FormatException('too short');
  final scheme = _schemes[_hex(bytes)];
  if (scheme == null) {
    throw const FormatException('not a systemd credential');
  }
  final data = ByteData.sublistView(bytes);
  final ivSize = data.getUint32(28, Endian.little);
  var p = _align8(32 + ivSize);
  var pcrs = const <int>[];
  var pkPcrs = const <int>[];
  if (scheme.contains(_tpm)) {
    if (bytes.length < p + 20) throw const FormatException('truncated');
    pcrs = _mask(data.getUint64(p, Endian.little));
    final blob = data.getUint32(p + 12, Endian.little);
    final hash = data.getUint32(p + 16, Endian.little);
    p = _align8(p + 20 + blob + hash);
    if (scheme.contains(_pk)) {
      if (bytes.length < p + 12) throw const FormatException('truncated');
      pkPcrs = _mask(data.getUint64(p, Endian.little));
    }
  }
  return TomSecretsSystemdCredential._(
    host: scheme.contains(_host),
    tpm2: scheme.contains(_tpm),
    pcrs: pcrs,
    publicKey: scheme.contains(_pk),
    publicKeyPcrs: pkPcrs,
  );
}

Uint8List _decode(Uint8List file) {
  if (file.length >= 16 && _schemes.containsKey(_hex(file))) return file;
  var text = latin1.decode(file).trim();
  final colon = text.indexOf(':');
  if (text.startsWith('SetCredentialEncrypted=') && colon > 0) {
    text = text.substring(colon + 1);
  }
  try {
    return base64.decode(text.replaceAll(RegExp(r'\s'), ''));
  } on FormatException {
    throw const FormatException('not a systemd credential');
  }
}

String _hex(Uint8List b) => [
  for (final x in b.sublist(0, 16)) x.toRadixString(16).padLeft(2, '0'),
].join();

int _align8(int n) => (n + 7) ~/ 8 * 8;

List<int> _mask(int mask) => [
  for (var i = 0; i < 64; i++)
    if ((mask >> i).isOdd) i,
];
