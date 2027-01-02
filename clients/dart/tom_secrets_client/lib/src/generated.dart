// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What `generate` answers (protocol.md 5.10): the reference of the
/// entry the service made and, for a key pair, its public half; never the
/// value.
library;

/// The kinds `generate` makes (protocol.md 5.10).
const List<String> tomSecretsGenerationKinds = [
  'password',
  'random',
  'ed25519',
  'rsa',
  'ec',
  'ssh',
  'pgp',
  'android-keystore',
  'x509-self-signed',
  'release-key',
];

/// The public half of a generated key pair.
final class TomSecretPublicHalf {
  /// [value] written in [format].
  const TomSecretPublicHalf(this.format, this.value);

  /// `spki-pem` (a key pair), `openssh` (an SSH key's `authorized_keys`
  /// line), `pgp` (the armoured public key), `x509-pem` (a certificate) or
  /// `tsm-release-key` (a release key's `{keyId, key}`, protocol.md 6.31).
  final String format;

  /// The public half as text.
  final String value;

  @override
  String toString() => 'TomSecretPublicHalf($format)';
}

/// A generated entry (protocol.md 5.10 `generated`).
final class TomSecretGenerated {
  /// The entry [ref] of [store] ([uuid]); [replaced] when an existing
  /// entry got a new value; [publicHalf] for a key pair.
  const TomSecretGenerated({
    required this.ref,
    required this.store,
    required this.uuid,
    required this.replaced,
    this.publicHalf,
  });

  /// The entry's canonical reference (its dimensions as qualifiers): what a
  /// later `get` or `getFile` reads the value by.
  final String ref;

  /// The store.
  final String store;

  /// The entry's UUID, 32 lower-case hex digits.
  final String uuid;

  /// Whether an existing entry got a new value (the old one is in its
  /// history).
  final bool replaced;

  /// The public half of a key pair; null for a password or random bytes.
  final TomSecretPublicHalf? publicHalf;

  @override
  String toString() =>
      'TomSecretGenerated($ref, $uuid${replaced ? ', replaced' : ''})';
}
