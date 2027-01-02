// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fingerprints of values (protocol.md 5.12): what `fingerprint`
/// and `fingerprint.compare` answer, a keyed hash of a value within a
/// context with the entry's version, never the value or the key.
library;

import 'errors.dart';
import 'value.dart';

/// The fingerprint of one reference's value in a context.
final class TomSecretFingerprint {
  /// [fingerprint] (`tsmfp1:<hex>`) of [reference], the entry [store] /
  /// [uuid] at [version].
  const TomSecretFingerprint({
    required this.reference,
    required this.fingerprint,
    required this.store,
    required this.uuid,
    required this.version,
    this.realm,
  });

  /// The reference as the service answered it.
  final String reference;

  /// `tsmfp1:` and 64 lower-case hex digits.
  final String fingerprint;

  /// The entry's store.
  final String store;

  /// The entry's UUID (32 hex digits).
  final String uuid;

  /// The realm it was read in, when the client takes realms.
  final String? realm;

  /// The entry's version: a changed value has a new version.
  final TomSecretVersion version;

  @override
  String toString() => 'TomSecretFingerprint($reference, $fingerprint)';
}

/// One result of [TomSecretsClient.fingerprints]: a fingerprint or an error.
final class TomSecretFingerprintResult {
  /// A fingerprint.
  const TomSecretFingerprintResult.fingerprint(TomSecretFingerprint this.value)
    : error = null;

  /// An error.
  const TomSecretFingerprintResult.error(TomSecretsClientException this.error)
    : value = null;

  /// The fingerprint, or null.
  final TomSecretFingerprint? value;

  /// The error, or null.
  final TomSecretsClientException? error;
}

/// What `fingerprint.compare` answers: whether the candidate is the
/// reference's value, and the value's fingerprint and version.
final class TomSecretFingerprintComparison {
  /// [same] for [fingerprint].
  const TomSecretFingerprintComparison({
    required this.same,
    required this.fingerprint,
  });

  /// Whether the candidate is the same value.
  final bool same;

  /// The value's fingerprint and version.
  final TomSecretFingerprint fingerprint;
}

/// **[D]** What `config.get` answers (protocol.md 5.13): a configuration
/// entry's plain fields, never a secret.
final class TomSecretConfig {
  /// The [fields] of the entry [store] / [uuid] that [ref] names, at
  /// [version].
  const TomSecretConfig({
    required this.ref,
    required this.store,
    required this.uuid,
    required this.fields,
    required this.version,
  });

  /// The reference as the service answered it.
  final String ref;

  /// The entry's store.
  final String store;

  /// The entry's UUID.
  final String uuid;

  /// Its plain fields by name (not the title, not the product's own).
  final Map<String, String> fields;

  /// The entry's version.
  final TomSecretVersion version;
}
