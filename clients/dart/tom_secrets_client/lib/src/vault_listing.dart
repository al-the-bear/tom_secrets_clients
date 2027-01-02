// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What `vaults.list` answers (protocol.md 5.14): the vaults a
/// device serves, their kinds and environments; no entry and no value.
library;

/// One vault of the listing.
final class TomSecretVault {
  /// [store] of [kind] holding the environments [dimensions], on a device of
  /// [securityProfile].
  const TomSecretVault({
    required this.store,
    required this.kind,
    required this.dimensions,
    required this.securityProfile,
    this.realm,
  });

  /// The store's name.
  final String store;

  /// The realm it is in, when the listing names one.
  final String? realm;

  /// `personal`, `shared`, `system` or `development`.
  final String kind;

  /// The dimension values it holds, by dimension (`{env: [integration,
  /// prod]}`).
  final Map<String, List<String>> dimensions;

  /// The security profile of its realm on this device (`production`,
  /// `dev-server`, `dev-workstation`).
  final String securityProfile;

  /// Whether it is a development vault.
  bool get isDevelopment => kind == 'development';

  @override
  String toString() => 'TomSecretVault($store, $kind, $dimensions)';
}
