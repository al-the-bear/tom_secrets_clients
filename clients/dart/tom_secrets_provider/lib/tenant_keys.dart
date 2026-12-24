// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// @docImport 'src/tsm_key_encryption_key.dart';
/// @docImport 'src/tsm_key_importer.dart';
/// The Tom Secrets Manager as a tenant's own key service for Tom servers.
///
/// - [TomTsmKeyEncryptionKey] — the key-encryption-key kind `tsm`:
///   `tom_core_server`'s `TomTenantKeyEncryption` wraps a tenant's data key
///   with a key the tenant holds in its Tom Secrets Manager, reached with the
///   installation's workload identity. Register it once at start
///   ([TomTsmKeyEncryptionKey.register]).
/// - [TomTsmKeyImporter] — a `TomKeyImporter` into a tenant's vault, so
///   `TomTenantKeyGeneration` generates or recovers a tenant key there through
///   the service's wrapped import.
library;

export 'src/tsm_key_encryption_key.dart';
export 'src/tsm_key_importer.dart';
