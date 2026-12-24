// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Importing a tenant's key into the Tom Secrets Manager's tenant key service
/// through its wrapped import (protocol.md 6.33).
library;

import 'dart:typed_data';

import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_core_secrets_providers/key_import.dart';
import 'package:tom_crypto/tom_crypto.dart';
import 'package:tom_secrets_client/key_service.dart';

/// A [TomKeyImporter] into a tenant's vault on a tsm server, so
/// `TomTenantKeyGeneration.generate`, `recoverInto` and `importFile` put a
/// tenant's key there.
///
/// The service holds AES-256 key-encryption keys only. The material is
/// wrapped for the vault's RSA-3072 import key with CKM_RSA_AES_KEY_WRAP
/// (`TomRsaAesKeyWrap`) and only the wrapped form is sent: the client
/// (`TomSecretsKeyServiceClient.importMaterial`) gets the material in a copy
/// this importer zeroes once the import has answered. An imported key is
/// `pending` until it is confirmed; with [confirm] (the default) it is
/// confirmed at once, so the key it answers wraps and unwraps; without, the
/// caller confirms (or discards) it through [client] within the hour the
/// service keeps a pending key.
final class TomTsmKeyImporter implements TomKeyImporter {
  /// Imports into [vault] (`<realm>/<vault>`) of [client]'s tenant; a name
  /// holding a `/` is taken as the key's whole path instead.
  TomTsmKeyImporter({
    required this.client,
    required this.vault,
    this.confirm = true,
  });

  /// The importer for the vault of [reference] (its key's name being the
  /// default name), proving itself with [credential].
  factory TomTsmKeyImporter.of(
    TomSecretsKeyReference reference,
    TomSecretsKeyServiceCredential credential, {
    bool confirm = true,
  }) => TomTsmKeyImporter(
    client: TomSecretsKeyServiceClient.of(reference, credential),
    vault: '${reference.realm}/${reference.vault}',
    confirm: confirm,
  );

  /// The tenant's key service.
  final TomSecretsKeyServiceClient client;

  /// The vault the keys go into, `<realm>/<vault>`.
  final String vault;

  /// Whether an imported key is confirmed at once.
  final bool confirm;

  @override
  String get service => 'tsm';

  @override
  Set<TomImportKeyType> get supportedTypes => const {TomImportKeyType.aes256};

  /// The key path of [name]: `<vault>/<name>`, or [name] itself when it holds
  /// a `/`.
  String pathOf(String name) => name.contains('/') ? name : '$vault/$name';

  @override
  Future<TomImportedKey> importKey(
    String name,
    TomProtectedValue material, {
    TomImportKeyType? type,
  }) async {
    final actual =
        type ?? material.withRevealed<TomImportKeyType>(TomImportKeyType.of);
    if (actual != TomImportKeyType.aes256) {
      throw TomSecretsException(
        'secrets.key_import.unsupported_key',
        'The Tom Secrets Manager holds AES-256 key-encryption keys only, '
            'not a key of the type ${actual.name}.',
        parameters: {'service': service, 'type': actual.name},
      );
    }
    final path = pathOf(name);
    // The client wraps the material before anything is sent; the copy it is
    // handed is zeroed once the import has answered.
    final copy = material.withRevealed(Uint8List.fromList);
    final String key;
    try {
      key = (await _call(
        'import',
        () => client.importMaterial(path, copy),
      )).key;
    } finally {
      copy.fillRange(0, copy.length, 0);
    }
    if (confirm) {
      await _call('confirm', () => client.confirm(key));
    }
    final version = (await _call('version', () => client.version(key))).current;
    return TomImportedKey(
      service: service,
      keyId: key,
      type: actual,
      fingerprint: material.digest,
      version: '$version',
    );
  }

  Future<T> _call<T>(String action, Future<T> Function() request) async {
    try {
      return await request();
    } on TomSecretsKeyServiceException catch (e) {
      throw TomSecretsException(
        'secrets.key_import.failed',
        'The Tom Secrets Manager refused to $action the key: '
            '${e.kind.wireName}: ${e.message}',
        parameters: {
          'service': service,
          'action': action,
          'reason': e.kind.wireName,
          'status': ?e.status,
        },
        rootException: e,
      );
    }
  }
}
