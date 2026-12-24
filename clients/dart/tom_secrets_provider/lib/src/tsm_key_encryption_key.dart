// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A tenant's key-encryption key held by the Tom Secrets Manager's tenant
/// key service (protocol.md 6.33): the key-encryption-key kind `tsm`.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_secrets_client/key_service.dart';

/// A [TomKeyEncryptionKey] whose key never leaves the Tom Secrets Manager: a
/// data key is wrapped with the key service's `key.wrap` and unwrapped with
/// its `key.unwrap`, under the tenant's key [reference] (a
/// `tsm-key:https://<server>/<client>/<realm>/<vault>/<key>`).
///
/// The service binds a ciphertext to its key path but takes no associated
/// data, so the data key's id is bound here: the plaintext the service wraps
/// is `tom-data-key:<id>`, a zero byte, then the data key, and an unwrap
/// that finds another id refuses. The key is reached with the installation's
/// workload identity ([TomSecretsKeyServiceCredential]: an OIDC token the
/// tenant trusts, or an AWS proof), never a stored credential.
///
/// A failure is a [TomSecretsException] keyed `secrets.kek.failed` whose
/// `status` parameter is what `tom_core_server`'s
/// `TomTenantKeyEncryption.classify` reads: 503 for a service that cannot
/// serve now or cannot be reached (`unavailable`, `rate_limited`,
/// `unreachable` — the tenant's key is *unreachable*), the HTTP status of
/// every other refusal (`key_disabled` 403, `key_deleted` 410,
/// `not_authorized` 403, `not_found` 404 — the key is *revoked*). The
/// service's error kind is in the `reason` parameter.
class TomTsmKeyEncryptionKey implements TomKeyEncryptionKey {
  /// The key [id] (as the keyring records it), wrapping under the tenant key
  /// [reference] through [client].
  TomTsmKeyEncryptionKey({
    required this.id,
    required this.reference,
    required this.client,
  });

  /// The kind of a key-encryption key this key is built for.
  static const String kind = 'tsm';

  /// The environment variable naming the file of the installation's identity
  /// token (a projected service-account token the tenant trusts), read for
  /// every request, when [register] is given no credential.
  static const String tokenFileVariable = 'TSM_IDENTITY_TOKEN_FILE';

  /// Lets a key-encryption key of kind `tsm` be built — a tenant's own key
  /// (`TomTenantKekReference(kind: 'tsm', id: ..., settings: {'key':
  /// 'tsm-key:https://...'})`) or a `fieldEncryption.keys` entry:
  ///
  /// ```yaml
  /// fieldEncryption:
  ///   keys:
  ///     - id: tsm-2026
  ///       kind: tsm
  ///       key: tsm-key:https://tsm.example.org/acme/keys/uam/tenant-key
  /// ```
  ///
  /// Every key is reached with [credential], the installation's workload
  /// identity; without one, with the OIDC token in the file
  /// [tokenFileVariable] names in [environment] (the process's variables by
  /// default). A key built without either is refused,
  /// `secrets.kek.config.invalid`. The kind takes no credential of its own:
  /// a tenant's reference holds only the key.
  static void register({
    TomSecretsKeyServiceCredential? credential,
    Map<String, String>? environment,
  }) {
    final clients = <String, TomSecretsKeyServiceClient>{};
    TomKeyEncryptionKeyKinds.register(kind, (id, settings) async {
      final reference = referenceOf(id, settings);
      final client = clients.putIfAbsent(
        '${reference.server}|${reference.client}',
        () => TomSecretsKeyServiceClient.of(
          reference,
          credential ??
              installationCredential(id, environment ?? Platform.environment),
        ),
      );
      return TomTsmKeyEncryptionKey(
        id: id,
        reference: reference,
        client: client,
      );
    });
  }

  /// The tenant key a key's [settings] name under `key`; throws
  /// `secrets.kek.config.invalid` for a missing or malformed one.
  static TomSecretsKeyReference referenceOf(
    String id,
    Map<String, Object?> settings,
  ) {
    final text = settings['key'];
    if (text is! String || text.isEmpty) {
      throw TomSecretsException(
        'secrets.kek.config.invalid',
        "The key-encryption key '$id' of kind `$kind` needs a `key`: "
            'tsm-key:https://<server>/<client>/<realm>/<vault>/<key>.',
        parameters: {'id': id, 'kind': kind},
      );
    }
    try {
      return TomSecretsKeyReference.parse(text);
    } on Object catch (e) {
      throw TomSecretsException(
        'secrets.kek.config.invalid',
        "The key-encryption key '$id' of kind `$kind` names no tenant key: "
            '$text.',
        parameters: {'id': id, 'kind': kind},
        rootException: e,
      );
    }
  }

  /// The installation's identity: the OIDC token in the file
  /// [tokenFileVariable] names in [environment]; throws
  /// `secrets.kek.config.invalid` when it names none.
  static TomSecretsKeyServiceCredential installationCredential(
    String id,
    Map<String, String> environment,
  ) {
    final file = environment[tokenFileVariable];
    if (file == null || file.isEmpty) {
      throw TomSecretsException(
        'secrets.kek.config.invalid',
        "The key-encryption key '$id' of kind `$kind` has no workload "
            'identity: register the kind with a credential, or set '
            '$tokenFileVariable to the file of an identity token the tenant '
            'trusts.',
        parameters: {'id': id, 'kind': kind},
      );
    }
    return TomSecretsOidcTokenFile(file);
  }

  @override
  final String id;

  /// The tenant's key.
  final TomSecretsKeyReference reference;

  /// The key service of the key's server and tenant.
  final TomSecretsKeyServiceClient client;

  @override
  Future<List<int>> wrap(List<int> dataKey, {required String keyId}) async {
    final plaintext = _bind(keyId, dataKey);
    try {
      final wrapped = await _call(
        'wrap',
        () => client.wrap(reference.path, plaintext),
      );
      return wrapped.ciphertext;
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
    }
  }

  @override
  Future<List<int>> unwrap(List<int> wrapped, {required String keyId}) async {
    final plaintext = await _call(
      'unwrap',
      () => client.unwrap(reference.path, wrapped),
    );
    try {
      return _unbind(keyId, plaintext);
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
    }
  }

  /// `tom-data-key:<keyId>`, a zero byte, [dataKey].
  static Uint8List _bind(String keyId, List<int> dataKey) {
    final label = utf8.encode('tom-data-key:$keyId');
    return Uint8List(label.length + 1 + dataKey.length)
      ..setRange(0, label.length, label)
      ..setRange(label.length + 1, label.length + 1 + dataKey.length, dataKey);
  }

  /// The data key behind [keyId]'s label in [plaintext]; refuses another id.
  Uint8List _unbind(String keyId, Uint8List plaintext) {
    final label = utf8.encode('tom-data-key:$keyId');
    final bound =
        plaintext.length > label.length &&
        plaintext[label.length] == 0 &&
        _startsWith(plaintext, label);
    if (!bound) {
      throw TomSecretsException(
        'secrets.kek.failed',
        "The Tom Secrets Manager key '${reference.path}' unwrapped a data key "
            "that was not wrapped for the id '$keyId'.",
        parameters: {
          'kind': kind,
          'id': id,
          'action': 'unwrap',
          'status': 400,
          'reason': 'data_key_id',
        },
      );
    }
    return Uint8List.fromList(plaintext.sublist(label.length + 1));
  }

  static bool _startsWith(Uint8List bytes, List<int> prefix) {
    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] != prefix[i]) return false;
    }
    return true;
  }

  Future<T> _call<T>(String action, Future<T> Function() request) async {
    try {
      return await request();
    } on TomSecretsKeyServiceException catch (e) {
      throw TomSecretsException(
        'secrets.kek.failed',
        "The Tom Secrets Manager could not $action with the key "
            "'${reference.path}': ${e.kind.wireName}: ${e.message}",
        parameters: {
          'kind': kind,
          'id': id,
          'action': action,
          'status': e.isRetryable ? 503 : (e.status ?? 400),
          'reason': e.kind.wireName,
        },
        rootException: e,
      );
    }
  }
}
