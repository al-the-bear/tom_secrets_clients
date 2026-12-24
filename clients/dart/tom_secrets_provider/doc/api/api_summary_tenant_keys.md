# Tom Secrets Provider API Reference: tenant_keys

The Tom Secrets Manager as a tenant's own key service. One library,
`package:tom_secrets_provider/tenant_keys.dart`.

For the key reference, the registration, the revoked/unreachable mapping and
the import, see [tenant_keys.md](../tenant_keys.md). The framework side is in
the secrets port `tom_core_secrets` (`TomKeyEncryptionKey`,
`TomKeyEncryptionKeyKinds`, `TomSecretsException`), `tom_core_secrets_providers`
(`TomKeyImporter`, `TomImportedKey`, `TomImportKeyType`,
`TomTenantKeyGeneration`) and `tom_core_server` (`TomTenantKeyEncryption`). The
client it talks through is `tom_secrets_client`'s `key_service.dart`.

## Table of Contents

- [Overview](#overview)
- [Classes](#classes)
  - [TomTsmKeyEncryptionKey](#tomtsmkeyencryptionkey)
  - [TomTsmKeyImporter](#tomtsmkeyimporter)

## Overview

Sources: `lib/src/tsm_key_encryption_key.dart`, which declares
`TomTsmKeyEncryptionKey`, and `lib/src/tsm_key_importer.dart`, which declares
`TomTsmKeyImporter`.

```text
TomKeyEncryptionKey  (tom_core_secrets)
    └── TomTsmKeyEncryptionKey  (implements, the kind `tsm`)

TomKeyImporter  (tom_core_secrets_providers)
    └── TomTsmKeyImporter  (implements, service `tsm`)
```

## Classes

### TomTsmKeyEncryptionKey

A key-encryption key held by the tenant key service: `wrap` sends `key.wrap`,
`unwrap` sends `key.unwrap`, under the tenant's key reference. The data key's
id is bound into what the service wraps (`tom-data-key:<id>`, a zero byte, the
data key). Failures are `secrets.kek.failed` with `kind`, `id`, `action`,
`reason` (the service's error kind) and `status` (503 for `unavailable`,
`rate_limited`, `unreachable`; the HTTP status otherwise).

- **Implements:** `TomKeyEncryptionKey`

#### Constructors

```dart
TomTsmKeyEncryptionKey({
  required String id,
  required TomSecretsKeyReference reference,
  required TomSecretsKeyServiceClient client,
})
```

#### Constants

| Constant | Value | Description |
| --- | --- | --- |
| `kind` | `'tsm'` | The key-encryption-key kind. |
| `tokenFileVariable` | `'TSM_IDENTITY_TOKEN_FILE'` | The variable naming the installation's identity token file when `register` is given no credential. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `id` | `String` | The key's id (final). |
| `reference` | `TomSecretsKeyReference` | The tenant's key (final). |
| `client` | `TomSecretsKeyServiceClient` | The key service of its server and tenant (final). |

#### Methods

| Method | Signature | Description |
| --- | --- | --- |
| `wrap` | `Future<List<int>> wrap(List<int> dataKey, {required String keyId})` | *(override)* The data key bound to `keyId`, wrapped with the key's current version. |
| `unwrap` | `Future<List<int>> unwrap(List<int> wrapped, {required String keyId})` | *(override)* The data key; refuses one bound to another id (`data_key_id`). |

#### Static Methods

| Method | Signature | Description |
| --- | --- | --- |
| `register` | `static void register({TomSecretsKeyServiceCredential? credential, Map<String, String>? environment})` | Registers the kind with `TomKeyEncryptionKeyKinds`; every key is reached with `credential`, else the token file `TSM_IDENTITY_TOKEN_FILE` names in `environment` (the process's by default). One client per server and tenant. |
| `referenceOf` | `static TomSecretsKeyReference referenceOf(String id, Map<String, Object?> settings)` | The key reference under `key`; `secrets.kek.config.invalid` when missing or malformed. |
| `installationCredential` | `static TomSecretsKeyServiceCredential installationCredential(String id, Map<String, String> environment)` | A `TomSecretsOidcTokenFile` of `TSM_IDENTITY_TOKEN_FILE`; `secrets.kek.config.invalid` without it. |

### TomTsmKeyImporter

A `TomKeyImporter` into a tenant's vault through the service's wrapped import
(CKM_RSA_AES_KEY_WRAP for the vault's import key). It imports AES-256 keys
only, confirms them unless told not to, and answers the key path, version and
fingerprint.

- **Implements:** `TomKeyImporter`

#### Constructors

```dart
TomTsmKeyImporter({
  required TomSecretsKeyServiceClient client,
  required String vault, // <realm>/<vault>
  bool confirm = true,
})

factory TomTsmKeyImporter.of(
  TomSecretsKeyReference reference,
  TomSecretsKeyServiceCredential credential, {
  bool confirm = true,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `client` | `TomSecretsKeyServiceClient` | The tenant's key service (final). |
| `vault` | `String` | `<realm>/<vault>` the keys go into (final). |
| `confirm` | `bool` | Whether an import is confirmed at once (final). |
| `service` | `String` | *(override)* `'tsm'`. |
| `supportedTypes` | `Set<TomImportKeyType>` | *(override)* `{aes256}`. |

#### Methods

| Method | Signature | Description |
| --- | --- | --- |
| `pathOf` | `String pathOf(String name)` | `<vault>/<name>`, or `name` itself when it holds a `/`. |
| `importKey` | `Future<TomImportedKey> importKey(String name, TomProtectedValue material, {TomImportKeyType? type})` | *(override)* Imports the AES-256 `material` at `pathOf(name)`, confirms it when `confirm`, reads its version. Throws `secrets.key_import.unsupported_key` for another type (before sending), `secrets.key_import.failed` for a refusal (`reason`, `status`). |
