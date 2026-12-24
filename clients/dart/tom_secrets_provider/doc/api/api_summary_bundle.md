# Tom Secrets Provider API Reference: bundle

KMS-sealed deploy bundles (protocol.md 6.30, L-C). One library,
`package:tom_secrets_provider/bundle.dart`.

The format, the KMS binding and the rule for rotation are in the
[client protocol](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md)
(6.30) and the [README](../../README.md#deploy-bundles). The KMS keys are
`tom_core_secrets_providers`' (`TomAwsKmsKeyEncryptionKey`,
`TomGcpKmsKeyEncryptionKey`, `TomAzureKeyVaultKeyEncryptionKey`); the provider
contract is `tom_core_secrets`' `TomSecretsProvider`.

## Table of Contents

- [Overview](#overview)
- [Classes](#classes)
  - [TomSecretsBundle](#tomsecretsbundle)
  - [TomSecretsBundleValue](#tomsecretsbundlevalue)
  - [TomSecretsBundleHeader](#tomsecretsbundleheader)
  - [TomSecretsKmsKey](#tomsecretskmskey)
  - [TomBundleSecretsProvider](#tombundlesecretsprovider)
  - [TomSecretsBundleException](#tomsecretsbundleexception)
- [Enums](#enums)
  - [TomSecretsKmsProvider](#tomsecretskmsprovider)
- [Constants](#constants)

## Overview

Source: `lib/src/bundle.dart`.

```text
TomSecretsBundle.seal(values, kms, expires)  ->  .tsmb bytes   (tsm bundle)
TomSecretsBundle.open(bytes)                 ->  TomSecretsBundle
    header  TomSecretsBundleHeader  (id, kms, created, expires)
    values  [TomSecretsBundleValue] (ref, text | bytes, version)

TomSecretsProvider  (tom_core_secrets)
    └── TomBundleSecretsProvider  (implements, `secret:bundle:`)
```

## Classes

### TomSecretsBundle

An opened bundle.

#### Static methods

```dart
static Future<Uint8List> seal({
  required List<TomSecretsBundleValue> values,
  required TomSecretsKmsKey kms,
  required DateTime expires,
  String subject = '',
  TomKeyEncryptionKey? kek,
  Map<String, String>? environment,
  DateTime? now,
})

static Future<TomSecretsBundle> open(
  List<int> data, {
  TomKeyEncryptionKey? kek,
  Map<String, String>? environment,
  Uri? endpoint,
  String? region,
  DateTime? now,
  bool allowExpired = false,
})

static Future<TomSecretsBundle> openFile(
  String path, {
  TomKeyEncryptionKey? kek,
  Map<String, String>? environment,
  Uri? endpoint,
  String? region,
  DateTime? now,
})
```

`seal` refuses an `expires` not after now or more than a year away and a
reference named twice (`invalid`), a KMS that does not wrap (`kms`). `open`
refuses an expired bundle (`expired`, unless `allowExpired`), a refused unwrap
(`kms`), a bundle that does not open under its key (`sealed`), a malformed one
(`format`).

#### Properties and methods

| Member | Type | Description |
| --- | --- | --- |
| `header` | `TomSecretsBundleHeader` | The header. |
| `subject` | `String` | Who it was sealed for. |
| `values` | `List<TomSecretsBundleValue>` | The values, in the order sealed. |
| `created` | `DateTime` | When it was sealed. |
| `expires` | `DateTime` | When it expires. |
| `value(String ref)` | `TomSecretsBundleValue` | The value at `ref`; `missing` when it holds none. |

### TomSecretsBundleValue

One value: its reference as asked for (`<reference>[#<field>]`), its text or
bytes, its version. `toString` never shows the value.

#### Constructors

```dart
TomSecretsBundleValue.text(String ref, String value, {required String version})
TomSecretsBundleValue.bytes(String ref, List<int> value, {required String version})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `ref` | `String` | The reference. |
| `version` | `String` | The entry's last modification and the store revision. |
| `isText` | `bool` | Whether it is text. |
| `text` | `String` | The text; `StateError` for a binary value. |
| `bytes` | `Uint8List` | The bytes (UTF-8 of a text value). |

### TomSecretsBundleHeader

A bundle's header as read, checked as 6.30 requires.

#### Constructors

```dart
factory TomSecretsBundleHeader.read(List<int> data)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `header` | `Map<String, Object?>` | The header object. |
| `aad` | `Uint8List` | The header line, the sealing's associated data. |
| `cipherOffset` | `int` | Where the ciphertext starts. |
| `id` | `String` | The bundle's id. |
| `kms` | `TomSecretsKmsKey` | The KMS key the data key is wrapped by. |
| `created` | `DateTime` | When it was sealed. |
| `expires` | `DateTime` | When it expires. |
| `dataKeyId` | `String` | `tsm-bundle:<id>`, what the wrapping is bound to. |

### TomSecretsKmsKey

A KMS key: `aws:<key id, ARN or alias>`,
`gcp:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`,
`azure:https://<vault>.vault.azure.net/keys/<name>[/<version>]`.

#### Constructors

```dart
const TomSecretsKmsKey(TomSecretsKmsProvider provider, String key)
factory TomSecretsKmsKey.parse(String text)
```

#### Properties and methods

| Member | Type | Description |
| --- | --- | --- |
| `provider` | `TomSecretsKmsProvider` | The provider. |
| `key` | `String` | The key's id at the provider. |
| `keyEncryptionKey({Map<String, String>? environment, Uri? endpoint, String? region})` | `TomKeyEncryptionKey` | The key at the KMS, reached with the environment's cloud identity. |
| `toString()` | `String` | `<provider>:<key>`. |

### TomBundleSecretsProvider

The `TomSecretsProvider` `bundle`.

- **Implements:** `TomSecretsProvider`

#### Constructors

```dart
TomBundleSecretsProvider(Future<TomSecretsBundle> Function() open, {String name = 'bundle'})
factory TomBundleSecretsProvider.file({String? path, String name = 'bundle', Map<String, String>? environment})
```

#### Methods

| Method | Description |
| --- | --- |
| `fetch(TomSecretReference reference)` | The bundled value at the reference (its field after `#`); `secrets.fetch.not_found` when the bundle holds none, `secrets.fetch.failed` when it does not open, `secrets.bundle.binary_not_text` for a binary value. |
| `close()` | Nothing to close. |

### TomSecretsBundleException

A bundle that cannot be written or read.

| Property | Type | Description |
| --- | --- | --- |
| `code` | `String` | `format`, `expired`, `kms`, `sealed`, `missing`, `invalid`. |
| `message` | `String` | What is wrong and what to do. |

## Enums

### TomSecretsKmsProvider

| Value | Description |
| --- | --- |
| `aws` | AWS KMS. |
| `gcp` | Google Cloud KMS. |
| `azure` | Azure Key Vault. |

## Constants

| Constant | Value | Description |
| --- | --- | --- |
| `tomSecretsBundleFormat` | `'tsm-bundle'` | The format a bundle's header names. |
| `tomSecretsBundleExtension` | `'.tsmb'` | A bundle file's extension. |
| `tomSecretsBundleMaxLifetime` | 365 days | The longest a bundle may live. |
