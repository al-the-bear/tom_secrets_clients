# A tenant's own key in the Tom Secrets Manager

A Tom server that wraps each tenant's keys a second time with a key the tenant
holds itself ("bring your own key", `tom_core_server`'s `TomTenantKeyEncryption`)
can let the tenant hold that key in its Tom Secrets Manager. The key lives in
the tenant key service of the tenant's tsm server (protocol.md 6.33) and never
leaves it. The server only asks the service to wrap and unwrap its data key,
proving its workload identity each time. This page covers
`package:tom_secrets_provider/tenant_keys.dart`:

- the key-encryption-key kind `tsm` (`TomTsmKeyEncryptionKey`);
- the importer `TomTsmKeyImporter`, through which `TomTenantKeyGeneration`
  generates or recovers a tenant key into the service.

How the tenant creates keys, trusts an identity and grants it operations is in
the tsm guide (`tsm tenant-keys`) and the relay's operator guide.

## Table of Contents

- [The key reference](#the-key-reference)
- [Registering the kind](#registering-the-kind)
- [Wrapping and the data key's id](#wrapping-and-the-data-keys-id)
- [Revoked or unreachable](#revoked-or-unreachable)
- [Importing a tenant key](#importing-a-tenant-key)
- [Error keys](#error-keys)
- [Verification](#verification)

## The key reference

A tenant names its key with a key reference:

```text
tsm-key:https://<server>/<client>/<realm>/<vault>/<key>
```

`<client>` is the tenant on that server. `<realm>/<vault>/<key>` is the key's
path; a reference without `<key>` names the vault's default key,
`tenant-key`. A tenant's `TomTenantKekReference` holds this reference and
nothing else:

```dart
await encryption.enable(
  'acme',
  TomTenantKekReference(
    kind: TomTsmKeyEncryptionKey.kind, // 'tsm'
    id: 'acme-key',
    settings: {'key': 'tsm-key:https://tsm.example.org/acme/keys/uam/tenant-key'},
  ),
);
```

## Registering the kind

`TomTsmKeyEncryptionKey.register` is called once at start, before any tenant
key is opened. Every key is reached with the installation's workload identity,
never with a credential stored for the tenant:

```dart
TomTsmKeyEncryptionKey.register(
  // An OIDC token of an issuer the tenant trusts, asked for each request:
  credential: TomSecretsOidcTokenFile('/var/run/secrets/tokens/tsm'),
);
```

- `TomSecretsOidcToken` and `TomSecretsOidcTokenFile` send an identity token
  (the server's own issuer, a projected Kubernetes service-account token, a
  Google or Azure identity token); `TomSecretsAwsProof` sends an AWS identity
  proof. All three are `tom_secrets_client`'s.
- Without a `credential`, the kind reads the token from the file
  `TSM_IDENTITY_TOKEN_FILE` names.
- A key built without either is refused, `secrets.kek.config.invalid`.

The kind takes no credential of its own
(`TomKeyEncryptionKeyKinds.takesCredential('tsm')` is false). It also serves a
`fieldEncryption.keys` entry:

```yaml
fieldEncryption:
  keys:
    - id: tsm-2026
      kind: tsm
      key: tsm-key:https://tsm.example.org/acme/keys/uam/tenant-key
```

The tenant must trust the identity (issuer, subject, audience; or an AWS
account and role) and grant its principal `encrypt`, `decrypt` and `read` on
the key. `rotate` is needed only when the server is meant to rotate it.

## Wrapping and the data key's id

`wrap` sends `key.wrap` with the key's current version, `unwrap` sends
`key.unwrap`. An unwrap takes any version the tenant has not deleted, so a key
wrapped before a rotation stays readable until `TomTenantKeyEncryption.rewrap`
wraps it again under the new version.

The service binds a ciphertext to its key path but takes no associated data.
The kind therefore binds the data key's id itself: what the service wraps is
`tom-data-key:<id>`, a zero byte, then the data key. An unwrap that finds
another id refuses (`secrets.kek.failed`, reason `data_key_id`), as the other
kinds do through their services' associated data. The plaintext buffers are
zeroed once the service has answered.

## Revoked or unreachable

Every failure is a `TomSecretsException` keyed `secrets.kek.failed`, its
parameters naming the `kind` (`tsm`), the key `id`, the `action`, the service's
error kind as `reason`, and a `status`. `TomTenantKeyEncryption.classify` reads
that status to tell a revoked key from an unreachable service:

| The service | `reason` | `status` | The tenant's key |
| --- | --- | --- | --- |
| The tenant disabled the key | `key_disabled` | 403 | revoked |
| The tenant deleted the key | `key_deleted` | 410 | revoked |
| No trust, no grant, a revoked grant | `not_authorized` | 403 | revoked |
| No such key | `not_found` | 404 | revoked |
| Cannot serve now | `unavailable` | 503 | unreachable |
| Too many requests | `rate_limited` | 503 | unreachable |
| No answer at all (refused, timed out, no TLS) | `unreachable` | 503 | unreachable |

A revoked key stops the tenant once its cached key's time ends, and the report
(`TomTenantKeyEncryption.onUnavailable`) says revoked. A service that does not
answer is reported unreachable, and the tenant may fall back to its emergency
key.

## Importing a tenant key

`TomTsmKeyImporter` is a `TomKeyImporter` (`tom_core_secrets_providers`) into
a vault of the tenant:

```dart
final reference = TomSecretsKeyReference.parse(
  'tsm-key:https://tsm.example.org/acme/keys/uam',
);
final importer = TomTsmKeyImporter.of(reference, identity);
final generated = await TomTenantKeyGeneration.generate(importer, 'tenant-2027');
// generated.imported.keyId == 'keys/uam/tenant-2027'; hand out generated.shares
```

- **What it imports:** the service holds AES-256 keys only. A generated key
  (`generate`), one recovered from its shares (`recoverInto`), and the AES key
  of an uploaded file (`importFile`) are AES-256. The uploaded file is a PKCS
  #12 file holding one secret key (as Java's `keytool -genseckey` writes it,
  with its passphrase), a JSON Web Key `oct`, or 32 raw bytes. Every other type
  is refused before anything is sent, `secrets.key_import.unsupported_key`. So
  is the RSA or EC private key an encrypted PKCS #8 or PKCS #12 file holds.
- **How it is sent:** the material is wrapped for the vault's RSA-3072 import
  key with CKM_RSA_AES_KEY_WRAP and only the wrapped form is sent. The client
  gets the material in a copy the importer zeroes once the import has
  answered.
- **Pending and confirmed:** an imported key is `pending`. With `confirm: true`
  (the default) the importer confirms it at once, so the key it answers wraps
  and unwraps. Without it, the caller confirms or discards it through
  `importer.client` within the hour the service keeps a pending key.
- **Where it goes:** `pathOf(name)` is `<realm>/<vault>/<name>`; a name holding
  a `/` is taken as the whole path. The tenant must grant `import` at that
  path. The answered `TomImportedKey` carries the key path, version 1 and the
  material's fingerprint, never the material.

## Error keys

| Key | Raised when |
| --- | --- |
| `secrets.kek.config.invalid` | A `tsm` key without a `key`, with one that is no key reference, or without a workload identity. |
| `secrets.kek.failed` | The service refused or could not be reached; see [Revoked or unreachable](#revoked-or-unreachable). Also an unwrap that finds another data key's id (`data_key_id`). |
| `secrets.key_import.unsupported_key` | An import of anything but an AES-256 key. |
| `secrets.key_import.failed` | The service refused the import, its confirmation or the version read; `reason` is the service's error kind. |

## Verification

- `test/tenant_keys_test.dart` (TK-01 to TK-06) runs against an in-process
  stand-in for the key service. It covers the request the kind sends (client,
  key path, identity, the bound data key), the refusal of another data key's
  id, each error kind's status and how `TomTenantKeyEncryption.classify` reads
  it, the registration and its refusals, and the importer's type check and
  refusals.
- `test/tenant_keys_harness_test.dart` (TSM-T1 to TSM-T4, tag `harness`) runs
  against the relay's key harness, which `tool/run_key_harness_tests.sh`
  starts:
  - a tenant's signing keys open through `TomTenantKeyEncryption` while its
    key is enabled, stop once the tenant disables it, and the revocation is
    reported;
  - a cut service is reported unreachable, a revoked grant revoked;
  - a rotation re-wraps;
  - the importer refuses private-key files before sending; the AES key of a
    PKCS #12 secret bag, a JWK and raw bytes reach the service, which refuses
    an import nobody was granted.
- The CLI harness grants `import` only on its own key's path. The whole import
  was run against the relay's in-process harness, which can grant it:
  - generated and recovered keys, and the AES keys of the three uploaded file
    forms, imported and confirmed;
  - a tenant's data key wrapped under them;
  - the key disabled and reported revoked.
