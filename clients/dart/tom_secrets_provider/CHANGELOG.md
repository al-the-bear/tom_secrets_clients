# Changelog

## 0.5.2

- **[D]** The gateway proof `azure` is the pod's own identity's token under
  AKS workload identity (`AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID`,
  `AZURE_TENANT_ID`), else the managed identity's, as the Go, Node.js,
  Python and Java serverless libraries make it.

## 0.5.1

- **[D]** Realms (protocol.md 4.8): `secret:local:acme:fleet/Db/main#field`
  reads `acme:fleet/Db/main#field`, the realm passed through to the
  service; on `tom_secrets_client` 0.4.0. A service without the feature
  `realms` refuses it as `unsupported` before anything is sent.
- **[D]** `TomSecretsGatewayClient.retryWindow` (protocol.md 6.31,
  default 10 seconds): a request whose connection the gateway refuses or
  drops is tried again, waiting 100 ms, then twice as long up to a second;
  the values held stay through it.

## 0.5.0

- **The network gateway's client** (`gateway.dart`, new library; protocol.md
  6.30, L-B): `TomSecretsGatewayClient` opens a session with the function's
  platform identity (`TomSecretsGatewayProofs`: AWS `GetCallerIdentity`
  signed with its role, the GCP metadata server's identity token, the Azure
  managed identity's token, the Kubernetes projected token), takes it only
  when one of the group's approver keys signed the member statement naming
  the member and that member signed the session for the connection's TLS
  certificate (no root is trusted: only that certificate is taken
  afterwards), then reads values with `get` / `getMany`, kept per process
  with their versions; a forgotten session is opened again.
  `fromEnvironment` reads `TSM_GATEWAY`, `TSM_GATEWAY_GROUP`,
  `TSM_GROUP_APPROVERS` and `TSM_GATEWAY_PROOF`.
- Depends on `tom_secrets_age` ^0.5.4, `tom_core_pqc` ^0.3.0, `crypto` and
  `http`.

## 0.4.0

- **KMS-sealed deploy bundles** (`bundle.dart`, new library; protocol.md
  6.30, L-C): `TomSecretsBundle.seal` / `open` / `openFile` write and read a
  `.tsmb` bundle (the canonical header line, AES-256-GCM of the values under a
  data key wrapped by an AWS KMS, Google Cloud KMS or Azure Key Vault key,
  bound to `tsm-bundle:<id>`); an expired bundle is refused.
  `TomSecretsKmsKey` reads `aws:` / `gcp:` / `azure:` keys and reaches them
  with the function's cloud identity. `TomBundleSecretsProvider` serves
  `secret:bundle:<reference>[#<field>]` from the deployed bundle.
- Depends on `cryptography` ^2.9.0 and `tom_core_cloud_credentials` ^1.5.0.

## 0.3.1

- `TomTsmKeyImporter` takes an uploaded tenant key: with
  `tom_core_secrets_providers` 1.7.0, `TomTenantKeyGeneration.importFile`
  imports the AES key of a PKCS #12 secret bag (Java's keystore), a JSON Web
  Key `oct` or 32 raw bytes into the Tom Secrets Manager. A private-key file
  is still refused, the service holding AES-256 keys only.
- Depends on `tom_core_secrets_providers` ^1.7.0 and `tom_crypto` ^1.15.0.

## 0.3.0

- **A tenant's own key in the Tom Secrets Manager** (`tenant_keys.dart`, new
  library): `TomTsmKeyEncryptionKey`, the key-encryption-key kind `tsm`
  (`register`). `tom_core_server`'s `TomTenantKeyEncryption` wraps a tenant's
  data key with a key the tenant holds in its tsm server's tenant key service
  (protocol.md 6.33; `TomTenantKekReference(kind: 'tsm', settings: {'key':
  'tsm-key:...'})`), reached with the installation's workload identity (an
  OIDC token or AWS proof; default the token file `TSM_IDENTITY_TOKEN_FILE`).
  The data key's id is bound into what the service wraps. `key_disabled`,
  `key_deleted`, `not_authorized` and `not_found` read as revoked;
  `unavailable`, `rate_limited` and an unreachable service as unreachable.
- `TomTsmKeyImporter`, a `TomKeyImporter` into a tenant's vault through the
  service's wrapped import: `TomTenantKeyGeneration.generate` and
  `recoverInto` put an AES-256 tenant key there, confirmed at once by default.
  Other key types are refused (`secrets.key_import.unsupported_key`).
- Depends on `tom_secrets_client` ^0.3.8 (was ^0.2.19),
  `tom_core_secrets_providers` ^1.6.0 and `tom_crypto` ^1.14.0.
- The local provider's test stand-in and example make their runtime directory
  and socket the user's alone, as `tom_secrets_client` 0.3's check of the
  service requires.

## 0.2.0

- On the secrets port: depends on `tom_core_secrets` ^1.0.0 (the provider
  contract alone, over `tom_core_kernel_base`) in place of `tom_core_server`,
  so the provider brings none of a server's packages.
- **Breaking:** `TomLocalSecretsProvider.fromConfiguration` takes
  `TomSecretsConfiguration? config` (was `TomServerConfigResourceProvider`),
  falling back to `TomSecretsConfiguration.current`, which a Tom server sets
  to its configuration; tests build one with `TomSecretsConfiguration.from`.

## 0.1.0

- `TomLocalSecretsProvider`, the Tom Secrets Manager as a `TomSecretsProvider`
  for Tom servers (`secret:local:<reference>#<field>`), moved here from
  `tom_core_secrets` 0.3.1's `local.dart` unchanged: tom_core depends on no
  Tom Secrets Manager package; a server that wants the provider adds this
  package. The import is `package:tom_secrets_provider/tom_secrets_provider.dart`.
