# Tom Secrets Client API Reference: Key Service Module

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

`package:tom_secrets_client/key_service.dart`: the client of the tenant key
service on a tsm server (protocol.md 6.33). A tenant keeps its own AES-256
key-encryption keys on the server; a program proving a workload identity
the tenant trusts wraps, unwraps, reads, rotates and imports them. Tom UAM
uses it for its tenants' own keys ("bring your own key").

## Table of Contents

- [Overview](#overview)
- [Classes](#classes)
  - [TomSecretsKeyServiceClient](#tomsecretskeyserviceclient)
  - [TomSecretsKeyReference](#tomsecretskeyreference)
  - [TomSecretsKeyServiceCredential](#tomsecretskeyservicecredential)
  - [TomSecretsOidcToken](#tomsecretsoidctoken)
  - [TomSecretsOidcTokenFile](#tomsecretsoidctokenfile)
  - [TomSecretsAwsProof](#tomsecretsawsproof)
  - [TomSecretsKeyServiceException](#tomsecretskeyserviceexception)
  - [TomSecretsKeyMetadata](#tomsecretskeymetadata)
  - [TomSecretsKeyImportKey](#tomsecretskeyimportkey)
- [Enums](#enums)
  - [TomSecretsKeyServiceErrorKind](#tomsecretskeyserviceerrorkind)
- [Typedefs](#typedefs)

## Overview

Source: `lib/key_service.dart` (one library). Every request is one `POST
/v1/keys` with the credential's `Authorization` header and the caller's
request id (`X-Request-Id`), bounded by a connect timeout (5 s) and a call
timeout (10 s). The import wraps the material with tom_crypto's
`TomRsaAesKeyWrap` (CKM_RSA_AES_KEY_WRAP, OAEP SHA-256) for the vault's
RSA-3072 import key; it never travels in clear.

| Operation | Grant | Idempotent |
| --- | --- | --- |
| `wrap` | `encrypt` | no: a retry wraps again |
| `unwrap` | `decrypt` | yes |
| `version`, `status` | `read` | yes |
| `rotate` | `rotate` | no: each call a new version |
| `importKey`, `importMaterial`, `confirm`, `discard` | `import` | `importKey`, `confirm` yes |

## Classes

### TomSecretsKeyServiceClient

The client of one tenant's key service on one tsm server.

| Member | Description |
| --- | --- |
| `TomSecretsKeyServiceClient({server, client, credential, connectTimeout, callTimeout, httpClient})` | The key service of `client` on `server`. |
| `TomSecretsKeyServiceClient.of(reference, credential, {connectTimeout, callTimeout})` | From a key reference's server and client. |
| `wrap(key, plaintext, {requestId})` | `TomSecretsWrapped`: the ciphertext and the version used. |
| `unwrap(key, ciphertext, {requestId})` | The plaintext, with whichever version wrapped it. |
| `version(key, {requestId})` | `TomSecretsKeyMetadata`. |
| `status(key, {requestId})` | `enabled`, `disabled`, `deleted` or `pending`. |
| `rotate(key, {requestId})` | The new current version. |
| `importKey(keyOrVault, {requestId})` | `TomSecretsKeyImportKey` of the vault. |
| `importMaterial(keyOrVault, material, {requestId})` | Imports a 32-byte AES-256 key wrapped for the vault's import key; answers `(key, expires)`; the key is pending. |
| `confirm(key, {requestId})` | Enables this principal's pending import. |
| `discard(key, {requestId})` | Discards this principal's pending import. |
| `serverId()` | The server's identity fingerprint (`GET /v1/identity`, read once and kept): the server id an AWS identity proof names. |
| `close()` | Closes its connections. |

A `key` is `<realm>/<vault>/<key>`; `importKey` and `importMaterial` also
take `<realm>/<vault>` for the vault's default key `tenant-key`.

### TomSecretsKeyReference

`tsm-key:https://<server>/<client>/<realm>/<vault>[/<key>]`, Tom UAM's
`keyReference`.

| Member | Description |
| --- | --- |
| `TomSecretsKeyReference.parse(text)` | Throws `FormatException`; http only on loopback. |
| `server`, `client`, `realm`, `vault`, `key` | Its parts (`key` defaults to `tenant-key`). |
| `path` | `<realm>/<vault>/<key>`. |
| `defaultKey` | `tenant-key`. |

### TomSecretsKeyServiceCredential

Interface: `Future<String> authorization()`, the `Authorization` header
asked before every request (nothing is stored).

### TomSecretsOidcToken

`TomSecretsOidcToken(Future<String> Function() token)`: `Bearer <token>`,
an OIDC identity token of an issuer the tenant trusts.

### TomSecretsOidcTokenFile

`TomSecretsOidcTokenFile(path)`: the token read from `path` at each
request (a projected service-account token).

### TomSecretsAwsProof

`TomSecretsAwsProof(Future<String> Function() proof)`: `TSM-AWS <proof>`,
an AWS identity proof made fresh for each request: `proof` answers
`TomAwsIdentityProof.create(credentials:, serverId:, region:)` of
`tom_core_cloud_credentials`, a signed, unsent `sts:GetCallerIdentity`
request naming `serverId` (the client's `serverId()`), signed for a region
the server accepts (`store.awsStsRegions`, default `us-east-1`), with a
random nonce in the signed header `x-tom-nonce` (tom_core_cloud_credentials
1.6.0 and later). Each proof is good once, for five minutes; the nonce makes
two proofs signed in the same second two requests (without it they are the
same request, and the second is refused as replayed).

```dart
final role = TomAwsRoleCredentials();
late final TomSecretsKeyServiceClient keys;
keys = TomSecretsKeyServiceClient.of(
  reference,
  TomSecretsAwsProof(
    () async => TomAwsIdentityProof.create(
      credentials: await role.current(),
      serverId: await keys.serverId(),
    ),
  ),
);
```

### TomSecretsKeyServiceException

| Member | Description |
| --- | --- |
| `kind` | `TomSecretsKeyServiceErrorKind`. |
| `message`, `reason`, `status` | The message, `details.reason` and the HTTP status (null without an answer). |
| `isFatal` | `keyDisabled` or `keyDeleted`. |
| `isRetryable` | `unavailable`, `unreachable` or `rateLimited`. |

### TomSecretsKeyMetadata

`TomSecretsKeyMetadata.fromJson(json)`: `key`, `state`, `current` and
`versions` (`(version, created, state)`, `state` `enabled` or
`destroyed`).

### TomSecretsKeyImportKey

`TomSecretsKeyImportKey.fromJson(json)`: `vault`, `kid`, `jwk` (`kty` RSA, `n`, `e`) and `publicKey`
(pointycastle's `RSAPublicKey`).

## Enums

### TomSecretsKeyServiceErrorKind

| Value | Wire name | Meaning |
| --- | --- | --- |
| `keyDisabled` | `key_disabled` | the tenant disabled (revoked) the key: fatal |
| `keyDeleted` | `key_deleted` | the key is deleted: fatal |
| `keyPending` | `key_pending` | imported, not confirmed yet |
| `notAuthorized` | `not_authorized` | no trust, no grant, or the identity refused |
| `invalidInput` | `invalid_input` | the request cannot be read |
| `notFound` | `not_found` | no such key or realm |
| `unavailable` | `unavailable` | the service cannot serve now (also a proxy's 5xx): retry |
| `rateLimited` | `rate_limited` | too many requests: retry later |
| `unreachable` | `unreachable` | no answer at all (refused, timed out, no TLS): retry |
| `protocol` | `protocol` | an answer this client cannot read |

`wireName` is the kind on the wire; `TomSecretsKeyServiceErrorKind.of(name)`
the kind of a wire name (an unknown one `protocol`).

## Typedefs

| Typedef | Definition |
| --- | --- |
| `TomSecretsWrapped` | `({Uint8List ciphertext, int version})` |
