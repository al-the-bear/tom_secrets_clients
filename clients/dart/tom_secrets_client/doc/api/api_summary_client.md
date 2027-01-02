# Tom Secrets Client API Reference: Client Module

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Classes](#classes)
  - [TomSecretsClient](#tomsecretsclient)
  - [TomSecretsWelcome](#tomsecretswelcome)
  - [TomSecretReference](#tomsecretreference)
  - [TomSecretTarget](#tomsecrettarget)
  - [TomSecretKeyTarget](#tomsecretkeytarget)
  - [TomSecretPathTarget](#tomsecretpathtarget)
  - [TomSecretUuidTarget](#tomsecretuuidtarget)
  - [TomSecretBinding](#tomsecretbinding)
  - [TomSecretValue](#tomsecretvalue)
  - [TomSecretEntry](#tomsecretentry)
  - [TomSecretVersion](#tomsecretversion)
  - [TomSecretsLoginCandidate](#tomsecretslogincandidate)
  - [TomSecretsPasskeyCandidate](#tomsecretspasskeycandidate)
  - [TomSecretsPasskeySignature](#tomsecretspasskeysignature)
  - [TomSecretsPasskeyCreated](#tomsecretspasskeycreated)
  - [TomSecretFile](#tomsecretfile)
  - [TomSecretGenerated](#tomsecretgenerated)
  - [TomSecretPublicHalf](#tomsecretpublichalf)
  - [TomSecretRequestedField](#tomsecretrequestedfield)
  - [TomSecretRequestedFieldKind](#tomsecretrequestedfieldkind)
  - [TomSecretRequested](#tomsecretrequested)
  - [TomSecretFieldStates](#tomsecretfieldstates)
  - [TomSecretRequestMarker](#tomsecretrequestmarker)
  - [TomSecretFingerprint](#tomsecretfingerprint)
  - [TomSecretFingerprintResult](#tomsecretfingerprintresult)
  - [TomSecretFingerprintComparison](#tomsecretfingerprintcomparison)
  - [TomSecretConfig](#tomsecretconfig)
  - [TomSecretVault](#tomsecretvault)
  - [TomSecretRequest](#tomsecretrequest)
  - [TomSecretResult](#tomsecretresult)
  - [TomSecretsEnvVariable](#tomsecretsenvvariable)
  - [TomSecretsEnvPlan](#tomsecretsenvplan)
  - [TomSecretsLoadedProfile](#tomsecretsloadedprofile)
  - [TomSecretsProgress](#tomsecretsprogress)
  - [TomSecretsClientException](#tomsecretsclientexception)
  - [TomSecretsLocation](#tomsecretslocation)
  - [TomSecretsEndpoints](#tomsecretsendpoints)
  - [TomSecretsNoRuntimeDirectory](#tomsecretsnoruntimedirectory)
  - [TomSecretsClientInspector](#tomsecretsclientinspector)
  - [TomSecretsSystemClientInspector](#tomsecretssystemclientinspector)
  - [TomSecretsFrame](#tomsecretsframe)
  - [TomSecretsFrameReader](#tomsecretsframereader)
  - [TomSecretsFrameException](#tomsecretsframeexception)
- [Enums](#enums)
  - [TomSecretsErrorKind](#tomsecretserrorkind)
  - [TomSecretEncoding](#tomsecretencoding)
  - [TomSecretsEnvDelivery](#tomsecretsenvdelivery)
  - [TomSecretSource](#tomsecretsource)
  - [TomSecretsPending](#tomsecretspending)
  - [TomSecretsEndpointKind](#tomsecretsendpointkind)
- [Typedefs](#typedefs)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The client module is `package:tom_secrets_client/tom_secrets_client.dart`:
what a program imports to read secrets from the local secrets service. It
finds the service (`discoverTomSecrets`), speaks the client endpoint of the
protocol over length-prefixed frames, reads secrets with `get`, `getMany`
and `getFile`, and parses and formats secret references. Every failure is a
`TomSecretsClientException` with a `TomSecretsErrorKind`.

---

## Class Hierarchy

```text
Object
├── TomSecretsClient
├── TomSecretsWelcome
├── TomSecretReference
├── TomSecretTarget (sealed)
│   ├── TomSecretKeyTarget
│   ├── TomSecretPathTarget
│   └── TomSecretUuidTarget
├── TomSecretBinding
├── TomSecretValue
├── TomSecretEntry
├── TomSecretVersion
├── TomSecretFile
├── TomSecretGenerated
├── TomSecretPublicHalf
├── TomSecretRequestedField
├── TomSecretRequestedFieldKind
├── TomSecretRequested
├── TomSecretFieldStates
├── TomSecretRequestMarker
├── TomSecretsLoginCandidate
├── TomSecretsPasskeyCandidate
├── TomSecretsPasskeySignature
├── TomSecretsPasskeyCreated
├── TomSecretRequest
├── TomSecretResult
├── TomSecretsEnvVariable
├── TomSecretsEnvPlan
├── TomSecretsLoadedProfile
├── TomSecretsProgress
├── TomSecretsLocation (sealed)
│   ├── TomSecretsEndpoints
│   └── TomSecretsNoRuntimeDirectory
├── TomSecretsFrame
├── TomSecretsFrameReader
└── (implements Exception)
    ├── TomSecretsClientException
    └── TomSecretsFrameException
```

---

## Classes

### TomSecretsClient

A client of the secrets service. One connection, opened by the first call
(or `open`); after `notRunning` or a dropped connection the next call
connects again. Calls may overlap on the connection. The library logs
nothing.

#### Constructors

```dart
TomSecretsClient({
  String? clientName,
  String? clientToken,
  Map<String, String>? environment,
  String? operatingSystem,
  Duration connectTimeout = const Duration(seconds: 10),
  TomSecretsClientInspector? inspector,
})
```

- `clientName`: shown in approval prompts, never trusted; default the
  executable's name.
- `clientToken`: a client token the program was given before, sent in
  every `hello`.
- `environment`, `operatingSystem`: where the service is looked for
  (default the process's).
- `inspector`: what the client measures of the endpoint before it sends
  anything (protocol.md 3.3); default this OS's. For tests that run another
  OS's layout.

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `shared` | `TomSecretsClient` | The process's shared client, created on first use with the defaults |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `connect({String? clientName, String? clientToken, Map<String, String>? environment, String? operatingSystem, Duration connectTimeout, TomSecretsClientInspector? inspector})` | `Future<TomSecretsClient>` | Creates a client and connects it, so a missing service shows at once (`notRunning`) |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `clientName` | `String` | The name `hello` gives the program |
| `clientToken` | `String?` | The client token sent in every `hello` |
| `connectTimeout` | `Duration` | How long connecting and the `welcome` may take |
| `retryWindow` | `Duration` | How long a call is tried again after `not_running` or a dropped connection (protocol.md 6.31) |
| `welcome` | `TomSecretsWelcome?` | The `welcome` of the current connection, or null when not connected |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `open()` | `Future<void>` | Connects, unless a connection is open |
| `close()` | `Future<void>` | Closes the connection; a later call connects again |
| `get(String reference, {String? field, Map<String, String>? dimensions, bool wait = true, Duration? timeout, bool wantClientToken = false, TomSecretsProgressCallback? onProgress, bool waitOnRateLimit = false, String? command, String? purpose})` | `Future<TomSecretValue>` | Reads one secret; the reference is parsed locally first; `wait: false` answers at once (`locked`, or `denied` reason `approval_needed` with the prompt left to the approvers); `timeout` is sent as `timeoutMs`; `wantClientToken` asks for a client token with an "always" approval; `waitOnRateLimit` waits out `rateLimited` and sends again; `command` is the real path of the program the caller starts with the value (`tsm run`; the service believes it only from its own `tsm`, protocol.md 5.2, 7.3); **[D]** `purpose` says why (one line, at most 512 bytes; else `malformed` reason `purpose` before anything is sent): shown in the prompt, written to the audit, never deciding |
| `getMany(List<TomSecretRequest> requests, {bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress, bool waitOnRateLimit = false, String? command, TomSecretsEnvPlan? profile, String? purpose})` | `Future<List<TomSecretResult>>` | Reads 1 to 256 secrets under one approval prompt; results in request order; an empty or too long list is an `ArgumentError`; `command` and `purpose` as for `get`; `profile` names the plan whose values these are (5.9) |
| `resolveProfile(String profile, {Map<String, String> dims})` | `Future<TomSecretsEnvPlan>` | **[D]** The plan of an environment profile, never a value; `unsupported` without the service's feature `profiles` |
| `loadProfile(String profile, {Map<String, String> dims, bool wait, Duration? timeout, TomSecretsProgressCallback? onProgress, bool waitOnRateLimit, String? command, String? purpose})` | `Future<TomSecretsLoadedProfile>` | **[D]** The plan, then every value in one `getMany` naming it (one approval); a profile changed between the two resolved once more |
| `getFile(String reference, {String? field, Map<String, String>? dimensions, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress, String? command, String? purpose})` | `Future<TomSecretFile>` | Reads an attachment or a typed key as bytes over binary frames, checked against its SHA-256; `unsupported` when the service lacks the features `binary` and `getFile`; `command` and `purpose` as for `get` |
| `match(String url, {String? frameUrl, bool wait = true, Duration? timeout})` | `Future<List<TomSecretsLoginCandidate>>` | The login entries of a web page this client's grants cover, never a value (protocol.md 5.5); only for the browser host and the helpers (`denied`, `not_allowed_op` otherwise); `unsupported` when the service lacks the feature `match` |
| `propose({required String url, required String userName, required String password, String? title})` | `Future<void>` | A login for the user to save in the manager app (protocol.md 5.5); only for the browser host with a grant; `unavailable` (`no_app`) with no app attached; `unsupported` when the service lacks the feature `propose` |
| `matchFile(String fileKey, {String? userName, bool pick = false, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress})` | `Future<List<TomSecretsLoginCandidate>>` | **[D]** The logins naming a file by its key (protocol.md 5.5, 5.7), never a value; with `pick` one, picked by the approvers when the grants do not decide; for the helpers only; `malformed` (`fileKey`) for a text that is no file key, before anything is sent; `unsupported` without the features `match` and `fileKeys` |
| `proposeFile({required String fileKey, required String title, required String password, String userName = '', bool toModify = false})` | `Future<bool>` | **[D]** A file's password for the manager app to save, `title` the file's name, `toModify` the password to modify it; answers whether the vaults hold it already (`known`, not passed on); for the helpers holding a grant |
| `rekeyFile(String fromKey, String toKey)` | `Future<int>` | **[D]** Moves a file key to the file's new key on the logins this client's grants cover, the service writing the vaults without a prompt; answers how many changed |
| `generate(String reference, {required String kind, required String purpose, Map<String, Object?> params = const {}, Map<String, String>? dimensions, bool replace = false, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress})` | `Future<TomSecretGenerated>` | **[D]** Has the service make an entry's value (protocol.md 5.10): the reference and a key pair's public half answered, never the value; an approver confirms it (a development vault on a relaxing profile: the grant); `denied` reason `exists` without `replace`; a reference with a field, an unknown kind or a purpose that is no line refused locally (`malformed`); `unsupported` without the feature `generate` |
| `request(String reference, {required List<TomSecretRequestedField> fields, required String purpose, Map<String, String>? dimensions, bool wait = true, Duration? timeout})` | `Future<TomSecretRequested>` | **[D]** Asks the user to fill an entry (protocol.md 5.11): made with the fields empty (an existing entry keeps its values), listed in the apps; answers the reference and the `tsm-entry:` link, never a value; decided by the grant of the reference, none `denied` `not_granted`; a reference with a field, 0 or over 32 fields, a name twice, a purpose that is no line refused locally (`malformed`); `unsupported` without the feature `requests` |
| `entryState(String reference, {Map<String, String>? dimensions, List<String>? fields, bool wait = true, Duration? timeout})` | `Future<TomSecretFieldStates>` | **[D]** Which fields of an entry are set (the ones named, else the requested ones), never a value; who requested it |
| `fingerprints(List<TomSecretRequest> requests, {required String context, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress, String? purpose})` | `Future<List<TomSecretFingerprintResult>>` | **[D]** The fingerprints of the values in `context` (protocol.md 5.12) with their versions, never a value; decided as a `getMany`; a context of two lines or over 256 bytes is `malformed` reason `context` before anything is sent; `unsupported` without the feature `fingerprints` |
| `compareFingerprint(String reference, {required String context, required Object candidate, String? field, Map<String, String>? dimensions, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress, String? purpose})` | `Future<TomSecretFingerprintComparison>` | **[D]** Whether `candidate` (a `String`, or bytes sent in base64) is the reference's value in `context`, compared inside the service (its key never leaves it); the value's fingerprint and version too |
| `config(String reference, {Map<String, String>? dimensions, bool wait = true, Duration? timeout, String? purpose})` | `Future<TomSecretConfig>` | **[D]** The plain fields of a configuration entry (protocol.md 5.13), decided by the grants with no prompt; another type is `denied` `not_config`; a reference with a field is `malformed` `ref` before anything is sent; `unsupported` without the feature `config` |
| `vaults({String? realm, bool wait = true, Duration? timeout})` | `Future<List<TomSecretVault>>` | **[D]** The vaults this device serves with their kinds, environments and the realm's security profile (protocol.md 5.14), no entry and no value; to a client holding a grant, no prompt (`denied` `not_granted` otherwise); `unsupported` without the feature `vaults` |
| `passkeys(String url, String rpId, {List<String>? allowCredentials, bool wait = true, Duration? timeout, TomSecretsProgressCallback? onProgress})` | `Future<List<TomSecretsPasskeyCandidate>>` | **[C]** The passkeys of `rpId` for the page `url` this client may use, by name and credential id, never a key (protocol.md 5.8); the browser host only (`denied`, `not_allowed_op` otherwise), a relying party the page may not use `denied` (`rp_id`); `unsupported` when the service lacks the feature `passkey` |
| `passkeyGet({required String url, required String rpId, required String entryId, required List<int> clientDataHash})` | `Future<TomSecretsPasskeySignature>` | **[C]** A sign-in signed by the service with the passkey `entryId` the user picked; `denied` (`not_matched`) for one that is no passkey of the page |
| `passkeyCreate({required String url, required String rpId, required List<int> userId, required String userName, String? displayName, required List<int> algorithms, List<String>? excludeCredentials, Duration? timeout, TomSecretsProgressCallback? onProgress})` | `Future<TomSecretsPasskeyCreated>` | **[C]** A new passkey once the user confirms it in the app, ES256 or Ed25519 by the site's order, kept in a vault before it answers; `denied` (`excluded`, `refused`, `timeout`, `no_approver`), `unsupported` (`algorithm`), `unavailable` (no vault written) |

---

### TomSecretsWelcome

What the service said in `welcome`.

#### Constructors

```dart
const TomSecretsWelcome({
  required int protocol,
  required String serviceVersion,
  required Set<String> features,
  required String host,
  required String platform,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `protocol` | `int` | The protocol version spoken on this connection |
| `serviceVersion` | `String` | The service's version |
| `features` | `Set<String>` | The optional features the service offers |
| `host` | `String` | The service's host name (the current value of the `host` dimension) |
| `platform` | `String` | `macos`, `linux`, `windows`, `ios` or `android` |

---

### TomSecretReference

A parsed reference. `parse` refuses a malformed one with a
`TomSecretsClientException` of kind `malformed` whose `reason` names the
broken rule; `format` gives the canonical form.

#### Constructors

```dart
TomSecretReference({
  List<TomSecretBinding> qualifiers = const [],
  required TomSecretTarget target,
  String field = tomSecretsDefaultField,
  bool fieldGiven = false,
})
```

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `parse(String reference)` | `TomSecretReference` | Parses a reference; throws `malformed` with a `reason` (`empty`, `too_long`, `unclosed_qualifiers`, `bad_binding`, `bad_dimension`, `duplicate_dimension`, `empty_target`, `empty_segment`, `bad_key`, `bad_store`, `bad_uuid`, `reserved_prefix`, `reserved_character`, `control_character`, `bad_escape`, `bad_utf8`) |
| `format(TomSecretReference reference)` | `String` | The canonical text: bindings sorted by dimension name, segments escaped exactly as needed, the uuid in lower case, the field omitted when it is `Password` |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `qualifiers` | `List<TomSecretBinding>` | The bindings in the order written |
| `target` | `TomSecretTarget` | What the reference names |
| `field` | `String` | The effective field: the one written, else `Password` |
| `fieldGiven` | `bool` | Whether the reference wrote `#field` |
| `realm` | `String?` | The realm's local name (protocol.md 4.8), or null: the device's default realm |
| `realmGiven` | `bool` | Whether a prefix or a binding named the realm |
| `canonical` | `String` | The canonical form (`format`) |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | The canonical form |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal qualifiers, target, field and `fieldGiven` |

---

### TomSecretTarget

What a reference names: a key, a path or a uuid reference. Sealed; the
subclasses below are the only ones.

---

### TomSecretKeyTarget

A key: the value of an entry's `tsm.key` field (`telegram.bot_token`).

**Extends:** `TomSecretTarget`

#### Constructors

```dart
const TomSecretKeyTarget(String key)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `key` | `String` | The dotted key |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal keys |

---

### TomSecretPathTarget

A path: a store, the group path below its root group and the entry title,
each segment unescaped.

**Extends:** `TomSecretTarget`

#### Constructors

```dart
TomSecretPathTarget(String store, List<String> segments)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store name |
| `segments` | `List<String>` | The groups below the root group, then the entry title, unescaped |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal store and segments |

---

### TomSecretUuidTarget

A uuid reference: an entry of a store by its KDBX UUID.

**Extends:** `TomSecretTarget`

#### Constructors

```dart
const TomSecretUuidTarget(String store, String uuid)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store name |
| `uuid` | `String` | 32 lower-case hex digits |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal store and uuid |

---

### TomSecretBinding

One binding `<dimension>:<value>` of a reference's qualifiers.

#### Constructors

```dart
const TomSecretBinding(String dimension, String value)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `dimension` | `String` | The dimension name |
| `value` | `String` | Its value, unescaped |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal dimension and value |

---

### TomSecretValue

A secret. Its `toString` never shows it, and `dispose` overwrites its
buffer. A `text` taken out is an immutable Dart string the library cannot
overwrite.

#### Factory Constructors

```dart
factory TomSecretValue.fromMessage(String reference, Map<String, Object?> m)
```

The value of a `value` message (or a `values` result); a message it cannot
read is `internal`.

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reference` | `String` | The reference the value was asked for, as given |
| `encoding` | `TomSecretEncoding` | How the service sent it |
| `entry` | `TomSecretEntry` | The entry it was read from |
| `bound` | `Map<String, String>` | The bindings the winning entry carries |
| `version` | `TomSecretVersion` | The entry's version |
| `expires` | `DateTime?` | The entry's expiry, when it has one; a derived credential's own expiry |
| `derived` | `String?` | `aws` or `github` for a credential derived from a source entry (protocol.md 5.2), null for a stored value |
| `clientToken` | `String?` | The client token the service granted; the caller's to keep |
| `isDisposed` | `bool` | Whether `dispose` was called |
| `text` | `String` | The value as text; a binary value is refused with a `StateError` |
| `bytes` | `Uint8List` | The value as bytes: a view of the buffer `dispose` overwrites |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `dispose()` | `void` | Overwrites the buffer with zeros; the value cannot be read afterwards |
| `toString()` | `String` | `TomSecretValue(<reference>: ***)` |

---

### TomSecretEntry

The entry a value was read from.

#### Constructors

```dart
const TomSecretEntry({
  required String store,
  required String uuid,
  required TomSecretSource source,
  required DateTime fetchedAt,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store holding it |
| `uuid` | `String` | Its KDBX UUID |
| `source` | `TomSecretSource` | Where the service read it from |
| `fetchedAt` | `DateTime` | The last successful fetch of the store |
| `realm` | `String?` | The realm it was read in (protocol.md 4.8), or null when the service named none |

---

### TomSecretVersion

The entry's last modification and the store file revision it was read
from; a caller caching a value compares it to see a change.

#### Constructors

```dart
const TomSecretVersion({required DateTime modified, required String revision})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `modified` | `DateTime` | The entry's last modification |
| `revision` | `String` | The store file revision it was read from |

#### Operators

| Operator | Return Type | Description |
| --- | --- | --- |
| `operator ==(Object other)` | `bool` | Equal modification time and revision |

---

### TomSecretsLoginCandidate

A login entry `match` found for a page: never a value.

#### Constructors

```dart
const TomSecretsLoginCandidate({required String entryId, required String title, required String userName, required String matchedUrl, required bool hasTotp, String? realm})
factory TomSecretsLoginCandidate.fromJson(Map<String, Object?> json)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entryId` | `String` | The entry as a uuid reference (`store/~<32 hex>`): what a fill reads with `get` |
| `title` | `String` | The entry's title |
| `userName` | `String` | Its user name |
| `matchedUrl` | `String` | The entry URL that matched, as written |
| `hasTotp` | `bool` | Whether it carries a TOTP secret |
| `realm` | `String?` | **[D]** The realm of the entry on a device with further realms (protocol.md 6.15); a further realm's `entryId` is prefixed `<realm>:` |

---

### TomSecretsPasskeyCandidate

**[C]** A passkey of a page (`passkeyCandidates`): its entry, names and credential id; never its key.

#### Constructors

```dart
const TomSecretsPasskeyCandidate({required String entryId, required String title, required String userName, required String credentialId, String? realm})
factory TomSecretsPasskeyCandidate.fromJson(Map<String, Object?> json)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entryId` | `String` | The entry as a uuid reference (`store/~<32 hex>`): what `passkeyGet` names |
| `title` | `String` | The entry's title |
| `userName` | `String` | The passkey's user name |
| `credentialId` | `String` | The credential id (base64url, no padding) |
| `realm` | `String?` | **[D]** The realm of the passkey (protocol.md 6.15) |

---

### TomSecretsPasskeySignature

**[C]** A sign-in signed with a passkey (`passkeyAssertion`); every byte value base64url without padding.

#### Constructors

```dart
const TomSecretsPasskeySignature({required String credentialId, required String authenticatorData, required String signature, String? userHandle})
factory TomSecretsPasskeySignature.fromJson(Map<String, Object?> json)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `credentialId` | `String` | The credential id |
| `authenticatorData` | `String` | The authenticator data |
| `signature` | `String` | The signature over the authenticator data and the client data hash |
| `userHandle` | `String?` | The user handle, when the passkey has one |

---

### TomSecretsPasskeyCreated

**[C]** A passkey just made and kept (`passkeyCreated`); every byte value base64url without padding.

#### Constructors

```dart
const TomSecretsPasskeyCreated({required String credentialId, required String authenticatorData, required String attestationObject, required String publicKey, required int publicKeyAlgorithm})
factory TomSecretsPasskeyCreated.fromJson(Map<String, Object?> json)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `credentialId` | `String` | The credential id |
| `authenticatorData` | `String` | The authenticator data with the attested credential |
| `attestationObject` | `String` | The `none` attestation object |
| `publicKey` | `String` | The public key as DER SubjectPublicKeyInfo |
| `publicKeyAlgorithm` | `int` | Its COSE algorithm (`-7` ES256, `-8` Ed25519) |

---

### TomSecretFile

What a `getFile` answers: an attachment or a typed key as bytes.

#### Constructors

```dart
TomSecretFile(String reference, String name, Uint8List bytes)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reference` | `String` | The reference it was asked for |
| `name` | `String` | The attachment's name |
| `size` | `int` | Its size in bytes |
| `bytes` | `Uint8List` | A view of the buffer `dispose` overwrites |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `dispose()` | `void` | Overwrites the buffer with zeros |
| `toString()` | `String` | `TomSecretFile(<reference>, <name>: ***)` |

---

### TomSecretGenerated

**[D]** What `generate` answers (protocol.md 5.10): the entry the service made,
never its value.

#### Constructors

```dart
const TomSecretGenerated({required String ref, required String store, required String uuid, required bool replaced, TomSecretPublicHalf? publicHalf})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `ref` | `String` | The entry's canonical reference (its dimensions as qualifiers), what `get` reads it by |
| `store` | `String` | The store |
| `uuid` | `String` | The entry's UUID, 32 lower-case hex digits |
| `replaced` | `bool` | Whether an existing entry got a new value (the old one in its history) |
| `publicHalf` | `TomSecretPublicHalf?` | The public half of a key pair; null for a password or random bytes |

---

### TomSecretPublicHalf

**[D]** The public half of a generated key pair: `format` (`spki-pem`,
`openssh`, `pgp`, `x509-pem`) and `value`.

#### Constructors

```dart
const TomSecretPublicHalf(String format, String value)
```

---

### TomSecretRequestedField

**[D]** A field a program asks the user to fill: `name` (the field or
attachment name), `kind` (`TomSecretRequestedFieldKind`, default `secret`),
`label`, `hint`; `toJson()`.

```dart
const TomSecretRequestedField(String name, {TomSecretRequestedFieldKind kind = TomSecretRequestedFieldKind.secret, String? label, String? hint})
```

---

### TomSecretRequestedFieldKind

**[D]** What a requested field holds: `text`, `secret`, `file` (an attachment
of the field's name).

---

### TomSecretRequested

**[D]** What `request` answers: `ref`, `store`, `uuid`, `link` (`tsm-entry:`),
`existed`.

---

### TomSecretFieldStates

**[D]** What `entryState` answers: `ref`, `store`, `uuid`, `fields` (name →
set), `requested` (`TomSecretRequestMarker?`), `allSet`.

---

### TomSecretRequestMarker

**[D]** Who requested an entry: `program` (as measured), `client`, `purpose`,
`at`.

---

### TomSecretFingerprint

**[D]** A value's fingerprint in a context (protocol.md 5.12): `reference`,
`fingerprint` (`tsmfp1:<64 hex>`), `store`, `uuid`, `realm`, `version`
(`TomSecretVersion`: a changed value has a new one). Never the value.

---

### TomSecretFingerprintResult

**[D]** One result of `fingerprints`: `value` (`TomSecretFingerprint?`) or
`error` (`TomSecretsClientException?`).

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretFingerprintResult.fingerprint(value)` | const | A fingerprint. |
| `TomSecretFingerprintResult.error(error)` | const | An error. |

---

### TomSecretFingerprintComparison

**[D]** What `compareFingerprint` answers: `same` (whether the candidate is
the value) and `fingerprint` (`TomSecretFingerprint`, the value's).

---

### TomSecretConfig

**[D]** What `config` answers (protocol.md 5.13): `ref`, `store`, `uuid`,
`fields` (the configuration entry's plain fields by name), `version`.
Never a secret.

---

### TomSecretVault

**[D]** One vault of `vaults` (protocol.md 5.14): `store`, `realm`, `kind`
(`personal`, `shared`, `system`, `development`), `dimensions` (the
environments it holds, dimension → values), `securityProfile` (its realm's
on this device), `isDevelopment`. No entry and no value.

---

### TomSecretRequest

One reference of a `getMany`.

#### Constructors

```dart
const TomSecretRequest(
  String reference, {
  String? field,
  Map<String, String>? dimensions,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reference` | `String` | The reference |
| `field` | `String?` | The field, when the reference names none |
| `dimensions` | `Map<String, String>?` | Values for dimensions, beside the reference |

---

### TomSecretResult

One result of a `getMany`, in request order: a value or an error.

#### Constructors

```dart
const TomSecretResult.value(TomSecretValue value)
const TomSecretResult.error(TomSecretsClientException error)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `value` | `TomSecretValue?` | The value, or null |
| `error` | `TomSecretsClientException?` | The error, or null |

---

### TomSecretsEnvVariable

**[D]** One variable of an environment profile's plan (protocol.md 5.9):
never a value.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnvVariable({name, reference, delivery, profile, bound})` | constructor | A variable |
| `TomSecretsEnvVariable.fromJson(json)` | factory | From a plan's `variables` member |
| `name` | `String` | The environment variable |
| `reference` | `String` | The reference its value is read from |
| `delivery` | `TomSecretsEnvDelivery` | How it reaches the command |
| `profile` | `String` | The profile (or include) naming it |
| `bound` | `Map<String, String>` | The overlay bindings that won |

---

### TomSecretsEnvPlan

**[D]** A profile's plan as `profile.plan` answers it.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnvPlan({profile, dimensions, description, variables, digest})` | constructor | A plan |
| `TomSecretsEnvPlan.fromJson(json)` | factory | From a `profile.plan` answer |
| `profile` | `String` | The profile's reference |
| `dimensions` | `Map<String, String>` | The dimensions every variable is read under |
| `description` | `String` | The profile's description |
| `variables` | `List<TomSecretsEnvVariable>` | The variables, the includes' first |
| `digest` | `String` | SHA-256 of the plan |
| `request` | `Map<String, Object?>` | The `profile` member of a `getMany` reading its values |

---

### TomSecretsLoadedProfile

**[D]** A profile with its values, one result per variable; `dispose`
overwrites them.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsLoadedProfile(plan, results)` | constructor | A loaded profile |
| `plan` | `TomSecretsEnvPlan` | The plan read |
| `results` | `List<TomSecretResult>` | One per variable, in its order |
| `firstError` | `TomSecretResult?` | The first result that failed, or null |
| `environment` | `Map<String, String>` | The `env` variables' text values by name; a `StateError` when one failed or is binary |
| `dispose()` | `void` | Overwrites every value |

---

### TomSecretsProgress

A progress notice, passed to a call's `onProgress`.

#### Constructors

```dart
const TomSecretsProgress(TomSecretsPending pending, {String? approvalCode})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `pending` | `TomSecretsPending` | Why the request waits |
| `approvalCode` | `String?` | The one-time approval code, on a host with no approver connected |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsProgress(<pending>[, <code>])` |

---

### TomSecretsClientException

A call that failed. Never carries a value or a token.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsClientException(
  TomSecretsErrorKind kind,
  String message, {
  Map<String, Object?>? details,
})
```

#### Factory Constructors

```dart
factory TomSecretsClientException.fromError(Map<String, Object?> error)
```

The exception of a protocol `error` message (or a `values` result).

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `kind` | `TomSecretsErrorKind` | What went wrong |
| `message` | `String` | For people; never a value, a token or a key |
| `details` | `Map<String, Object?>` | `reason`, `candidates`, `retryAfterMs`, `dimensions`, ... |
| `reason` | `String?` | `details['reason']`, when there is one |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsClientException(<kind>[, <reason>]): <message>` |

---

### TomSecretsLocation

Where the service's endpoints are. Sealed: `TomSecretsEndpoints` or
`TomSecretsNoRuntimeDirectory`.

---

### TomSecretsEndpoints

The runtime directory and its endpoint files.

**Extends:** `TomSecretsLocation`

#### Constructors

```dart
const TomSecretsEndpoints({
  required String directory,
  String? clientSocket,
  String? adminSocket,
  String? clientPortFile,
  String? clientTokenFile,
  String? adminPortFile,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `directory` | `String` | The runtime directory |
| `clientSocket` | `String?` | Linux and macOS: the client endpoint's Unix domain socket |
| `adminSocket` | `String?` | Linux and macOS: the admin endpoint's Unix domain socket |
| `clientPortFile` | `String?` | Windows: the client endpoint's port file |
| `clientTokenFile` | `String?` | Windows: the client token of this service start |
| `adminPortFile` | `String?` | Windows: the admin endpoint's port file |

---

### TomSecretsNoRuntimeDirectory

No runtime directory can be named (Windows without `LOCALAPPDATA` and
`USERPROFILE`): the service is `notRunning`.

**Extends:** `TomSecretsLocation`

#### Constructors

```dart
const TomSecretsNoRuntimeDirectory(String reason)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reason` | `String` | `no_runtime_directory` |

---

### TomSecretsClientInspector

What a client measures of the endpoint it is about to use (protocol.md
3.3). `TomSecretsSystemClientInspector` is the default; a test replaces it.

**Abstract interface class.**

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `exists(String path)` | `bool` | Whether the path exists (a link counts, whatever it points to) |
| `lstat(String path)` | `TomSecretsFileFacts?` | The facts of the path itself (`owner`, `mode`, `type`), or null when it cannot be read |
| `ownUser()` | `Object?` | This process's OS user (a number, or a SID string on Windows) |
| `peerUser(Socket socket)` | `Object?` | The OS user of the process at the other end of the connection, or null |

---

### TomSecretsSystemClientInspector

The inspector of this OS: `lstat` through the C library, `SO_PEERCRED`
(Linux), `LOCAL_PEERCRED` (macOS), the owner of the TCP connection's other
end and its token's SID (Windows).

**Implements:** `TomSecretsClientInspector`

#### Constructors

```dart
const TomSecretsSystemClientInspector()
```

---

### TomSecretsFrame

One frame read from a connection.

#### Constructors

```dart
TomSecretsFrame(int type, Uint8List payload)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `type` | `int` | `tomSecretsFrameJson` or `tomSecretsFrameBinary` |
| `payload` | `Uint8List` | The payload bytes |

---

### TomSecretsFrameReader

Splits a byte stream into frames, checking every length against
`maxPayload` before the payload is read and refusing a frame type that is
neither JSON nor (with `binaryAllowed`) binary.

#### Constructors

```dart
TomSecretsFrameReader({required int maxPayload})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `maxPayload` | `int` | The largest payload accepted |
| `binaryAllowed` | `bool` | Whether binary frames were negotiated (both sides named `binary`); settable |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `add(List<int> bytes)` | `List<TomSecretsFrame>` | Adds bytes and returns the frames now complete; throws `TomSecretsFrameException` on an oversized length or a bad type |

---

### TomSecretsFrameException

A frame or payload that breaks the framing rules; the connection is closed.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsFrameException(String message)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What broke the framing rules |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsFrameException: <message>` |

---

## Enums

### TomSecretsErrorKind

What went wrong: the protocol's error kinds plus `notRunning` and
`serviceUntrusted`.

#### Values

| Value | Description |
| --- | --- |
| `locked` | The service is locked and no unlock came in time, or `wait` was false |
| `denied` | The client may not have this, or the connection was refused |
| `notFound` | No candidate, or the winning entry lacks the field |
| `ambiguous` | Several candidates rank equal (`details['candidates']`) |
| `needsUnlock` | The store holding the answer could not be reopened since its key changed |
| `unavailable` | The store could not be fetched and no copy of it is held |
| `offline` | Admin only: a fetch failed for a network reason |
| `tokenExpired` | Admin only: GitHub refused the token |
| `malformed` | A frame, reference, binding or request cannot be read (`details['reason']`) |
| `timeout` | An approval was not answered in time |
| `rateLimited` | The identity is held back (`details['retryAfterMs']`) |
| `unsupported` | An unknown request or protocol, or a feature the service does not offer |
| `internal` | A failure of the service, a service that broke the protocol, or an unknown kind |
| `notRunning` | No service: no runtime directory, no socket or port file, an unreadable port file, a refused or dropped connection; sent by nobody |
| `serviceUntrusted` | Something not this user's own is where the service would be (protocol.md 3.3; `details['reason']` `owner`, `mode`, `peer_user`); nothing was sent; sent by nobody |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `wireName` | `String` | The kind as the protocol writes it (`not_found`, `rate_limited`, ...) |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromWire(Object? kind)` | `TomSecretsErrorKind` | The kind of a protocol `kind`; an unknown one is `internal` |

---

### TomSecretEncoding

How the service sent a value.

#### Values

| Value | Description |
| --- | --- |
| `utf8` | Text |
| `base64` | Bytes (base64 on the wire) |

---

### TomSecretsEnvDelivery

**[D]** How a profile's variable reaches the command; `wireName`, `of(name)`.

| Value | Description |
| --- | --- |
| `env` | In the environment |
| `file` | A temporary file only the user reads, its path in the variable |
| `pipe` | A named pipe served once, its path in the variable (Linux, macOS) |

---

### TomSecretSource

Where a value came from.

#### Values

| Value | Description |
| --- | --- |
| `github` | Fetched from GitHub in this refresh cycle |
| `file` | Read from a `file:` vault on the local disk in this refresh cycle |
| `cache` | The copy the service holds (in memory, or its offline cache) while the store cannot be fetched |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromWire(Object? name)` | `TomSecretSource` | The source a protocol `source` names; an unknown one is `cache` |

---

### TomSecretsPending

Why a request waits.

#### Values

| Value | Description |
| --- | --- |
| `unlock` | The service is locked and an admin was told |
| `approval` | The request went to approval |

---

### TomSecretsEndpointKind

Which endpoint a program looks for in the candidate runtime directories
(protocol.md 3.1).

#### Values

| Value | Description |
| --- | --- |
| `client` | The client endpoint (`client.sock`, Windows `client.port`) |
| `admin` | The admin endpoint (`admin.sock`, Windows `admin.port`) |

---

## Typedefs

| Typedef | Definition | Description |
| --- | --- | --- |
| `TomSecretsProgressCallback` | `void Function(TomSecretsProgress progress)` | Receives the progress notices of a waiting request |

---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsClientVersion` | `String` | The library's version, sent in `hello` |
| `tomSecretsProtocol` | `int` | The protocol version this library speaks (1) |
| `tomSecretsClientFeatures` | `List<String>` | The features this library takes: `binary`, `getFile`, `match`, `propose`, `passkey`, `realms`, `profiles`, `fileKeys`, `generate`, `requests`, `fingerprints`, `config`, `vaults` |
| `tomSecretsGenerationKinds` | `List<String>` | **[D]** The kinds `generate` makes: `password`, `random`, `ed25519`, `rsa`, `ec`, `ssh`, `pgp`, `android-keystore`, `x509-self-signed`, `release-key` |
| `tomSecretsEntryLinkScheme` | `String` | **[D]** `tsm-entry`: the scheme of a link that opens an entry in the app |
| `tomSecretsFileKeyPrefix` | `String` | **[D]** What every file key begins with: `tom-file:sha256:` (protocol.md 5.7) |
| `tomSecretsOfficeModifyPasswordField` | `String` | **[D]** The entry field holding an office file's password to modify: `OfficeModifyPassword` |
| `tomSecretsMaxGetMany` | `int` | The most references one `getMany` carries (256) |
| `tomSecretsDefaultField` | `String` | The field a reference without `#field` names (`Password`) |
| `tomSecretsMaxReferenceBytes` | `int` | The longest reference, in bytes of UTF-8 (1024) |
| `tomSecretsMaxRealmBytes` | `int` | The longest realm name, in bytes (64, protocol.md 4.8) |
| `tomSecretsDefaultRetryWindow` | `Duration` | How long a call is tried again after `not_running` or a dropped connection by default (10 seconds, protocol.md 6.31) |
| `tomSecretsFrameJson` | `int` | Frame type of a JSON payload (0) |
| `tomSecretsFrameBinary` | `int` | Frame type of a binary chunk (1) |
| `tomSecretsMaxRequestPayload` | `int` | The largest payload of a frame sent to the service (64 KiB) |
| `tomSecretsMaxAnswerPayload` | `int` | The largest payload of a frame sent by the service (1 MiB) |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `discoverTomSecrets` | `TomSecretsLocation discoverTomSecrets({required String operatingSystem, required Map<String, String> environment, int? Function()? uid, TomSecretsEndpointKind? lookFor, TomLocalFileFacts? Function(String path)? lstat})` | The location of the service for an OS (`linux`, `macos`, `windows`; others as `linux`) and environment: without `lookFor` the first candidate runtime directory (where a service binds), with it the first holding that endpoint, else the first; `uid` is needed only for the `/run/user/<uid>` and `/tmp/tsm-<uid>` candidates, `lstat` reads a path itself (tests) |
| `tomSecretsRuntimeCandidates` | `List<String> tomSecretsRuntimeCandidates({required String operatingSystem, required Map<String, String> environment, int? Function()? uid, TomLocalFileFacts? Function(String path)? lstat})` | The candidate runtime directories in order (protocol.md 3.1) |
| `readTomSecretsPortFile` | `int? readTomSecretsPortFile(String text)` | The port of a port file's text (decimal 1-65535, at most one trailing LF or CR LF), or null when unreadable |
| `currentUid` | `int? currentUid()` | The numeric id of the process's user (POSIX `getuid`); null on Windows |
| `tomSecretsFileKey` | `String tomSecretsFileKey(List<int> bytes)` | **[D]** The key of the file whose bytes are `bytes`: `tom-file:sha256:` and their SHA-256 in lower-case hex (protocol.md 5.7) |
| `tomSecretsEntryLink` | `String tomSecretsEntryLink(String store, String uuid, {String? realm})` | **[D]** The link that opens an entry in the app: `tsm-entry:[<realm>:]<store>/~<uuid>` |
| `tomSecretsEntryLinkReference` | `String? tomSecretsEntryLinkReference(String link)` | **[D]** The uuid reference a `tsm-entry:` link names, or null |
| `tomSecretsIsFileKey` | `bool tomSecretsIsFileKey(String text)` | **[D]** Whether `text` is a file key: the prefix and 64 lower-case hex digits, nothing else |
| `tomSecretsJsonPayload` | `Uint8List tomSecretsJsonPayload(Map<String, Object?> message)` | The compact UTF-8 JSON of a message |
| `tomSecretsEncodeFrame` | `Uint8List tomSecretsEncodeFrame(int type, List<int> payload)` | A frame: payload length (4 bytes big-endian), type, payload |
| `tomSecretsJsonFrame` | `Uint8List tomSecretsJsonFrame(Map<String, Object?> message)` | The JSON frame of a message |
| `tomSecretsDecodePayload` | `Map<String, Object?> tomSecretsDecodePayload(List<int> payload)` | The message of a JSON payload; throws `TomSecretsFrameException` when it is empty, not UTF-8, BOM-prefixed, not JSON, not an object, has a duplicate member or no string `op` |
