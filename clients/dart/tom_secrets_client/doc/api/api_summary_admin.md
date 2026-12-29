# Tom Secrets Client API Reference: Admin Module

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Classes](#classes)
  - [TomSecretsAdminClient](#tomsecretsadminclient)
  - [TomSecretsAdminException](#tomsecretsadminexception)
  - [TomSecretsServiceTrust](#tomsecretsservicetrust)
  - [TomSecretsSystemInstall](#tomsecretssysteminstall)
  - [TomSecretsUserInstall](#tomsecretsuserinstall)
  - [The service's identity](#the-services-identity)
  - [TomSecretsEndpointFacts](#tomsecretsendpointfacts)
  - [TomSecretsServicePeer](#tomsecretsservicepeer)
  - [TomSecretsEndpointInspector](#tomsecretsendpointinspector)
  - [TomSecretsAdminKeyring](#tomsecretsadminkeyring)
  - [TomSecretsRuntime](#tomsecretsruntime)
  - [TomSecretsRuntimeException](#tomsecretsruntimeexception)
  - [TomSecretsDataDirectoryState](#tomsecretsdatadirectorystate)
  - [TomSecretsDataDirectoryException](#tomsecretsdatadirectoryexception)
  - [TomSecretsAlreadyRunning](#tomsecretsalreadyrunning)
  - [TomSecretsHandover](#tomsecretshandover)
  - [TomSecretsByteChannel](#tomsecretsbytechannel)
  - [TomSecretsInAppService](#tomsecretsinappservice)
  - [TomSecretsStartResult](#tomsecretsstartresult)
  - [TomSecretsStarted](#tomsecretsstarted)
  - [TomSecretsAlreadyStarted](#tomsecretsalreadystarted)
  - [TomSecretsStartedBySystem](#tomsecretsstartedbysystem)
  - [TomSecretsStartFailed](#tomsecretsstartfailed)
  - [TomSecretsInvitationHandover](#tomsecretsinvitationhandover)
  - [TomSecretsServiceInvitation](#tomsecretsserviceinvitation)
  - [TomSecretsPairingHandover](#tomsecretspairinghandover)
  - [TomSecretsPairingReport](#tomsecretspairingreport)
  - [TomSecretsPairingModeException](#tomsecretspairingmodeexception)
  - [TomSecretsServicePairing](#tomsecretsservicepairing)
  - [TomSecretsUnlockBundle](#tomsecretsunlockbundle)
  - [TomSecretsBundleException](#tomsecretsbundleexception)
  - [TomSecretsBrowserHosts](#tomsecretsbrowserhosts)
  - [TomSecretsBrowserHostState](#tomsecretsbrowserhoststate)
  - [The keychain's names](#the-keychains-names)
  - [TomSecretsBrowserExtension](#tomsecretsbrowserextension)
  - [TomSecretsRegistry](#tomsecretsregistry)
  - [TomSecretsIntegrationState](#tomsecretsintegrationstate)
  - [TomSecretsIntegrations](#tomsecretsintegrations)
  - [TomSecretsChunkAssembler](#tomsecretschunkassembler)
  - [TomSecretsSettingKey](#tomsecretssettingkey)
- [Enums](#enums)
  - [TomSecretsTransport](#tomsecretstransport)
  - [TomSecretsBrowser](#tomsecretsbrowser)
  - [TomSecretsIntegration](#tomsecretsintegration)
  - [TomSecretsSettingType](#tomsecretssettingtype)
  - [TomSecretsUntrustedReason](#tomsecretsuntrustedreason)
- [Typedefs](#typedefs)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The admin module is `package:tom_secrets_client/admin.dart`: the admin side
of the Tom Secrets Manager's local protocol, used by the manager app, `tsm`
and the service itself. It holds the admin client with its mutual challenge
and `claim`, the check of who answers on the admin endpoint, the runtime
directory, starting the service with its admin-key
handover, the service's pairing mode, the admin keys in the OS keychain,
where the product keeps its data, the keychain names and the layout of the
app's distribution. A program that only reads secrets needs none of it.

---

## Class Hierarchy

```text
Object
├── TomSecretsAdminClient
├── TomSecretsServiceTrust
├── TomSecretsSystemInstall
├── TomSecretsUserInstall
├── TomSecretsIdentityTrust
├── TomSecretsServiceIdentity
├── TomSecretsServicePin
├── TomSecretsIdentityChange
├── TomSecretsIdentityCrypto (interface)
│   └── TomSecretsIdentityHelper
├── TomSecretsServicePins (interface)
│   ├── TomSecretsPinFile
│   └── TomSecretsMemoryPins
├── TomSecretsEndpointFacts
├── TomSecretsServicePeer
├── TomSecretsEndpointInspector (interface)
│   └── TomSecretsSystemEndpointInspector
├── TomSecretsAdminKeyring
├── TomSecretsRuntime
├── TomSecretsHandover
├── TomSecretsStartResult (sealed)
│   ├── TomSecretsStarted
│   ├── TomSecretsAlreadyStarted
│   ├── TomSecretsStartedBySystem
│   └── TomSecretsStartFailed
├── TomSecretsPairingHandover
├── TomSecretsPairingReport
├── TomSecretsServicePairing
├── TomSecretsUnlockBundle
├── TomSecretsChunkAssembler
├── TomSecretsDataDirectoryState
└── (implements Exception)
    ├── TomSecretsAdminException
    ├── TomSecretsRuntimeException
    ├── TomSecretsDataDirectoryException
    ├── TomSecretsAlreadyRunning
    ├── TomSecretsPairingModeException
    └── TomSecretsBundleException
```

---

## Classes

### TomSecretsAdminClient

An authenticated admin connection: requests by id and the pushed events.

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `connect(TomSecretsRuntime runtime, List<int> adminKey, {Map<String, Object?> client = const {'name': 'tsm'}, TomSecretsServiceTrust trust = const TomSecretsServiceTrust()})` | `Future<TomSecretsAdminClient>` | Connects to the admin endpoint, runs the identity exchange and the mutual challenge; throws `service_untrusted` (before anything is sent) when `trust` finds the endpoint is not this user's service or has no pin for it, `service_key_changed` when it presents another identity key than the pinned one, `service_impostor` when the service's proof is wrong, `denied` when the service refuses the key, `not_running` when no service answers |
| `claim(TomSecretsRuntime runtime, {required String password, List<int>? keyFile, Map<String, Object?> client = const {'name': 'tsm'}, TomSecretsServiceTrust trust = const TomSecretsServiceTrust()})` | `Future<(TomSecretsAdminClient, Uint8List)>` | Takes the service over with the master password, sealed to the one-time key the pinned service signed; answers the connection and the new admin key. The claim is sent only to an endpoint `trust` accepts (`service_untrusted` or `service_key_changed` otherwise, nothing sent) |
| `checkService(TomSecretsRuntime runtime, {TomSecretsServiceTrust trust = const TomSecretsServiceTrust()})` | `Future<TomSecretsServiceIdentity>` | Checks that the admin endpoint is this user's service and that its identity key is the one pinned; sends nothing secret: what an admin does before it asks for the master password of a `claim`. Throws `not_running`, `service_untrusted` or `service_key_changed` |
| `overChannel(TomSecretsByteChannel channel, List<int> adminKey, {required List<int> identity, required TomSecretsIdentityCrypto crypto, Map<String, Object?> client = const {'name': 'tom_secrets_app'}})` | `Future<TomSecretsAdminClient>` | The admin exchange over a byte channel the app holds alone, an in-app service's standard input and output (protocol.md 6.7): the service must present `identity`, the key its status line named (`service_key_changed` otherwise, nothing more sent), and prove the admin key |
| `presentedIdentity(TomSecretsRuntime runtime, {TomSecretsServiceTrust trust = const TomSecretsServiceTrust()})` | `Future<TomSecretsServiceIdentity>` | The identity the service presents, its signature checked, whatever is pinned: what `tsm trust` compares with the words the user gives |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `serviceStart` | `int` | The service's start time (0 on a connection that claimed the service) |
| `events` | `Stream<Map<String, Object?>>` | The pushed events, after a `subscribe` request |
| `isClosed` | `bool` | Whether the connection has ended |
| `sendsChunked` | `bool` | Whether the service offered chunked members (protocol.md 2.7): a request over the request limit is then sent chunked |
| `realm` | `String?` | **[D]** The realm every request of this connection names when it names none itself (protocol.md 6.15): a further realm's requests go to its engine; null the default realm; settable |
| `claimed` | `bool` | Whether this connection claimed the service: the master password was proved at the claim, and it has no bundle key (sends no sealed fields) |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `request(String op, [Map<String, Object?> fields = const {}, void Function(int sent, int total)? onProgress])` | `Future<Map<String, Object?>>` | Sends an admin request with an id; a request that goes in chunks reports `onProgress` as it is written (the bytes handed to the OS so far and in all, about every 256 KiB) (its large members as chunks when it exceeds the request limit and the service offers them); answers the answer, or throws `TomSecretsAdminException` for an `error`, and `closed` at once on a connection that has ended |
| `unlock(String password, {List<int>? keyFile, String? repositoryKey, String? realm})` | `Future<void>` | Unlocks with the master password (and key file); `repositoryKey` is the emergency sheet's repository or recovery key where the device lost it (`needs_key`); `realm` a further realm, with its own master password (protocol.md 6.15) |
| `unlockServer({String? realm})` | `Future<void>` | Unlocks a service in server mode (protocol.md 6.11, `status.mode` `server`): no master password; the service opens its key file with its device key |
| `unlockWithBundle(String vault, TomSecretsUnlockBundle bundle, {String? realm})` | `Future<void>` | Unlocks a store (the primary: the service) with the OS unlock's key bundle, sealed under this connection's bundle key (protocol.md 6.4); `unsupported` on a connection that claimed the service |
| `realms()` | `Future<List<Map<String, Object?>>>` | **[D]** The device's realms (`realm.list`, protocol.md 6.15): `name`, `uid`, `kind`, `locator`, `default`, `locked` |
| `realmAdd(String name, String primary, {required String password, List<int>? keyFile, String? repositoryKey, String? token})` | `Future<void>` | **[D]** Adds an existing `file:` or `github:` primary as the further realm `name`, unlocked with its password (`realm.add`); a taken name is `denied` `exists`, a wrong password `bad_password`, and nothing stays |
| `realmCreate(String name, String primary, {required String password, String? token})` | `Future<String>` | **[D]** Creates a new empty primary with a new realm uid and adds it (`realm.create`); answers the uid |
| `realmRemove(String realm, {required String password})` | `Future<void>` | **[D]** Forgets a further realm after its master password (`realm.remove`); the primary stays |
| `realmRename(String realm, String to)` | `Future<void>` | **[D]** Renames a further realm (`realm.rename`) |
| `realmPair(String code, {name, address, port, relay, relayToken, relayApi, password, approvalLink, server})` | `Future<Map<String, Object?>>` | **[D]** Receives a pairing into a further realm (`realm.pair`, protocol.md 9.8): named `name` or the giver's name for it; a server's bundle in server mode, left locked |
| `realmLeave(String realm, {required String password})` | `Future<void>` | **[D]** Leaves a further realm (`realm.leave`): its revocation written for its approvers, the realm forgotten here |
| `realmDefault(String realm)` | `Future<bool>` | **[D]** Makes a realm the default (`realm.default`); answers whether the service stops, to be started again |
| `inviteServer(String link, {String? address})` | `Future<Map<String, Object?>>` | **[D]** The server an invitation link names (`invite.server`, protocol.md 6.19): `{server, words}`, its identity key checked against the link; nothing redeemed |
| `inviteRedeem(String link, {required String code, required String name, required String password, Map<String, Object?>? create, String? token, String? address})` | `Future<Map<String, Object?>>` | **[D]** Redeems a tsm server's invitation into the realm `name` (`invite.redeem`, protocol.md 6.19): `{realm, client, server, words}`; a wrong code is `denied` `code` with `left` |
| `inviteAdmission(String invitation, {required String code, required String name, Map<String, Object?>? create, String? token})` | `Future<Map<String, Object?>>` | **[D]** Writes the admission request of an invitation file (`invite.admission`, protocol.md 6.23): `{file, name, invitation, words}` |
| `inviteImport(String file, {required String code, required String password, String? invitation, String? address})` | `Future<Map<String, Object?>>` | **[D]** Imports the admission answer with the code typed again (`invite.import`): the realm added under the name its request kept |
| `requestSealed(String op, {Map<String, Object?> fields, Map<String, List<int>> sealed, List<String> open})` | `Future<Map<String, Object?>>` | Sends `op` with the secrets `sealed` under this connection's bundle key (the quick unlock's PIN and token, protocol.md 6.4); the answer's fields named in `open` come back opened, as bytes; `unsupported` on a connection that claimed the service |
| `close()` | `Future<void>` | Ends the connection |

---

### TomSecretsAdminException

The admin endpoint refused or broke the conversation.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsAdminException(
  String kind,
  String message, {
  Map<String, Object?> details = const {},
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `kind` | `String` | The error kind (`denied`, `locked`, ...) or `closed`, `not_running`, `service_impostor`, `service_untrusted` (the endpoint is not this user's service: `details.reason` `owner`, `mode`, `peer_user` or `peer_executable`; nothing was sent) |
| `message` | `String` | What happened |
| `details` | `Map<String, Object?>` | The error's details |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsAdminException(<kind>): <message>` |

---

### TomSecretsServiceTrust

The check an admin connection runs before it sends anything (protocol.md
6.0): the runtime directory and the admin socket are this user's alone, the
process answering runs as this user and is the service executable expected.

```dart
const TomSecretsServiceTrust({
  Set<String>? executables,
  TomSecretsEndpointInspector inspector =
      const TomSecretsSystemEndpointInspector(),
  TomSecretsIdentityTrust? identity,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `executables` | `Set<String>?` | The service executables expected, as real paths; null: `tomSecretsExpectedServiceExecutables()` of this process |
| `inspector` | `TomSecretsEndpointInspector` | Reads the endpoint |
| `expected` | `Set<String>` | The executables expected |
| `identity` | `TomSecretsIdentityTrust?` | What the service's identity key is checked with; null: `fallbackIdentity` |
| `fallbackIdentity` | `static TomSecretsIdentityTrust?` | The identity check of a process that sets its admin connections up in one place; without either, an admin connection is refused (`unpinned`) |
| `identityTrust` | `TomSecretsIdentityTrust?` | The identity check that holds |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `judgeFiles(TomSecretsEndpointFacts facts)` | `TomSecretsUntrusted?` | Why the endpoint's files are not trusted, or null |
| `judgePeer(TomSecretsEndpointFacts facts)` | `TomSecretsUntrusted?` | Why the process answering is not trusted, or null |

---

### TomSecretsSystemInstall

The system install of the service on a shared server (`tsm install
--system`) as its record says: on Linux `/etc/tom-secrets-manager/system.json`
(the service set-group-ID to `tsm-identity`, run by each user), on Windows
`%ProgramData%\Tom Secrets Manager\system.json` (one Windows service per
user under the virtual account `NT SERVICE\TomSecrets-<user SID>`, its
setup in a folder only that account and SYSTEM reach).

```dart
const TomSecretsSystemInstall({
  required String prefix,
  required String version,
  required DateTime installed,
  String group = tomSecretsSystemGroup,
  String identityDirectory = tomSecretsSystemIdentityDirectory,
  bool windows = false,
  List<TomSecretsSystemUser> users = const [],
})
```

| Member | Type | Description |
| --- | --- | --- |
| `read({String? path, bool requireRoot = true})` | `static TomSecretsSystemInstall?` | The record of this machine, only when the administrators alone may write it: Linux root's and not writable by group or others; Windows the record and its folder owned and writable only by Administrators, SYSTEM or TrustedInstaller (read by SID) |
| `fromJson(Object? json)` | `static TomSecretsSystemInstall?` | From the record's JSON |
| `serviceExecutable`, `tsmExecutable` | `String` | `<prefix>/bin/tom_secrets_service`, `<prefix>/bin/tsm`; on Windows `<prefix>\bin\tom_secrets_service.exe`, `<prefix>\bin\tsm.exe` |
| `hostExecutable` | `String` | Windows: the service host, `<prefix>\bin\tom-secrets-service-host.exe` |
| `windows` | `bool` | Windows: one service per user |
| `users` | `List<TomSecretsSystemUser>` | Windows: the users served |
| `userFor(Object? sid)` | `TomSecretsSystemUser?` | Windows: the entry of that user |
| `userOfService(Object? serviceSid)` | `TomSecretsSystemUser?` | Windows: the entry whose service runs as that account |
| `prefix`, `version`, `installed`, `group`, `identityDirectory` | | What the record says |
| `toJson()` | `Map<String, Object?>` | The record |

Constants: `tomSecretsSystemGroup` (`tsm-identity`), `tomSecretsSystemPrefix`
(`/opt/tom-secrets-manager`), `tomSecretsSystemIdentityDirectory`
(`/var/lib/tom-secrets-manager/identity`), `tomSecretsSystemRecord`,
`tomSecretsSystemTsmLink` (`/usr/local/bin/tsm`).

---

### TomSecretsSystemUser

A user a Windows system install serves: the Windows service made for the
user, its account and where its data and the user's runtime directory are.

```dart
TomSecretsSystemUser({
  required String sid,
  required String name,
  required String dataDirectory,
  required String runtimeDirectory,
})
```

| Member | Type | Description |
| --- | --- | --- |
| `fromJson(Object? json)` | `static TomSecretsSystemUser?` | From the record's JSON |
| `sid`, `name` | `String` | The user's SID and account name |
| `dataDirectory` | `String` | The data directory of the user's service, its account's and SYSTEM's alone |
| `runtimeDirectory` | `String` | The user's runtime directory, which the service's account may write |
| `service` | `String` | The Windows service's name, `TomSecrets-<sid>` |
| `account` | `String` | `NT SERVICE\<service>` |
| `serviceSid` | `String` | The SID of that account |
| `bootstrapPath` | `String` | `<dataDirectory>\bootstrap.yaml` |
| `keyStorePath` | `String` | `<dataDirectory>\keys.json`: the service's key store |
| `toJson()` | `Map<String, Object?>` | The record's entry |

---

### TomSecretsUserInstall

The service installed on its own for one user (`tsm install`): the
command-line tools copied into a folder of the user's and started at login,
so the service keeps running when the app quits, is ended or is updated.

| Platform | Folder |
| --- | --- |
| macOS | `~/Library/Application Support/TomSecretsManagerService` |
| Windows | `%LOCALAPPDATA%\Programs\TomSecretsManager` |
| Linux | `~/.local/lib/tom-secrets-manager` |

`TSM_INSTALL_DIR` names another folder. The folder's `install.json` records
the version, the time and the programs the installed service admits as
admins (the manager apps, and the `tsm` that installed it).

```dart
const TomSecretsUserInstall({
  required String directory,
  required String version,
  required DateTime installed,
  List<String> apps = const [],
  String? operatingSystem,
})
```

| Member | Type | Description |
| --- | --- | --- |
| `read({Map<String, String>? environment, String? operatingSystem})` | `static TomSecretsUserInstall?` | This user's install, or null when its folder holds no service |
| `serviceExecutable`, `tsmExecutable` | `String` | `<folder>/bin/tom_secrets_service`, `<folder>/bin/tsm` |
| `recordPath` | `String` | `<folder>/install.json` |
| `directory`, `version`, `installed`, `apps` | | What the record says |
| `withApp(String app)` | `TomSecretsUserInstall` | The install with `app` among the apps it admits |
| `toJson()`, `writeRecord()` | | The record, written into the folder |

Functions: `tomSecretsUserInstallDirectory({environment, operatingSystem})`
(the folder), `tomSecretsSamePackagedApp(String admitted, String exe)`
(whether `exe` is the same packaged Windows app as `admitted` in another
version: an app update stays admitted). Constant:
`tomSecretsUserInstallRecord` (`install.json`).

---

### The service's identity

The identity key of a service (protocol.md 6.1), its pins and the check.

| Class | What |
| --- | --- |
| `TomSecretsIdentityTrust({required pins, required crypto, String? host, bool pinOnFirstUse = false})` | What an admin checks a service's identity with: the `pins`, the primitives `crypto`, the `host` whose service is asked (default this machine's name); `pinOnFirstUse` pins what is met without anyone comparing (a test with its own service only) |
| `TomSecretsServiceIdentity` | What the service presented, its signature checked: `publicKey`, `oneTimeKey`, `transcript` (the bytes it signed), `words` |
| `TomSecretsServicePin` | One pinned service: `host`, `runtime` (null: wherever the host's service answers), `key`, `source`, `at`, `words` |
| `TomSecretsServicePins` | The pins: `all()`, `pin(host, runtime, key, source)` (in place of what was pinned for the two), `remove(host, runtime)` (null: every pin of the host) |
| `TomSecretsPinFile(File file)` | The pin file the app and `tsm` share: JSON, the user's alone |
| `TomSecretsMemoryPins()` | Pins kept in memory |
| `TomSecretsIdentityCrypto` | The two primitives: `verify({publicKey, message, signature, context})` and `encapsulate(publicKey)` |
| `TomSecretsIdentityHelper(String executable, {environment})` | The primitives run by the service executable's helper mode; `close()` ends it |
| `TomSecretsIdentityChange` | A statement of a replaced key: `from` signed `to` (`signature`) |

`TomSecretsPinSource`: `start` (the started process said it), `pairing` (a
pairing or a device record), `trust` (the user compared the words),
`rotation` (the pinned key signed it), `invitation` (**[D]** a tsm server's
key proven by an invitation, kept in the server pin file).
`TomSecretsPinVerdict`: `pinned`,
`rotated`, `unpinned`, `changed`.

| Function or constant | What |
| --- | --- |
| `tomSecretsPinFile({environment, operatingSystem})` | Where the pin file is: `$TSM_CONFIG_DIR/services`, `%APPDATA%\tsm\services` on Windows, else `$XDG_CONFIG_HOME/tsm/services` or `~/.config/tsm/services` |
| `tomSecretsServerPinFile({environment, operatingSystem})` | **[D]** Where the tsm servers' identity keys are pinned: `servers` beside the services' pin file, the same format, each host the server's address |
| `tomSecretsPinsFor(pins, host, runtime)` | The pins that hold for a service: those of the runtime directory, else the host's |
| `tomSecretsPinDevices(pins, devices)` | Pins the service keys the device records of `pair.list` name, for their hosts; removes a revoked device's |
| `tomSecretsJudgeIdentity({pinned, presented, changes, crypto})` | How a presented key stands against the pins |
| `tomSecretsIdentityFingerprint(publicKey)` | The SHA-256 of a public key, lower-case hex |
| `tomSecretsIdentityWords(publicKey)` | The fingerprint as eight words of `tomSecretsIdentityWordList` |
| `tomSecretsIdentityNamedBy(given, publicKey)` | Whether the words or the fingerprint given name the key |
| `tomSecretsIdentityMessage({clientNonce, serviceNonce, serviceStart, oneTimeKey})` | The bytes the service signs |
| `tomSecretsSealClaim(…)`, `tomSecretsOpenClaim(…)` | A claim's secrets sealed for, and opened by, the holder of the one-time key (protocol.md 6.2) |
| `tomSecretsIdentityFeature`, `tomSecretsServiceKeyChanged` | The feature `identity`; the error kind `service_key_changed` |
| `tomSecretsIdentityContext`, `tomSecretsIdentityChangeContext` | The signature contexts |
| `tomSecretsIdentityKeyLength`, `tomSecretsOneTimeKeyLength`, `tomSecretsIdentityNonceLength` | 1,984, 1,216 and 32 bytes |
| `tomSecretsKeyChangedAdvice` | What the user does about a changed key |

---

### TomSecretsEndpointFacts

What was measured of an endpoint: `operatingSystem`, `ownUser`, `ownPid`,
on Linux and macOS the `directory` and `socket` (owner, mode, type; a link
is not followed), on Windows the `directoryGrantees`, and the `peer`.

---

### TomSecretsServicePeer

The process at the other end of the admin connection.

| Property | Type | Description |
| --- | --- | --- |
| `pid` | `int` | Its process id |
| `user` | `Object?` | Its OS user: a number on Linux and macOS, a SID string on Windows; null when it could not be read |
| `executable` | `String?` | Its executable's real path, or null when it could not be read |
| `executableHidden` | `bool` | Whether the OS hides the executable from its own user (Linux, a process that made itself not dumpable, as the service does): it cannot be checked then |

---

### TomSecretsEndpointInspector

Reads the facts of an endpoint: `files(runtime)` before the connection is
opened, `withPeer(facts, socket)` once it is.
`TomSecretsSystemEndpointInspector` is the one of this OS (`stat`;
`SO_PEERCRED` and `/proc` on Linux, `LOCAL_PEERPID`, `LOCAL_PEERCRED` and
`proc_pidpath` on macOS, `icacls`, `GetExtendedTcpTable`, the process
token's SID and `QueryFullProcessImageNameW` on Windows).

---

### TomSecretsAdminKeyring

The admin keys the app and `tsm` keep in the OS keychain, one per start of
the service, and the index of the starts they were kept for. An OS keychain
cannot be listed, so the index is what lets a key whose service is gone be
found and removed. The keychain's own failures pass through.

#### Constructors

```dart
TomSecretsAdminKeyring({
  required Future<String?> Function(String handle) read,
  required Future<void> Function(String handle, String value) write,
  required Future<void> Function(String handle) delete,
})
```

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `keyOf(int start)` | `Future<Uint8List?>` | The admin key kept for the service started at `start`, or null |
| `keep(int start, Uint8List key)` | `Future<void>` | Keeps the key and records the start in the index |
| `forget(int start)` | `Future<void>` | Removes the key of a stopped service and its index entry |
| `pruneOthers(int? running)` | `Future<List<int>>` | Removes every recorded key but the running service's (null: every key); answers the starts whose key was removed |
| `recorded()` | `Future<Set<int>>` | The starts the index records |

---

### TomSecretsRuntime

The runtime directory of this OS user: its check, the single-instance lock
`service.lock`, `service.json` and the endpoint files.

#### Constructors

```dart
TomSecretsRuntime(
  String directory, {
  required TomSecretsTransport transport,
  String? separator,
  Set<String>? windowsGrantees,
})
```

`windowsGrantees`: a Windows system install's service names the SIDs the
user's runtime directory may grant (the user, SYSTEM and the service's
account); the check reads the access list by SID, and a missing directory
is refused (the install makes it).

#### Factory Constructors

```dart
factory TomSecretsRuntime.current({
  Map<String, String>? environment,
  String? operatingSystem,
  TomSecretsEndpointKind? lookFor,
})
```

The runtime directory protocol.md 3.1 names for this process (or the given
environment and OS): without `lookFor` the first candidate, where a service
binds; with it the first candidate holding that endpoint, else the first,
how an admin finds a service started with another environment. Unix sockets
except on Windows, and the paths
joined with the separator of the OS asked for (`\` for `windows`, else
`/`), whatever OS computes them. Throws
`TomSecretsRuntimeException` when no directory can be named.

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `directory` | `String` | The directory |
| `transport` | `TomSecretsTransport` | How the endpoints are offered |
| `separator` | `String` | The path separator the files are joined with (default this platform's) |
| `windowsGrantees` | `Set<String>?` | Windows system install: the SIDs the directory may grant; null: the user's alone |
| `clientSocket` | `String` | `client.sock` |
| `adminSocket` | `String` | `admin.sock` |
| `agentSocket` | `String` | `agent.sock`, the ssh-agent's Unix domain socket (Linux, macOS): what `SSH_AUTH_SOCK` or `IdentityAgent` names |
| `agentPipe` | `String` (static) | The ssh-agent's named pipe on Windows, `\\.\pipe\tsm-ssh-agent` |
| `agentEndpoint` | `String` | Where `ssh` finds the agent on this runtime's OS: the pipe on Windows, else the socket |
| `clientPortFile` | `String` | `client.port` |
| `clientTokenFile` | `String` | `client.token` |
| `adminPortFile` | `String` | `admin.port` |
| `enclaveStatusSocket` | `String` | **[D]** `enclave-status.sock`: where a Nitro enclave's parent answers the enclave's status (Linux, macOS) |
| `lockFile` | `String` | `service.lock` |
| `infoFile` | `String` | `service.json` |
| `inAppLockFile` | `String` | `in-app.lock`: the lock an in-app service holds while it runs (protocol.md 6.7); it opens no endpoint, so this file is how `tsm` and the app know it runs |
| `endpointFiles` | `List<String>` | The endpoint files of the transport, every one a start writes |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `prepare()` | `Future<void>` | Makes the directory the user's alone when missing (mode 0700; on Windows only the user and SYSTEM), then checks it |
| `check()` | `Future<void>` | Checks owner and mode; a directory of someone else, or one others can read, is refused |
| `acquire()` | `Future<void>` | Takes the exclusive single-instance lock; throws `TomSecretsAlreadyRunning` when another service holds it |
| `release()` | `Future<void>` | Releases the lock |
| `acquireInApp()` | `Future<void>` | Takes the in-app lock `in-app.lock` (an in-app service, protocol.md 6.7); throws `TomSecretsAlreadyRunning` when another in-app service holds it |
| `releaseInApp()` | `Future<void>` | Releases the in-app lock |
| `inAppRunning()` | `Future<bool>` | Whether an in-app service of this user runs: its lock is held |
| `removeStaleEndpoints()` | `Future<void>` | Deletes the endpoint files a dead instance left (only after `acquire`) |
| `removeEndpoints()` | `Future<void>` | Deletes the endpoint files and `service.json` (a stop) |
| `writeInfo({required int start, required Map<String, Object?> client, required Map<String, Object?> admin})` | `Future<void>` | Writes `service.json`: PID, start, protocol, the endpoints; no secret |
| `readInfo()` | `Future<Map<String, Object?>?>` | `service.json`, or null |
| `writePort(String path, int port)` | `Future<void>` | Writes a port file |
| `writeToken(String token)` | `Future<void>` | Writes the client token |

---

### TomSecretsRuntimeException

A runtime directory that is not the user's alone, or cannot be made.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsRuntimeException(String message)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsRuntimeException: <message>` |

---

### TomSecretsDataDirectoryState

What `tomSecretsPrepareDataDirectory` did.

#### Constructors

```dart
const TomSecretsDataDirectoryState({required bool created, required int tightened})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `created` | `bool` | Whether the folder was made |
| `tightened` | `int` | How many entries others could reach before (the folder included); 0 when it already was the user's alone |

---

### TomSecretsDataDirectoryException

A data directory that is not the user's alone and cannot be made so.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsDataDirectoryException(String message)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsDataDirectoryException: <message>` |

---

### TomSecretsAlreadyRunning

Another service already holds the lock: the starter attaches to it.

**Implements:** `Exception`

#### Constructors

```dart
TomSecretsAlreadyRunning(Map<String, Object?>? info)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `info` | `Map<String, Object?>?` | `service.json` of the running service, or null |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsAlreadyRunning` |

---

### TomSecretsHandover

The handover line a starting service reads from its standard input: the
admin key, the bootstrap file, the starter's PID.

#### Constructors

```dart
const TomSecretsHandover({
  required Uint8List adminKey,
  required String bootstrap,
  required int starterPid,
})
```

#### Factory Constructors

```dart
factory TomSecretsHandover.parse(String line)
```

From the JSON line; throws `FormatException` when it lacks `adminKey` or
`bootstrap`, or the key is not 32 bytes.

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `adminKey` | `Uint8List` | The admin key |
| `bootstrap` | `String` | The bootstrap file's path |
| `starterPid` | `int` | The starter's PID |
| `inApp` | `bool` | An in-app service (protocol.md 6.7): no endpoint, the admin protocol over its standard input and output |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toLine()` | `String` | The JSON line |

---

### TomSecretsByteChannel

The bytes an admin connection runs over: `input` (a stream), `add`,
`flush`, `destroy`. `TomSecretsSocketByteChannel(Socket)` is the admin
endpoint's socket; `TomSecretsStreamByteChannel(Stream<List<int>> input,
IOSink output, {void Function()? onDestroy})` a child process's standard
output and input, or the service's own standard input and output.

---

### TomSecretsInAppService

An in-app service (protocol.md 6.7) the app started as its child process.

| Member | Type | Description |
| --- | --- | --- |
| `process` | `Process` | The child process |
| `admin` | `TomSecretsAdminClient` | Its admin connection over the process's standard input and output |
| `identity` | `Uint8List` | The identity key its status line named and it proved |
| `exitCode` | `Future<int>` | Completes when it ended |
| `stop({Duration grace = const Duration(seconds: 10)})` | `Future<void>` | Closes the channel (the service ends at the end of its input); kills it after `grace` |

`tomSecretsStartInAppService` answers the sealed `TomSecretsInAppStart`:
`TomSecretsInAppStarted(service)` or `TomSecretsInAppFailed(code,
message)` (the status line's error, `start_failed`, `timeout`,
`service_key_changed`, `service_impostor`).

---

### TomSecretsStartResult

What `tomSecretsStartService` (or `tomSecretsStartSystemService`) found.
Sealed: `TomSecretsStarted`, `TomSecretsAlreadyStarted`,
`TomSecretsStartedBySystem` or `TomSecretsStartFailed`.

---

### TomSecretsStarted

A new service runs with the admin key.

**Extends:** `TomSecretsStartResult`

#### Constructors

```dart
const TomSecretsStarted(Uint8List adminKey, {Uint8List? identity})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `adminKey` | `Uint8List` | The admin key the starter keeps |
| `identity` | `Uint8List?` | The service's public identity key, as it wrote it on its standard output: the starter pins it; null from a service older than the identity key |

---

### TomSecretsAlreadyStarted

A service was already running: attach to it, with the key held or by
`claim`.

**Extends:** `TomSecretsStartResult`

#### Constructors

```dart
const TomSecretsAlreadyStarted()
```

---

### TomSecretsStartedBySystem

Windows: the service control manager started the user's system-installed
service. Nobody holds its admin key: every admin claims it with the master
password, and its identity is pinned by its words.

**Extends:** `TomSecretsStartResult`

```dart
const TomSecretsStartedBySystem(String service)
```

| Property | Type | Description |
| --- | --- | --- |
| `service` | `String` | The Windows service's name |

---

### TomSecretsStartFailed

The service could not start.

**Extends:** `TomSecretsStartResult`

#### Constructors

```dart
const TomSecretsStartFailed(String code, String message)
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `code` | `String` | The failure's code (`runtime`, `device_key`, `handover`, `no_answer`, ...) |
| `message` | `String` | What happened (no secret) |

---

### TomSecretsInvitationHandover

**[D]** The invitation mode's handover line (`tsm invite`, protocol.md 6.19): redeem `link` as `device` (`platform`) for `dataDirectory`, at another `address` of the server when given, creating the first realm `create` (`{realm?, storage, repository?, token?}`) or taking the realm the owner prepared.

**Kind:** `final class`

| Member | Description |
| --- | --- |
| `TomSecretsInvitationHandover({dataDirectory, link, device, platform, address, create, offline, answer, outDirectory})` | A handover; **[D]** `offline` the owner's invitation file to write an admission request for (into `outDirectory`), `answer` an admission answer file to import (protocol.md 6.23). |
| `fromJson(json)` | static: the handover of a line, or null for another mode's. |
| `toLine()` | The handover as its line. |

The lines that follow: `{status: server, fingerprint, words, identity}`; tsm's `{code}` answered `{status: enrolled, client, clientName, realm, storage}` or `{status: error, code: wrong_code, left}` (another code may follow while tries are left); tsm's `{password}` answered `{status: created, locator, record}`. Constants `tomSecretsInvitationWrongCode` (`wrong_code`) and `tomSecretsInvitedRealmsFile` (`invited-realms.json`, the record in the data directory).

---

### TomSecretsServiceInvitation

**[D]** tsm's side of the invitation mode: the service executable started with a handover, its lines read. Typedefs `TomSecretsInvitedServer` (`({fingerprint, words, identity})`) and `TomSecretsInvitationEnrolled` (`({client, clientName, realm, storage})`); failures are `TomSecretsInvitationModeException(code, message, {reason, left})` (`handover`, `has_primary`, `service_impostor`, `unreachable`, `wrong_code`, `closed`, `refused`, `write`, `ended`).

**Kind:** `final class`

| Member | Description |
| --- | --- |
| `start({executable, arguments, handover, environment})` | static: starts the executable and hands it the handover. |
| `server()` | The server, its identity key checked against the link by the service. |
| `redeem(code)` | Redeems with the code the user typed; after `wrong_code` with tries left another may be sent. |
| `request(code)` | **[D]** Offline admission: writes the admission request with the code; answers its path. |
| `create(password)` | Writes the realm's primary under the new master password; answers its `tsm:` locator. |
| `close()` | Ends the service process. |

---

### TomSecretsPairingHandover

The pairing mode's handover line: set the machine up in a data directory by
receiving the pairing at an address and port with the code the giving
machine shows, or **[C]** through a relay (after the address, or alone): a
relay server (`tsm:<url>`), or a GitHub repository with this machine's own
token for it.

#### Constructors

```dart
const TomSecretsPairingHandover({
  required String dataDirectory,
  String? address,
  int? port,
  required String code,
  required String device,
  String? deviceKey,
  String? approvalLink,
  String? relay,
  String? relayToken,
  String? relayApi,
})
```

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromJson(Object? json)` | `TomSecretsPairingHandover?` | The handover in the JSON, or null when it is not a pairing handover; throws `FormatException` for one that misses a member, names neither an address and port nor a relay, a relay that is neither `tsm:` nor `github:`, a GitHub relay without its token, or an `approvalLink` that is no approval link |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `dataDirectory` | `String` | The data directory the machine is set up in |
| `address` | `String?` | The giving machine's address, or null (a relay only) |
| `port` | `int?` | Its pairing window's port, or null (a relay only) |
| `code` | `String` | The code its Pairing screen shows |
| `device` | `String` | This machine's name |
| `deviceKey` | `String?` | Where the device settings container's key is kept, or null (`auto`) |
| `approvalLink` | `String?` | The address this machine's approval link listens on (`address:port`), or null: it goes into the device settings, and the giving machine records it so its service opens the link at once |
| `relay` | `String?` | **[C]** The relay the pairing also goes through, tried after the address: a relay server (`tsm:<url>`) or a GitHub repository (`github:<owner>/<repo>`), or null |
| `relayToken` | `String?` | **[C]** This machine's own token for the relay: a GitHub repository's (it also opens the primary when that is there), or a relay server's instance token (optional). Never a command-line argument |
| `relayApi` | `String?` | **[C]** The GitHub API's URL for the relay, or null (`https://api.github.com`) |
| `keyStore` | `String?` | Windows system install (`tsm pair --system`): the file in the data directory the service's own keys are kept in instead of the user's keychain, or null (the keychain) |
| `server` | `bool` | The machine pairs as a server in server mode (`tsm pair --server`, protocol.md 9.8): a server's bundle, set up without a master password |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toLine()` | `String` | The JSON line |

---

### TomSecretsPairingReport

What a pairing gave, as the pairing mode reports it (no key, no token).

#### Constructors

```dart
const TomSecretsPairingReport({
  required String giver,
  required List<TomSecretsPairedVault> vaults,
  required bool config,
  required List<String> tokens,
})
```

#### Factory Constructors

```dart
factory TomSecretsPairingReport.fromJson(Map<String, Object?> json)
```

From the `received` line.

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `giver` | `String` | The giving device's name |
| `vaults` | `List<TomSecretsPairedVault>` | The vaults it gave |
| `config` | `bool` | Whether it gave the shared configuration |
| `tokens` | `List<String>` | The repositories it gave a token for |
| `hostKeys` | `String?` | A server's pairing: the location of its key file, which the giving device writes; null for a device's |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The `received` line |

---

### TomSecretsPairingModeException

The pairing mode answered an error.

**Implements:** `Exception`

#### Constructors

```dart
const TomSecretsPairingModeException(
  String code,
  String message, {
  String? failure,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `code` | `String` | The error's code (`pairing`, `wrong_password`, `setup`, `handover`, `ended`) |
| `message` | `String` | What happened, for the user |
| `failure` | `String?` | The pairing's failure (`wrongCode`, `refused`, ...) when `code` is `pairing` |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toString()` | `String` | `TomSecretsPairingModeException(<code>): <message>` |

---

### TomSecretsServicePairing

A conversation with the service in its pairing mode, as `tsm pair` drives
it: the service executable runs attached and talks in JSON lines.

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `start({required String executable, List<String> arguments = const [], required TomSecretsPairingHandover handover, Map<String, String>? environment})` | `Future<TomSecretsServicePairing>` | Starts the executable and hands it the handover |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `received()` | `Future<TomSecretsPairingReport>` | Waits for the pairing: what it gave; throws `TomSecretsPairingModeException` (the service has ended then) |
| `setUpServer()` | `Future<String>` | A server's pairing: waits for the machine set up in server mode, no master password; answers the bootstrap file written |
| `setUp(String password)` | `Future<String>` | Sets the machine up with the master password; answers the bootstrap file written. After `wrong_password` another password may be sent |
| `close()` | `Future<int>` | Ends the conversation and the service; answers its exit code |
| `identity` | `Uint8List?` | The public identity key of the service set up, as the pairing mode answered it with `setUp` (said over the pipe of the process started, so it may be pinned); null before |

### TomSecretsUnlockBundle

The key material of one vault's OS unlock (protocol.md 6.4): its composite
key and, for a vault with the outer encryption, its repository key; never
the password text.

| Constructor | Description |
| --- | --- |
| `TomSecretsUnlockBundle({required List<int> compositeKey, String? outerKey})` | A bundle of a 32-byte composite key (a copy is kept) and a repository key |
| `TomSecretsUnlockBundle.decode(List<int> bytes)` | Reads the plaintext `{"v": 1, "compositeKey", "outerKey"?}`; throws `TomSecretsBundleException` |

| Member | Type | Description |
| --- | --- | --- |
| `compositeKey` | `Uint8List` | The composite key |
| `outerKey` | `String?` | The repository key, or null |
| `encode()` | `Uint8List` | The plaintext bytes; the caller wipes them |
| `dispose()` | `void` | Overwrites the composite key |

### TomSecretsBundleException

A sealed bundle did not open, or its plaintext is no bundle; carries no key
material. `message` says what failed.

### TomSecretsBrowserHosts

The browsers' native-messaging manifests of the browser host
`tsm-browser-host` (part-browser), installed per user by the manager app and
checked at every start: `net.tom.secrets.json` in each browser's folder, on
Windows kept under `%LOCALAPPDATA%\TomSecretsManager\NativeMessagingHosts\`
and named by the registry key's default value.

| Constructor | Description |
| --- | --- |
| `TomSecretsBrowserHosts({required String home, required String hostExecutable, bool developmentExtension = false, String? operatingSystem, Map<String, String>? environment, TomSecretsRegistry? registry})` | The manifests in [home] naming [hostExecutable]; the Chromium manifests allow the development extension too only with [developmentExtension] (a development build that turned it on); Windows' `LOCALAPPDATA` and `APPDATA` from [environment]; the registry through `reg.exe` by default |

| Member | Type | Description |
| --- | --- | --- |
| `profileFolder(TomSecretsBrowser b)` | `String` | The browser's profile folder, whose presence offers it |
| `manifestFolder(TomSecretsBrowser b)` | `String` | The folder the browser reads the manifest from |
| `manifestPath(TomSecretsBrowser b)` | `String` | The manifest file |
| `registryKey(TomSecretsBrowser b)` | `String?` | The Windows registry key (`HKCU\Software\…\NativeMessagingHosts\net.tom.secrets`), null elsewhere |
| `manifest(TomSecretsBrowser b)` | `Map<String, Object?>` | `name`, `description`, `path`, `type: stdio`, `allowed_origins` (Chromium) or `allowed_extensions` (Firefox) |
| `state(TomSecretsBrowser b)` | `Future<TomSecretsBrowserHostState>` | Where the host stands for the browser |
| `states()` | `Future<List<TomSecretsBrowserHostState>>` | Every browser's |
| `install(TomSecretsBrowser b)` | `Future<void>` | Writes the manifest (and the registry value); `StateError` for a Flatpak or Snap browser |
| `remove(TomSecretsBrowser b)` | `Future<void>` | Removes the manifest (and the registry key) |
| `repair()` | `Future<List<TomSecretsBrowser>>` | Rewrites each installed manifest that names another host; answers those |

### TomSecretsBrowserHostState

Where the host stands for one browser: `browser`, `present` (its profile
folder exists), `installed`, `current` (names this host and the product's
extensions), `manifest` (the file), `sandboxed` (why a Flatpak or Snap
browser cannot start it, or null), `problems`; `toJson()`.

### The keychain's names

macOS: every program keeps its secrets in **one** generic-password item it
makes itself (`SecItemAdd`), so the item's access list trusts that program
alone (configuration.md, The keychain): the service's
(`tomSecretsServiceKeychainAccount(dataDirectory)`), the manager app's
(`tomSecretsAppKeychainAccount`) and `tsm`'s
(`tomSecretsTsmKeychainAccount`), all under the service name
`tomSecretsKeychainService`. The item, the items an older version made with
the `security` command line and the FFI calls are `tom_core_storage`'s
(`TomMacKeychainItem`, `TomMacLegacyKeychain`, `TomMacKeychain`, in
`package:tom_core_storage/io.dart`); this library only names them, so the
client links no keychain code. `tomSecretsIsOwnKeychainAccount` names the
items the product makes itself (never migrated),
`tomSecretsIsAdminProgramHandle` the app's and `tsm`'s (admin keys, the
remote-admin link key).

The service's items per data directory: `tomSecretsServiceIdentityKeychainAccount(File file)`
(its identity key's item, for the key file `service-identity.json`,
`tomSecretsServiceIdentityFileName`) and
`tomSecretsDataDirectoryKeychainAccounts(dataDirectory)` (that one and
`tomSecretsServiceKeychainAccount`); `tom_secrets_core`'s
`tomSecretsDeleteDataDirectoryKeychainItems` deletes them.

A scratch installation's keychain file: `tomSecretsKeychainVariable`
(`TSM_KEYCHAIN`, the environment variable naming a keychain file the
product's programs keep their items in instead of the login keychain) and
`tomSecretsKeychainFileFor(dataDirectory, {environment})`, the file it
names for a program working on that data directory, or null for the login
keychain; it is honoured only for a data directory other than this user's
default one.

### TomSecretsBrowserExtension

The browser extension that started the browser host, as the browser named
it in the host's command line (`chrome-extension://<id>/`; Firefox's
manifest path and id; `safari-web-extension://<bundle id>`). The host reads
it from its arguments, the service from the arguments it measured of the
host's process (protocol.md 5.5).

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsBrowserExtension(TomSecretsBrowserFamily family, String id)` | constructor | The extension [id] of [family] |
| `fromArguments(List<String> arguments)` | `static TomSecretsBrowserExtension?` | From the host's arguments, or null when they name none |
| `parse(String canonical)` | `static TomSecretsBrowserExtension?` | From `<family>:<id>`, or null |
| `family` | `TomSecretsBrowserFamily` | `chromium`, `firefox` or `safari` (`label` for the user) |
| `id` | `String` | The extension's id |
| `canonical` | `String` | `<family>:<id>`, as a browser grant names it (`exe-from-extension`) |
| `isDevelopment` | `bool` | Whether it is the Chromium development build (its key is public) |
| `admitted({required bool development})` | `bool` | Whether it is the product's: a published Chromium id, the Firefox id, the Safari extension; the development id only with [development] |

### TomSecretsRegistry

The Windows registry as far as the manifests need it: `read(key)` (the
default value, or null), `write(key, value)`, `delete(key)`.
`TomSecretsRegExe` implements it with `reg.exe`.

### TomSecretsIntegrationState

The state of one developer-tool integration (`tsm integrations`, the app's
Settings › Integrations): `integration`, `installed` (its block is in the
tool's file), `current` (it names this machine's own agent endpoint and
helper), `file`, `problems` (in words), `hosts` (the ssh block's host
patterns), **[C]** `profiles` (the AWS block's profile name → reference),
`registries` (the Docker registries `credHelpers` names the helper for)
and `everyRegistry` (`credsStore`); `toJson()` as
`tsm integrations status --json` prints it.

### TomSecretsIntegrations

The integrations of one user on this machine, each written in a marked
block of the tool's file and removed again (nothing outside the block
changes); Docker's JSON has no comments, so its block is the product's own
keys (`credHelpers` entries `tsm`, `credsStore` `tsm`).

#### Constructors

```dart
TomSecretsIntegrations({
  required String home,
  String? agentEndpoint,
  String? tsmExecutable,
  String? operatingSystem,
  String? path,
})
```

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `home` | `String` | The user's home folder |
| `agentEndpoint` | `String?` | Where the service's agent listens (`statusReport.agent`) |
| `tsmExecutable` | `String?` | `tsm`'s executable |
| `operatingSystem` | `String` | The OS the files are for |
| `path` | `String` | The `PATH` git looks for the helper on |
| `sshConfig` | `String` | `~/.ssh/config` |
| `gitConfig` | `String` | `~/.gitconfig` |
| `awsConfig` | `String` | **[C]** `~/.aws/config` |
| `dockerConfig` | `String` | **[C]** `~/.docker/config.json` |
| `helperLink` | `String?` | `git-credential-tsm` beside `tsm` |
| `gitBlock` | `List<String>` (static) | The git block: `[credential]`, `helper = tsm` |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fileOf(integration)` | `String` | The file of an integration |
| `sshBlock({hosts})` | `List<String>` | The ssh block for the host patterns (`Host *` by default) |
| `awsBlock(profiles)` | `List<String>` | **[C]** The AWS block: per profile its section (`[default]` for the default one) and `credential_process = <tsm> aws-credentials <ref>`, each word quoted as botocore splits it (shlex; the Windows rules on Windows) |
| `helperLinkOf(name)` | `String?` | **[C]** The helper `name` (`git-credential-tsm`, `docker-credential-tsm`, `office-credential-tsm`) beside `tsm` |
| `packagedHelperOf(name)` | `String?` | The helper `name` a package put on `PATH` (the Debian package's `/usr/bin`) leading to this `tsm`, taken as it is instead of linked beside it; null on Windows and when there is none |
| `status(integration)` | `Future<TomSecretsIntegrationState>` | The state of an integration |
| `install(integration, {hosts, awsProfiles, dockerRegistries, dockerEveryRegistry})` | `Future<TomSecretsIntegrationState>` | Writes its block (and for git and Docker the helper link; **[D]** for office only the helper link): **[C]** the AWS profiles added to those the block has, the Docker registries to `credHelpers` and with `dockerEveryRegistry` `credsStore`; `StateError` when the endpoint or `tsm` is not known, when AWS has no profile or one is defined outside the block, when Docker has nothing to name or its file is no JSON object |
| `uninstall(integration, {awsProfile, dockerRegistry})` | `Future<TomSecretsIntegrationState>` | Removes its block (and for git and Docker the helper link; **[D]** for office only the link); **[C]** with `awsProfile` or `dockerRegistry` only that one (the link stays while something is left) |
| `repair()` | `Future<List<TomSecretsIntegration>>` | Installs again every installed integration that no longer names this machine's agent, helper or tsm, with the hosts, profiles and registries it has; answers those it repaired |

### TomSecretsChunkAssembler

Puts chunked messages (protocol.md 2.7) back together on the receiving side.

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `isChunked(Map<String, Object?> message)` | `bool` | Whether the message names chunked members |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `begin(Map<String, Object?> message)` | `Map<String, Object?>?` | Starts a message whose members follow as binary frames; answers it whole at once when no bytes follow, else null. Throws `TomSecretsFrameException` for a malformed `chunked` list, a second message of the same id, or more than `tomSecretsMaxChunkedBytes` |
| `add(Uint8List payload)` | `Map<String, Object?>?` | A binary frame's payload (the id, then a chunk); answers the whole message once its last chunk is in. Throws `TomSecretsFrameException` for a chunk of no pending message, more bytes than announced, or a member whose SHA-256 differs |
| `clear()` | `void` | Forgets everything pending (the connection ended) |

### TomSecretsSettingKey

One device setting a person may change (protocol.md 6.3), by its dotted
key; `tomSecretsSettingKeys` lists them all. `tsm settings` and the app
read `key=value` with it.

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `key` | `String` | The dotted key, e.g. `serviceLock.idleSeconds` |
| `type` | `TomSecretsSettingType` | Its type |
| `label` | `String` | Its name for a person, in English (the app's label; `tsm` takes the key) |
| `description` | `String` | What it does, in one line |
| `min`, `max` | `int?` | The range of an integer |
| `choices` | `List<String>` | The words a choice takes |
| `choiceLabels` | `Map<String, String>` | A person's word for each choice, in English |
| `optional` | `bool` | Whether `key=` clears it |
| `domain` | `String` | The values it takes, for the user (`60..604800`, `never\|idle\|osUnlock`) |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `parse(String text)` | `Object?` | The text as this setting's value (null clears an optional one); throws `FormatException` when it is not one |
| `choiceLabel(String value)` | `String` | The person's word for a choice (the value itself when it has none) |

---

### TomSecretsGrantInfo

One grant of the allow list as `grants.list` answers it (protocol.md 7.3).

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGrantInfo(json)` | — | The grant as answered |
| `json` | `Map<String, Object?>` | The grant as answered |
| `id`, `host`, `subject`, `secret`, `decision` | `String` | Its fields |
| `approver` | `String?` | The device that approved it |
| `created`, `expires`, `lastUsed` | `DateTime?` | When it was made, ends, was last used (null: never) |
| `pin` | `Object?` | Its pin as written |
| `pinned` | `bool` | Whether it is pinned |
| `unit` | `String?` | The systemd unit it holds in (protocol.md 7.3), or null |
| `pinHolds` | `bool?` | For the answering host's pinned grant: whether the program is still the one pinned |
| `accepted` | `bool` | Whether its signatures verify for the answering device |
| `kind` | `TomSecretsGrantKind` | The kind of client it names |
| `programs` | `List<String>` | The paths its subject names |
| `store` | `String?` | The store its secret names, or null (`all`, a reference without one) |

### TomSecretsGrantDevice

What a grant filter knows of a device: `host`, `addresses`, `labels`
(its record in the primary); `TomSecretsGrantDevice.fromJson` reads a
`pair.list` record.

### TomSecretsGrantFilter

A selection of grants, the same in the app, in `tsm` and on the wire
(`grants.list {filter}`): every criterion given must hold, one of several
values of a criterion is enough.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGrantFilter({hosts, hostsIn, labels, kinds, program, secret, store, decisions, approver, createdBefore, unusedSince, neverUsed, expiringWithin, pinned, pinBroken, text})` | const | A filter of the criteria given |
| `TomSecretsGrantFilter.fromJson(json)` | factory | The filter as `toJson` writes it; throws `FormatException` for a criterion that does not read |
| `hosts` | `Set<String>` | The hosts the grants hold on |
| `hostsIn` | `List<String>` | Address ranges (CIDR): the grants of the devices with an address in one |
| `labels` | `Set<String>` | Device labels |
| `kinds` | `Set<TomSecretsGrantKind>` | The kinds of client |
| `program` | `String?` | A path prefix the subject names a program, script, folder, command, caller, parent or launcher under |
| `secret` | `String?` | The secret exactly as the grant names it |
| `store` | `String?` | A store: the grants naming it, not the `all` grants |
| `decisions` | `Set<String>` | `allow`, `confirm`, `never` |
| `approver` | `String?` | The device that approved the grant |
| `createdBefore`, `unusedSince` | `DateTime?` | Made before; not used since (never used included) |
| `neverUsed` | `bool` | Never used |
| `expiringWithin` | `Duration?` | Ending within this time from now |
| `pinned` | `bool?` | Pinned or not |
| `pinBroken` | `bool` | Pinned to a program that changed since |
| `text` | `String?` | A text in the id, host, subject or secret |
| `isEmpty`, `needsDevices` | `bool` | Selects every grant; needs the devices' addresses or labels |
| `matches(grant, {devices, required now})` | `bool` | Whether the grant is selected |
| `select(grants, {devices, required now})` | `List<TomSecretsGrantInfo>` | The grants selected |
| `toJson()` | `Map<String, Object?>` | The filter as the wire carries it |

### Alerts on unusual use

What an approver device computes from the audit its paired hosts ship to
it (protocol.md 7.8): a secret served to a program for the first time, a
program reading unusually many secrets, a program refused again and again.
The app's Clients › Alerts and `tsm alerts` use them; the service only
answers the records.

#### TomSecretsAlertRules

The thresholds; the defaults are the production rules.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsAlertRules({firstUseDevelopment, volumeLimit, volumeFactor, volumeFloor, developmentFactor, refusals})` | const | Rules; every default is the production rule |
| `TomSecretsAlertRules.fromSettings(device)` | factory | The rules of the approver whose `settings.get` answered `device`: `security.alerts.*` and `security.quieterAlerts` only make them stricter |
| `firstUseDevelopment` | `bool` | First uses of development secrets alert on a development profile too |
| `volumeLimit` | `int` | Distinct secrets in 10 minutes above which a program alerts (20) |
| `volumeFactor`, `volumeFloor` | `int` | An hour alerts above this many times the program's 7-day hourly median (3), at least above the floor (10) |
| `developmentFactor` | `int` | How many times higher a development secret's volume limits are on a development profile (5) |
| `refusals` | `int` | Refusals of one program in 10 minutes that alert (5) |
| `defaultVolumeLimit`, `defaultVolumeFactor`, `defaultVolumeFloor`, `defaultDevelopmentFactor`, `defaultRefusals` | static const `int` | The defaults |
| `window`, `hour`, `baselineDays`, `grouping` | static const `Duration` | 10 minutes, an hour, 7 days (the median's span and how long "Expected" holds), a minute (first uses grouped) |

#### TomSecretsAuditProgram

A program as the audit measured it: `TomSecretsAuditProgram(key, label)`,
`TomSecretsAuditProgram.of(identity)` (a record's `identity`); `key` (path
and hash, interpreter and script, the command `tsm run` started, the
browser extension), `label` (as a person reads it).

#### TomSecretsUsageAlertItem

One record behind an alert: `seq`, `time`, `program` (label), `outcome`,
`ref` (the secret of a first use or a volume), `grantId`, `carried` (the
update that brought this build onto its grant: `release <id>` or
`prepared`, protocol.md 6.31); `toJson()`.

#### TomSecretsUsageAlert

| Member | Type | Description |
| --- | --- | --- |
| `kind` | `TomSecretsUsageAlertKind` | What it is about |
| `host` | `String` | The host whose audit shows it |
| `time` | `DateTime` | The record that raised it (a first-use group's first) |
| `items` | `List<TomSecretsUsageAlertItem>` | The records behind it, the one that raised it first |
| `program`, `programKey` | `String?` | The program of a volume or refusal alert |
| `count`, `threshold` | `int` | The distinct secrets or refusals counted and the limit |
| `window` | `Duration?` | The window counted |
| `development` | `bool` | A volume alert of development secrets on a development profile |
| `tenMinutes`, `hour` | `int` | A volume alert's distinct secrets in 10 minutes and in the hour |
| `seq` | `int` | The record that raised it |
| `id` | `String` | `<host>:<kind>:<seq>`, the same each time the records are read |
| `grantIds` | `List<String>` | The grants behind it |
| `message({grantLabel})` | `String` | The alert in one sentence ("bigbeast served `fleet/Db/main` to `/usr/bin/python3 deploy.py` for the first time (store grant).") |
| `toJson()` | `Map<String, Object?>` | As `tsm alerts --json` prints it |

#### TomSecretsUsageAnalyzer

The analysis over the hosts' records in `seq` order, pure.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsUsageAnalyzer({rules, profiles, developmentStores, decisions})` | constructor | `profiles`: host to verified security profile; `developmentStores`: the development vaults known (a key reference keeps the production rules); `decisions`: the user's |
| `rules` | `TomSecretsAlertRules` | The thresholds, changeable |
| `profiles`, `developmentStores` | `Map`, `Set` | Changeable |
| `add(host, seq, record, {baseline})` | `List<TomSecretsUsageAlert>` | Takes one record (`audit.host.query`'s form; a `seq` taken is skipped); `baseline`: learnt from, never alerted |
| `flush(now)` | `List<TomSecretsUsageAlert>` | Closes the first-use groups whose minute has passed |
| `decide(alert, decision)` | `void` | "Expected" raises the program's baseline to its peak for 7 days |
| `seqOf(host)` | `int` | The highest `seq` taken |
| `inherit(host, from)` | `void` | `host` replaced the server group member `from` (`audit.hosts`' `replaces`, protocol.md 6.28): it takes `from`'s first uses as its own; call it before `host`'s first record |

#### TomSecretsAlertState

What an approver keeps in `alerts.json` beside the pin file (the app and
`tsm` share it, 0600): `since` (per host, the `seq` watching began after),
`told` (alert ids told, kept 30 days), `decisions` (per alert id, the
decision and when); hosts, alert ids and times only, never a program or a
secret. `TomSecretsAlertState(file)`, `TomSecretsAlertState.forUser({environment})`,
`load()`, `save({now})`.

#### TomSecretsUsageWatch

The alerts of this approver's hosts through the admin endpoint.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsUsageWatch(request, {required state, now})` | constructor | Sends `settings.get`, `pair.list`, `audit.hosts`, `audit.host.query` with `request` |
| `poll()` | `Future<List<TomSecretsUsageAlert>>` | Reads what is new (every record the first time) and answers the alerts not told before |
| `alerts`, `open` | `List<TomSecretsUsageAlert>` | Every alert since watching began, the undecided ones; newest first |
| `decisionOf(alert)` | `TomSecretsAlertDecision?` | The user's decision |
| `decide(alert, decision)` | `void` | Records it (after its action succeeded) |

---

#### TomSecretsStoreUsageAnalyzer

**[D]** The unusual use of a tsm server realm's vaults, from the realm's
audit (protocol.md 6.17): revoked devices trying again, vaults a device
never fetched, fetch volume and refusal bursts.

| Member | Kind | Description |
| --- | --- | --- |
| `TomSecretsStoreUsageAnalyzer({rules, decisions})` | constructor | The analyzer, with the rules' volume limit and refusals. |
| `seqOf(realm)` | method | The last `seq` of that realm's audit taken. |
| `add(...)` | method | Records of a realm's audit; answers the alerts they raise (a `baseline` raises none). |
| `flush(now)` | method | Closes the new-vault groups older than a minute; answers their alerts. |
| `decide(alert, decision)` | method | Records the user's decision about an alert. |

### Enrollment mode

**[D]** `tsm start`'s enrollment of a workload machine (protocol.md 6.27):
the service executable's enrollment mode, started with the handover on
its standard input.

| Member | Kind | Description |
| --- | --- | --- |
| `TomSecretsEnrollHandover({dataDirectory, bundle, device, platform, send})` | class | What the enrollment mode is handed; `toLine()` its JSON line. |
| `TomSecretsEnrollModeException(code, message)` | class | The enrollment mode refused (`code`, `message`). |
| `TomSecretsEnrolled` | typedef | `({String identity, String words, int sent, ...})`: what it answered. |
| `tomSecretsRunEnrollment({executable, handover, token, proof, ...})` | function | Runs the enrollment mode; the token or proof go on its standard input only. |
| `tomSecretsEnrollmentFile` | constant | `enrollment.json`, the request kept in the data directory. |
| `tomSecretsEnrollTokenVariable`, `tomSecretsEnrollTokenFileVariable` | constants | `TSM_ENROLL_TOKEN`, `TSM_ENROLL_TOKEN_FILE`. |
| `tomSecretsEnrollProofVariable`, `tomSecretsEnrollProofKinds` | constants | `TSM_ENROLL_PROOF` and its kinds (`aws-sts`, `aws-iid`, `gcp`, `azure`, `kubernetes`). |
| `tomSecretsEnrollBundleFileVariable` | constant | `TSM_ENROLL_BUNDLE_FILE`. |

### Image check

**[D]** `tsm doctor --image`: secrets baked into a container image.

| Member | Kind | Description |
| --- | --- | --- |
| `TomSecretsImageFinding` | typedef | `({String path, String kind, String fix})`. |
| `tomSecretsCheckImageFolder(root, {display})` | function | The findings in a folder (an unpacked image). |
| `tomSecretsCheckImage(image, {scratch, docker})` | function | The findings in an image, exported with Docker into `scratch`. |

### Admin risk

`lib/src/admin/admin_risk.dart`: what root or an administrator of a server machine reads (protocol.md 6.11): the identity key's protection level, the admin-breach warning every server setup shows, and when its acknowledgement is due again.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsIdentityProtection` | enum | `file`, `user`, `signature`, `tpm`, `system`, `confidential` (**[D]** a confidential VM's slot key released to its attested launch measurement), `measured`, weakest first (`status.identity.protection`); `id`, `weak` (`file`, `user`), `isBelow(other)`, `of(id)`, `fromKept(kept, {rootKeepsFile})` (`keychain` → `signature`, `dpapi` → `user`, a root service's plain file → `system`). |
| `TomSecretsAdminRiskWeakening` | enum | What makes the warning stronger: `identityFile`, `identityUser`, `identitySignature`, `coreDumps`, `attach`, `swap`; `id` (`identity_file`, ...), `text` (tsm's wording). |
| `TomSecretsAdminRiskWarning({required host, required vaults, required protection, adHocSigned, hardening})` | constructor | The warning for the server `host` serving `vaults` (sorted), its key at `protection`, `hardening` the kinds of `status.hardeningWarnings`. |
| `measured` | `bool` | Whether the keys came through a measured key release (a Nitro enclave): the reduced warning, naming the values its grants give, not the vaults as wholly exposed; acknowledged at the level `measured`, asked again once the protection drops below it. |
| `confidential` | `bool` | **[D]** Whether the server runs on a confidential VM: root inside it reads every vault it serves, the hypervisor and a disk copy get no key. |
| `required` | `bool` | Deprecated, always true: every setup shows a warning (removed with 0.5.0). |
| `weakenings`, `strong`, `level` | getters | What weakens the setup further; whether the stronger warning applies; `strong` or `standard`. |
| `text` | `String` | The warning as `tsm` prints it: the vaults by name, what stays safe, what helps, the stronger part. |
| `acknowledgement({required by, required at})` | method | `{acknowledged, by, at, level, vaults, warning?}`, as the device record's `adminRisk`, the audit and `status.adminRisk` carry it. |
| `raisedSince(recorded)` | method | Why an acknowledgement is due against `recorded`, or null. |
| `tomSecretsAdminRiskRaised(recorded, {required vaults, required protection})` | function | `unacknowledged`, `vaults` (a vault it did not name), `level` (a protection below the one it named), or null. |
| `tomSecretsAdminRiskFile` | const | `admin-risk.json`: the acknowledgement given on the server machine itself, in its data directory. |
| `tomSecretsWriteAdminRisk(dataDirectory, acknowledgement)`, `tomSecretsReadAdminRisk(dataDirectory)` | functions | Write and read that file (null: none, or not one). |

### Nitro enclaves

**[D]** `lib/src/admin/enclave_policy.dart` and `lib/src/admin/enclave_status.dart`: the expected enclave images and the KMS key policy written from them (`tsm server enclave-policy`), and the enclave's status as its parent relays it (protocol.md 6.11).

| Member | Type | Description |
| --- | --- | --- |
| `tomSecretsEnclavePlatform`, `tomSecretsEnclaveProgram` | const | `nitro` and `tom-secrets-enclave`: an enclave release statement's platform and default program. |
| `tomSecretsEnclavePolicySid`, `tomSecretsEnclavePolicyNextSid` | const | The key policy statements' `Sid`s: `TomSecretsEnclaveRelease` (the current image), `TomSecretsEnclaveReleaseNext` (during an update). |
| `tomSecretsNitroPcrStatePattern`, `tomSecretsNitroPcrState(pcrs)`, `tomSecretsNitroPcrsOfState(state)`, `tomSecretsNitroPcrsOfJson(json)` | functions | The PCR state (`pcr0:<96 hex> pcr1:...`, index ascending), read back, and read from `enclave.pcrs.json`. |
| `tomSecretsNitroKeyPolicyCondition(expectedPcrs)` | function | The `StringEqualsIgnoreCase` condition on `kms:RecipientAttestation:PCR<n>` (PCR0 also as `ImageSha384`). |
| `tomSecretsEnclaveKeyPolicy(policy, {required principal, required current, next})` | function | The policy with its enclave statements written for `principal`, every other statement kept; `warnings` names statements that let it decrypt without an attestation. |
| `tomSecretsEnclavePolicyPcrs(policy)` | function | The measurements its enclave statements release to: `current`, `next`. |
| `tomSecretsEnclavePolicyText(policy)` | function | The policy as indented JSON. |
| `TomSecretsKmsCall` | typedef | A KMS action and its request, answered decoded; signed by the caller's AWS identity. |
| `TomSecretsEnclavePolicyPlan` | final class | `kmsKey`, `before`, `after`, `warnings`, `changed`, `apply()` (`PutKeyPolicy`). |
| `tomSecretsPlanEnclavePolicy({required kms, required kmsKey, required principal, required current, next})` | function | Reads the key policy (`GetKeyPolicy`) and plans it. |
| `tomSecretsEnclaveStatusSocketName` | const | `enclave-status.sock`. |
| `tomSecretsReadEnclaveStatus(runtime, {timeout, inspector})` | function | The parent's answer on its status socket, `{parent, enclave?, error?}`, or null when no parent answers; the directory, the socket and the peer checked as a client checks the client endpoint (`service_untrusted` otherwise). The parent relays it and could alter it. |

### Server token guide

`lib/src/admin/server_token_guide.dart`: what a server machine's own GitHub token must be (protocol.md 6.14), for the app's dialog and `tsm server token`.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerTokenGuide({required host, required repositories, required readOnly, expiresInDays, githubUrl})` | constructor | The token for `host`, reaching exactly `repositories`, read-only when `readOnly`, expiring in `expiresInDays` (default 366). |
| `name` | `String` | `tsm-<host>`. |
| `description` | `String` | The description GitHub shows. |
| `owner` | `String?` | The repositories' owner when they share one. |
| `permissions` | `Map<String, String>` | `contents` (`read` or `write`) and `metadata` (`read`). |
| `newTokenPage` | `Uri` | GitHub's new fine-grained token page, prefilled (name, description, owner, expiry, permissions). |
| `steps` | `List<String>` | The steps in English, for a terminal. |
| `host`, `repositories`, `readOnly`, `expiresInDays`, `githubUrl` | — | As given. |

### Control-location findings

`lib/src/admin/control_doctor.dart`: what `tsm doctor` flags about the servers' control locations (protocol.md 6.14).

| Member | Type | Description |
| --- | --- | --- |
| `tomSecretsControlFindings({devices, status})` | `List<TomSecretsControlFinding>` | From an approver's device records (`pair.list`): a server on L0, a control location shared by several servers while one may write there; from a server's own `status`: its `control.warnings`. |
| `TomSecretsControlFinding` | final class | `kind` (`control_beside_primary`, `control_shared_with_writable`, `token_reaches_primary`, `token_writes`), `host` (null: this machine), `hosts` (the servers sharing a location), `message`, `fix`, `toJson()`. |

## Enums

### TomSecretsGrantKind

What kind of client a grant names (`id` for `tsm --kind`, `label` for the
app): `tsmRun` (`tsm-run`), `tsmGet` (`tsm-get`), `helper`
(`exe-from-chain`), `browser` (`exe-from-extension`), `program` (`exe`,
`exe-from`), `script`, `folder`, `interpreter`, `clientToken`
(`exe-token`), `sshAgent` (an `ssh-key …` secret); `of(id)`.

### TomSecretsUsageAlertKind

`firstUse`, `volume`, `refusals`; `wireName`, `of(name)`.

### TomSecretsAlertDecision

`expected`, `revoked` ("Revoke this grant"), `compromised` ("This device
was compromised…"); `wireName`, `of(name)`.

### TomSecretsTransport

How the endpoints are offered.

#### Values

| Value | Description |
| --- | --- |
| `unix` | Unix domain sockets: `client.sock`, `admin.sock` (Linux, macOS) |
| `tcp` | Localhost TCP ports with a client token: `client.port` + `client.token`, `admin.port` (Windows) |

### TomSecretsBrowser

A browser the host can be installed for: `chrome`, `chromium`, `edge`,
`brave`, `firefox`; `label` (its name), `isFirefox`.

### TomSecretsIntegration

A developer tool the product configures: `ssh` (the service's agent as
`IdentityAgent` in `~/.ssh/config`), `git` (the credential helper
`git-credential-tsm`, `credential.helper tsm` in `~/.gitconfig`), **[C]**
`aws` (`credential_process = tsm aws-credentials <ref>` per profile in
`~/.aws/config`), `docker` (the credential helper `docker-credential-tsm`,
`credHelpers` or `credsStore` in `~/.docker/config.json`), **[D]** `office`
(the office applications' helper `office-credential-tsm` beside `tsm`; no
file).

---

### TomSecretsSettingType

The kind of value a device setting takes: `integer` (in a range),
`boolean`, `text`, `choice` (one of fixed words), `list` (names,
comma-separated; empty: every store).

### TomSecretsUntrustedReason

Why an endpoint is not trusted (`details.reason` of `service_untrusted`).

| Value | `wireName` | Meaning |
| --- | --- | --- |
| `owner` | `owner` | The runtime directory or the socket belongs to another user, or is no directory / socket |
| `mode` | `mode` | The runtime directory or the socket is open to others |
| `peerUser` | `peer_user` | The process answering runs as another user, or cannot be measured |
| `peerExecutable` | `peer_executable` | The process answering is not the service executable expected |

---

## Typedefs

| Typedef | Definition | Description |
| --- | --- | --- |
| `TomSecretsFileFacts` | `({int owner, int mode, String type})` | A file as the check reads it: owner, permission bits, `directory` / `socket` / `link` / `file` / `other` |
| `TomSecretsWindowsAce` | `({bool allow, int mask, bool inherited, String sid})` | One entry of a Windows access list |
| `TomSecretsWindowsAcl` | `({String owner, List<TomSecretsWindowsAce> aces})` | A Windows file's or folder's owner and access list, by SID |
| `TomSecretsUntrusted` | `({TomSecretsUntrustedReason reason, String message})` | A verdict against an endpoint: the reason and a sentence for the user |
| `TomSecretsPairedVault` | `({String name, String locator, bool primary})` | One vault a pairing gave |
| `TomSecretsAdminRequest` | `Future<Map<String, Object?>> Function(String op, [Map<String, Object?> args])` | An admin request, as `TomSecretsUsageWatch` sends them |

---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsSettingKeys` | `List<TomSecretsSettingKey>` | The device settings a person may change, in the order they are shown (the quick unlock's switch is not among them) |
| `tomSecretsAdminLabel` | `String` | The admin's challenge label, `tsm-admin-v1` |
| `tomSecretsServiceLabel` | `String` | The service's challenge label, `tsm-service-v1` |
| `tomSecretsIdentityHelperArgument` | `String` | `--identity-helper`: the argument the service executable is started with as an identity helper; a system-installed service then drops its group without reading or unsealing the user's identity key |
| `tomSecretsIdentityHelperHandover` | `String` | The marker of the identity helper's handover line, `identityHelper` (the service executable's helper mode, which runs the post-quantum primitives for `tsm`) |
| `tomSecretsKeyBytes` | `int` | The length of an admin key and of a nonce (32) |
| `tomSecretsAdminKeyIndexHandle` | `String` | The keychain handle of the index of kept starts, `tsm.admin.index` |
| `tomSecretsKeychainService` | `String` | The service name of the product's items in the OS keychain, `tom-secrets-manager` |
| `tomSecretsToolsFolder` | `String` | The folder of the distribution holding the command-line tools, `tsm` |
| `tomSecretsAppExecutable` | `String` | The manager app's executable name without `.exe`, `tom_secrets_app` |
| `tomSecretsServiceExecutable` | `String` | The service's executable name without `.exe`, `tom_secrets_service` |
| `tomSecretsBrowserHostId` | `String` | The native-messaging host's name, `net.tom.secrets` |
| `tomSecretsChunkedFeature` | `String` | The admin feature of chunked members, `chunked` (protocol.md 2.7) |
| `tomSecretsServiceUntrusted` | `String` | The admin error kind of an endpoint that is not this user's service, `service_untrusted` (protocol.md 6.0) |
| `tomSecretsMaxChunkedBytes` | `int` | The most a chunked message may carry in all (512 MiB) |
| `tomSecretsFirefoxExtensionId` | `String` | The Firefox extension's id, `tom-secrets@enterprise-flutter.dev` |
| `tomSecretsChromiumDevelopmentKey` | `String` | The Chromium development build's public key (the manifest's `key`) |
| `tomSecretsChromiumDevelopmentId` | `String` | The development build's extension id, fixed by that key |
| `tomSecretsChromiumStoreExtensionIds` | `List<String>` | The published Chromium extension ids (Chrome Web Store, Edge Add-ons), admitted by every build; empty until published |
| `tomSecretsSafariExtensionId` | `String` | The macOS app's Safari Web Extension's bundle id |
| `tomSecretsDevelopmentBuild` | `bool` | Whether this program was compiled with `-Dtsm.development=true`; only such a build may admit the development id |
| `tomSecretsPairingWrongPassword` | `String` | The code of a wrong master password, `wrong_password` |
| `tomSecretsPairingPasswordTries` | `int` | How many master passwords the pairing mode takes (3) |
| `tomSecretsBlockBegin` | `String` | The first line of a block the product writes, `# >>> tom secrets >>>` |
| `tomSecretsGitHelperName` | `String` | The name git runs the helper under: `git-credential-tsm` |
| `tomSecretsDockerHelperName` | `String` | **[C]** The name Docker runs the helper under: `docker-credential-tsm` |
| `tomSecretsOfficeHelperName` | `String` | **[D]** The name office applications run the helper under: `office-credential-tsm` |
| `tomSecretsBlockEnd` | `String` | The last line of a block the product writes, `# <<< tom secrets <<<` |
| `tomSecretsBundleInfo` | `String` | The HKDF info of the bundle key, `tsm-bundle-v1` |
| `tomSecretsBundleNonceBytes` | `int` | The length of a sealed bundle's nonce (12) |
| `tomSecretsCompositeKeyBytes` | `int` | The length of a composite key (32) |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsOsKeychainService` | `String tomSecretsOsKeychainService({required String dataDirectory, Map<String, String>? environment, String? operatingSystem})` | The service name the OS keychain keeps the items of `dataDirectory` under: `tom-secrets-manager` for the user's own data directory, else `tom-secrets-manager.<16 hex>` from the directory's real path, so a test's or a smoke run's installation never touches the user's items |
| `tomSecretsChromiumExtensionIdsFor({required bool development})` | `List<String>` | The Chromium ids admitted: the store ids, and the development id only with [development] |
| `tomSecretsChromiumExtensionOriginsFor({required bool development})` | `List<String>` | Their origins (`allowed_origins`) |
| `tomSecretsSettingKey(String key)` | `TomSecretsSettingKey?` | The setting of the dotted key, or null |
| `tomSecretsAlertStateFile({Map<String, String>? environment, String? operatingSystem})` | `String` | `alerts.json` beside the pin file |
| `tomSecretsGrantKindOf` | `TomSecretsGrantKind tomSecretsGrantKindOf(String subject, String secret)` | The kind of a grant |
| `tomSecretsGrantPrograms` | `List<String> tomSecretsGrantPrograms(String subject)` | The paths a grant's subject names |
| `tomSecretsAddressInRange` | `bool tomSecretsAddressInRange(String address, String cidr)` | Whether an address lies in a CIDR range (a bare address is a range of one); throws `FormatException` for a range that does not read |
| `tomSecretsIsAddressRange` | `bool tomSecretsIsAddressRange(String cidr)` | Whether a text reads as an address range |
| `tomSecretsSettingValue(Map<String, Object?> device, String key)` | `Object?` | The value of the dotted key in `settings.get`'s `device`, or null |
| `tomSecretsSettingText(Object? value)` | `String` | A value as `key=value` writes it (a list comma-separated, null empty) |
| `tomSecretsApplySettings(Map<String, Object?> device, Iterable<String> assignments)` | `Map<String, Object?>` | A copy of the settings with the `key=value` texts made; throws `FormatException` for a text without `=`, an unknown key (naming the keys there are) or a wrong value |
| `tomSecretsJudgeService` | `TomSecretsUntrusted? tomSecretsJudgeService(TomSecretsEndpointFacts facts, {required Set<String> executables, bool Function(Set<String>) userOnly})` | Why the endpoint is not this user's service, or null: its files, then the process answering |
| `tomSecretsJudgeEndpointFiles` | `TomSecretsUntrusted? tomSecretsJudgeEndpointFiles(TomSecretsEndpointFacts facts, {bool Function(Set<String>) userOnly})` | Why the runtime directory and the admin socket (Windows: the directory's access list) are not this user's alone, or null |
| `tomSecretsJudgeServicePeer` | `TomSecretsUntrusted? tomSecretsJudgeServicePeer(TomSecretsEndpointFacts facts, {required Set<String> executables})` | Why the process answering is not the service expected, or null; this very process passes, and so does one whose executable the OS hides from its own user |
| `tomSecretsJudgeFile` | `TomSecretsUntrusted? tomSecretsJudgeFile(String what, TomSecretsFileFacts? file, String type, Object? ownUser)` | Why a file is not the user's alone: not the type expected, another owner, or open to group or others |
| `tomSecretsExpectedServiceExecutables` | `Set<String> tomSecretsExpectedServiceExecutables({String? ownExecutable, Map<String, String>? environment, Iterable<String> configured, String? operatingSystem, TomSecretsSystemInstall? Function() systemInstall, TomSecretsUserInstall? Function() userInstall})` | The service executables an admin expects, as real paths: beside it, in its distribution's tools folder, `TSM_SERVICE`, the system install's (`systemInstall`, default `TomSecretsSystemInstall.read`), the user's own install's (`userInstall`, default `TomSecretsUserInstall.read`), and those configured |
| `tomSecretsUntrustedAdvice` | `String tomSecretsUntrustedAdvice(String? reason)` | What the user can do about an endpoint refused for that reason |
| `tomSecretsServicePeerOf` | `TomSecretsServicePeer? tomSecretsServicePeerOf(Socket socket)` | The process at the other end of a connection this process opened |
| `tomSecretsStatFiles` | `Map<String, TomSecretsFileFacts> tomSecretsStatFiles(List<String> paths)` | Owner, mode and type of each path itself (`tomSecretsLstat`); a path that cannot be read is left out |
| `tomSecretsLstat` | `TomSecretsFileFacts? tomSecretsLstat(String path)` | Owner, mode and type of the path itself, through the C library's `lstat` (the `stat` command where its layout is not known); null when it cannot be read |
| `tomSecretsPeerUser` | `Object? tomSecretsPeerUser(Socket socket)` | The OS user of the process at the other end of a connection this process opened: `SO_PEERCRED`, `LOCAL_PEERCRED`, on Windows the TCP owner's token SID; null when the OS names none |
| `tomSecretsParseStat` | `TomSecretsFileFacts? tomSecretsParseStat(String line)` | A line `<uid> <raw mode in hex>` as the facts |
| `tomSecretsOwnUser` | `Object? tomSecretsOwnUser()` | This process's OS user: a number, or a SID string on Windows |
| `tomSecretsRealExecutable` | `String tomSecretsRealExecutable(String path)` | The path with its links resolved, or as it is when it does not exist |
| `tomSecretsWindowsTcpOwner` | `int? tomSecretsWindowsTcpOwner({required int localPort, required int remotePort})` | Windows: the PID owning that end of a localhost TCP connection |
| `tomSecretsWindowsProcessSid` | `String? tomSecretsWindowsProcessSid(int pid)` | Windows: the user SID of the process's token, as a string |
| `tomSecretsWindowsProcessImage` | `String? tomSecretsWindowsProcessImage(int pid)` | Windows: the process's image path |
| `tomSecretsChallengeInput` | `Uint8List tomSecretsChallengeInput(String label, List<int> serviceNonce, List<int> adminNonce, int serviceStart)` | The MAC input: the label's ASCII, both 32-byte nonces, the service start as 8 bytes big-endian |
| `tomSecretsChallengeMac` | `Uint8List tomSecretsChallengeMac(List<int> adminKey, String label, List<int> serviceNonce, List<int> adminNonce, int serviceStart)` | HMAC-SHA256 of the challenge input under the admin key |
| `tomSecretsConstantTimeEquals` | `bool tomSecretsConstantTimeEquals(List<int> a, List<int> b)` | Equality in time independent of where the lists differ |
| `tomSecretsChunkedFrames` | `List<Uint8List> tomSecretsChunkedFrames(Map<String, Object?> message, {required int limit})` | A message with its `id` as the frames to send within the payload limit: one JSON frame when it fits, else the JSON naming its large string members, then their UTF-8 as binary frames (protocol.md 2.7) |
| `tomSecretsRandomBytes` | `Uint8List tomSecretsRandomBytes([int count = tomSecretsKeyBytes])` | Bytes from the OS's secure generator |
| `tomSecretsAuthDelay` | `Duration tomSecretsAuthDelay(int failures)` | The delay before the next authentication: 0, then 1 s, 2 s, 4 s, ... up to 60 s |
| `tomSecretsAdminKeyHandle` | `String tomSecretsAdminKeyHandle(int serviceStart)` | The keychain handle of the admin key of a service start, `tsm.admin.<start>` |
| `tomSecretsBundleKey` | `Uint8List tomSecretsBundleKey(List<int> adminKey, List<int> serviceNonce, List<int> adminNonce)` | The bundle key of one admin connection: HKDF-SHA256 of the admin key, salted with both nonces, info `tsm-bundle-v1` |
| `tomSecretsBundleAad` | `Uint8List tomSecretsBundleAad(String vault, int serviceStart)` | A sealed bundle's associated data: the vault's name and the service start as 8 bytes big-endian |
| `tomSecretsSealBundle` | `Future<Map<String, String>> tomSecretsSealBundle({required List<int> bundleKey, required String vault, required int serviceStart, required List<int> plaintext, List<int>? nonce})` | The `bundle` object of `unlock`: AES-256-GCM with a random 12-byte nonce, the tag appended |
| `tomSecretsOpenBundle` | `Future<Uint8List> tomSecretsOpenBundle({required List<int> bundleKey, required String vault, required int serviceStart, required Map<String, Object?> bundle})` | The plaintext of a sealed bundle; throws `TomSecretsBundleException` when it does not open |
| `tomSecretsSealField` | `Future<Map<String, String>> tomSecretsSealField({required List<int> bundleKey, required String op, required String field, required int serviceStart, required List<int> plaintext})` | A sealed field of an admin message: sealed like a bundle, with `tomSecretsSealedFieldLabel(op, field)` in place of the vault name |
| `tomSecretsOpenField` | `Future<Uint8List> tomSecretsOpenField({required List<int> bundleKey, required String op, required String field, required int serviceStart, required Object? sealed})` | The plaintext of a sealed field; throws `TomSecretsBundleException` when it does not open |
| `tomSecretsSealedFieldLabel` | `String tomSecretsSealedFieldLabel(String op, String field)` | `tsm-field:<op>.<field>` |
| `tomSecretsBrowserHostBeside` | `String tomSecretsBrowserHostBeside(String serviceExecutable, {required String operatingSystem})` | The browser host beside the service, where the service recognises it |
| `tomSecretsDataDirectory` | `String tomSecretsDataDirectory({Map<String, String>? environment, String? operatingSystem})` | The data directory: `TSM_DATA_DIR`, else the OS's application-data folder; throws `StateError` when its variables are not set |
| `tomSecretsBootstrapPath` | `String tomSecretsBootstrapPath({Map<String, String>? environment, String? operatingSystem})` | The default bootstrap file, `bootstrap.yaml` in the data directory |
| `tomSecretsPrepareDataDirectory` | `Future<TomSecretsDataDirectoryState> tomSecretsPrepareDataDirectory(String path)` | Makes the data directory the user's alone: created 0700 (Windows: the inheritance cut, only the user and SYSTEM); an existing one others can reach tightened (`chmod -R go=`, files 0600, folders 0700; Windows: the ACL replaced); throws `TomSecretsDataDirectoryException` for no folder, another user's (POSIX), or one it cannot tighten |
| `tomSecretsServiceCandidates` | `List<String> tomSecretsServiceCandidates(String appDirectory, {required String operatingSystem})` | Where the app looks for the service, in order: beside itself, then the distribution's tools folder |
| `tomSecretsDistributionApp` | `String tomSecretsDistributionApp(String serviceDirectory, {required String operatingSystem})` | The app executable of the distribution around a service in `.../tsm/bin`, which the service admits as an admin |
| `tomSecretsApprovalLinkProblem` | `String? tomSecretsApprovalLinkProblem(String text, {bool anyPort = false})` | Why a text cannot be the device setting `approvalLink`, or null: `host:port` (an IPv6 address in brackets), a port 1–65535 (with `anyPort` also 0), never every interface (`0.0.0.0`, `::`) |
| `tomSecretsStartInAppService` | `Future<TomSecretsInAppStart> tomSecretsStartInAppService({required String executable, List<String> arguments = const [], required String bootstrap, required TomSecretsIdentityCrypto crypto, Map<String, String>? environment, Map<String, Object?> client = const {'name': 'tom_secrets_app'}, Duration timeout = const Duration(seconds: 60), void Function(String line)? onLog})` | Starts the in-app service as a child process (handover `inApp: true`), reads its status line, then runs the admin exchange over its standard input and output |
| `tomSecretsStartService` | `Future<TomSecretsStartResult> tomSecretsStartService({required String executable, List<String> arguments = const [], required String bootstrap, Map<String, String>? environment, Duration timeout = const Duration(seconds: 60)})` | Starts the service detached with a fresh admin key handed on its standard input; waits for its answer line |
| `tomSecretsStartSystemService` | `Future<TomSecretsStartResult> tomSecretsStartSystemService(TomSecretsSystemUser user, TomSecretsRuntime runtime, {Duration timeout = const Duration(seconds: 60), Future<ProcessResult> Function(String, List<String>)? run})` | Windows: `sc.exe start` of the user's system-installed service, then waits for its `service.json`; already running is `TomSecretsAlreadyStarted` |
| `tomSecretsWindowsSystemFolder` | `String tomSecretsWindowsSystemFolder([Map<String, String>? environment])` | `%ProgramData%\Tom Secrets Manager`: the record and one data folder per user |
| `tomSecretsWindowsSystemPrefix` | `String tomSecretsWindowsSystemPrefix([Map<String, String>? environment])` | `%ProgramFiles%\Tom Secrets Manager`: the programs, in `bin` |
| `tomSecretsWindowsServiceLog` | `String tomSecretsWindowsServiceLog(TomSecretsSystemUser user, [Map<String, String>? environment])` | The service host's log of that user's service, `<folder>\logs\<service>.log` |
| `tomSecretsWindowsSystemRecordName` | `const String` | `system.json` |
| `tomSecretsServiceHostExecutable` | `const String` | `tom-secrets-service-host.exe` |
| `tomSecretsWindowsGrantees` | `Future<Set<String>> tomSecretsWindowsGrantees(String path)` | Who a path's ACL grants, by account name in lower case without its domain (through `icacls`) |
| `tomSecretsWindowsGranteesSync` | `Set<String> tomSecretsWindowsGranteesSync(String path)` | The same, at once |
| `tomSecretsWindowsUserOnly` | `bool tomSecretsWindowsUserOnly(Set<String> grantees)` | Whether the grantees are only this user, SYSTEM and the account of this user's system-installed service |
| `tomSecretsWindowsOnly` | `bool tomSecretsWindowsOnly(Set<String> grantees, Set<String> allowed)` | Whether the grantees are only those allowed |
| `tomSecretsRestrictWindowsDirectory` | `Future<void> tomSecretsRestrictWindowsDirectory(String path)` | Cuts inheritance and grants only this user and SYSTEM (inherited inside) |
| `tomSecretsWindowsAclOf` | `TomSecretsWindowsAcl? tomSecretsWindowsAclOf(String path)` | A file's or folder's owner and access list by SID (`GetNamedSecurityInfoW`), or null |
| `tomSecretsWindowsOnlyWriters` | `bool tomSecretsWindowsOnlyWriters(TomSecretsWindowsAcl acl, Set<String> writers)` | Whether the owner is one of the writers and no allowing entry grants anyone else a write right |
| `tomSecretsWindowsOnlyGranted` | `bool tomSecretsWindowsOnlyGranted(TomSecretsWindowsAcl acl, Set<String> sids)` | Whether only those SIDs are granted anything |
| `tomSecretsWindowsAdminSids` | `const Set<String>` | Administrators, SYSTEM, TrustedInstaller |
| `tomSecretsWindowsSystemSid` | `const String` | SYSTEM, `S-1-5-18` |
| `tomSecretsWindowsWriteRights` | `const int` | The access rights that change a file or folder or what is in it |
| `tomSecretsWindowsServiceName` | `String tomSecretsWindowsServiceName(String userSid)` | `TomSecrets-<user SID>`: the Windows service of a user's system install |
| `tomSecretsWindowsServiceSid` | `String tomSecretsWindowsServiceSid(String serviceName)` | The SID of `NT SERVICE\<name>`: `S-1-5-80-` and the SHA-1 of the upper-cased name in UTF-16LE as five little-endian 32-bit numbers |
| `tomSecretsNodeService` | `bool tomSecretsNodeService(Map<String, String> environment)` | **[D]** Whether `TSM_NODE_SERVICE=1` names a Kubernetes node service (protocol.md 3.3, 6.29) |
| `tomSecretsCheckNodeFiles` | `void tomSecretsCheckNodeFiles(TomSecretsEndpoints endpoints, TomSecretsClientInspector inspector)` | **[D]** A node service's folder and socket are root's (the folder not writable by others); else `not_running` or `service_untrusted` |
| `tomSecretsCheckNodePeer` | `void tomSecretsCheckNodePeer(Socket socket, TomSecretsClientInspector inspector)` | **[D]** A node service's process runs as root (also from the node's PID namespace, where `SO_PEERCRED` names no pid); else `service_untrusted` (`peer_user`) |
| `tomSecretsLinuxPeerUidAcrossPidNamespaces` | `int? tomSecretsLinuxPeerUidAcrossPidNamespaces(Socket socket)` | **[D]** Linux: the user of the process answering, also when it runs in another PID namespace; null elsewhere |
| `tomSecretsServiceEnvironment` | `Map<String, String> tomSecretsServiceEnvironment([Map<String, String>? environment])` | **[D]** The environment the service is started with, without an enrollment token or its file |
| `tomSecretsWindowsAlso` | `Set<String> tomSecretsWindowsAlso()` | The accounts a directory of this user's may grant beside the user and SYSTEM (its system-installed service's) |
| `tomSecretsPeerIsOwn` | `bool tomSecretsPeerIsOwn(Object? peer, Object? own)` | Whether a peer runs as this user, or on Windows as the account of this user's system-installed service (protocol.md 3.3) |
| `tomSecretsBlockOf` | `List<String>? tomSecretsBlockOf(String text)` | The lines between the marks of a text's block, or null when it has none |
| `tomSecretsWithBlock` | `String tomSecretsWithBlock(String text, List<String>? block, {bool atTop = false})` | The text with its block's lines replaced (marks added), or the block removed when `block` is null; a new block at the top or the end, every other line kept |
| `tomSecretsRemoteAdminSetting` | `const String` | `remoteAdmin`: the device setting naming where the service listens for remote admins (protocol.md 6.9) |
| `tomSecretsRemoteAdminPairWindow` | `const Duration` | How long a remote-admin pairing window (`remote.pair`) stays open: 5 minutes |
| `tomSecretsRemoteAdminProblem` | `String? tomSecretsRemoteAdminProblem(String text, {bool anyPort = false})` | Why a text cannot be the device setting `remoteAdmin`, or null: `host:port`, an IPv6 address in brackets, a port 1–65535 (with `anyPort` also 0); every interface (`0.0.0.0`, `[::]`) is taken only as written |
| `tomSecretsSplitAddress` | `({String host, int port})? tomSecretsSplitAddress(String text)` | A `host:port` or `[ipv6]:port` text as its host and port, or null |
| `tomSecretsInjectionVariables` | `const Set<String>` | The injection variables by exact name (protocol.md 7.1): the dynamic linker's preload and search path, the interpreters' module paths and option variables, the shells' start files and the .NET profiler |
| `tomSecretsInjectionPrefixes` | `const List<String>` | The prefixes of the injection variables by name pattern: `DYLD_` |
| `tomSecretsIsInjectionVariable` | `bool tomSecretsIsInjectionVariable(String name)` | Whether a name is an injection variable |
| `tomSecretsInjectionVariablesIn` | `List<String> tomSecretsInjectionVariablesIn(Iterable<String> environment)` | The injection variables set with a value in an environment (`NAME=value` entries), sorted: their names only, never their values |
