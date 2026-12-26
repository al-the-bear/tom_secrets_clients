# tom_secrets_provider

The Tom Secrets Manager as a secrets provider for Tom servers: a configuration
value written as `secret:local:<reference>#<field>` is read from the secrets
service on the same machine. `TomLocalSecretsProvider` implements the secrets
port [`tom_core_secrets`](https://pub.dev/packages/tom_core_secrets)'s
`TomSecretsProvider` (which `tom_core_server` re-exports), without a server's
dependencies; a server that wants it adds this package and registers the
provider. The other secret stores (AWS Secrets Manager, Azure Key Vault,
HashiCorp Vault) are in
[`tom_core_secrets_providers`](https://pub.dev/packages/tom_core_secrets_providers).

A second library, `package:tom_secrets_provider/tenant_keys.dart`, offers the
Tom Secrets Manager as a tenant's own key service: the key-encryption-key kind
`tsm`, with which `tom_core_server`'s `TomTenantKeyEncryption` wraps a tenant's
data key with a key the tenant holds in its Tom Secrets Manager, and an
importer that generates or recovers a tenant key into it
([doc/tenant_keys.md](doc/tenant_keys.md)).

A third, `package:tom_secrets_provider/bundle.dart`, opens the KMS-sealed
deploy bundles `tsm bundle` writes for serverless functions (protocol.md 6.30,
L-C): `TomSecretsBundle.open` unwraps the bundle's data key with one call to
the AWS KMS, Google Cloud KMS or Azure Key Vault key its header names, with
the function's own cloud identity, and `TomBundleSecretsProvider` reads
`secret:bundle:<reference>[#<field>]` from it in a Tom server's configuration
([Deploy bundles](#deploy-bundles)).

A fourth, `package:tom_secrets_provider/gateway.dart`, is a function's client
of a network gateway (protocol.md 6.30, L-B): `TomSecretsGatewayClient` opens
a session with the function's platform identity and reads values over HTTPS
([The network gateway](#the-network-gateway)).

> **Attribution.** The Tom Secrets Manager is developed by Peter Nicolai Alexis
> Kyaw. This package is BSD-3-Clause licensed and published on pub.dev.

## Installation

```yaml
dependencies:
  tom_secrets_provider: ^0.5.0
```

Dart SDK `^3.10.0`.

## Overview

The Tom Secrets Manager keeps a machine's secrets in KDBX vaults and serves
them to the processes on that machine through its **secrets service**. This
package is the provider for it: `TomLocalSecretsProvider`, registered as
`local`, so a configuration value reads a secret from the service on the same
machine:

```yaml
databasePassword: "secret:local:[env:prod]db.main"
databaseUser: "secret:local:[env:prod]db.main#UserName"
```

The server resolves every reference once at boot, before it builds its
configuration object, and again on each refresh. The provider asks the service
for exactly the field a reference names; the service resolves the reference
(store, overlays, the host's dimensions) and decides, by the approvals it
keeps, whether this process may read it. The provider talks to the service with
[`tom_secrets_client`](https://pub.dev/packages/tom_secrets_client) over the
Tom Secrets Manager's
[client protocol](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md);
there is no KDBX code in this package.

## Features

| Type | What it does |
| --- | --- |
| `TomLocalSecretsProvider` | The `TomSecretsProvider` over the secrets service: `fetch` sends `get` for the reference's field with the configured dimensions, waits for an unlock or an approval when asked, and answers the value with the entry's version (its last modification and the store revision) as the payload version, so a rotated secret reaches a watcher on refresh. `fromConfiguration` builds one from `secrets.local`. `close` closes the connection; the next `fetch` opens a new one. |
| `TomTsmKeyEncryptionKey` (`tenant_keys.dart`) | The key-encryption-key kind `tsm`: a tenant's key in the tenant key service (protocol.md 6.33) wraps and unwraps its data key, reached with the installation's workload identity; a disabled, deleted or ungranted key reads as revoked, a service that cannot serve or answer as unreachable. `register` once at start. |
| `TomSecretsBundle` (`bundle.dart`) | `open` / `openFile`: a `.tsmb` bundle's values with their versions, its data key unwrapped by the KMS key its header names (one call, the function's cloud identity; `kek` to pass another key-encryption key); an expired bundle refused (`expired`), a refused unwrap `kms`, a changed bundle `sealed`. `seal`: what `tsm bundle` writes. |
| `TomSecretsKmsKey` (`bundle.dart`) | `aws:<key>`, `gcp:<key name>`, `azure:<key URL>` read, and the tom_core key-encryption key it names, reached with an environment's identity (a Lambda function's role keys, the role, the metadata server, workload or managed identity), an endpoint override for a VPC endpoint or an emulator. |
| `TomBundleSecretsProvider` (`bundle.dart`) | The `TomSecretsProvider` `bundle`: `secret:bundle:<reference>[#<field>]` from the deployed bundle (`TSM_BUNDLE`, default `secrets.tsmb`), opened once at the first fetch. |
| `TomSecretsGatewayClient` (`gateway.dart`) | A function's client of a network gateway: `openSession` (the platform proof for the session's binding; the session taken only when a trusted approver signed the member statement naming the member and the member signed the connection's certificate), `get` and `getMany` (kept per process with their versions; `refresh`, `wait`), `fromEnvironment` (`TSM_GATEWAY`, `TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS`). Failures are `TomSecretsGatewayException` with the protocol's kind, or `session` with the check's reason. |
| `TomSecretsGatewayProofs` (`gateway.dart`) | `fromEnvironment`: the platform proof a function makes (`TSM_GATEWAY_PROOF` `aws-sts`, `gcp`, `azure`, `kubernetes`, else guessed from the environment). |
| `TomTsmKeyImporter` (`tenant_keys.dart`) | A `TomKeyImporter` into a tenant's vault through the service's wrapped import, so `TomTenantKeyGeneration.generate`, `recoverInto` and `importFile` (the AES key of a PKCS #12 secret bag, a JWK `oct` or 32 raw bytes) put an AES-256 tenant key there; confirmed at once by default. |

## The reference

```text
secret:local:<tsm reference>[#<field>]
```

What follows `secret:local:` is a Tom Secrets Manager reference as `tsm get`
takes it — a key, a path in a store, an entry's UUID, with qualifiers in front
— and `#<field>` names a field of the entry, `Password` when none is named:

| Reference | Reads |
| --- | --- |
| `secret:local:telegram.bot_token` | the entry whose key is `telegram.bot_token`, field `Password` |
| `secret:local:demo/Cloud/AWS/root#UserName` | the entry `root` in group `Cloud/AWS` of the store `demo`, field `UserName` |
| `secret:local:[env:prod]db.main` | the key `db.main` with the dimension `env` bound to `prod` |
| `secret:local:demo/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8#totp` | an entry by its UUID, which survives renames and moves, field `totp` |
| `secret:local:acme:fleet/Db/main#UserName` | the path `fleet/Db/main` in the realm `acme` (a device holding several primaries, protocol.md 4.8), field `UserName`; without a realm, the device's default realm |

A reference splits provider from path at the **first** colon, so the colons
inside the brackets and after a realm stay in the path, and takes the field
after the **last** `#`. A realm reaches only a service that offers realms;
another refuses it before anything is sent (`secrets.fetch.failed`, kind
`unsupported`). A reserved character inside a name is percent-encoded as `tsm` writes it
(`demo/Mail/a%2Fb%23c`).

## Quick start

```dart
import 'package:tom_secrets_provider/tom_secrets_provider.dart';
import 'package:tom_core_server/tom_core_server.dart';

Future<void> main(List<String> args) async {
  TomSecrets.register(TomLocalSecretsProvider.fromConfiguration());
  await TomSecrets.load(TomBaseServerConfiguration.collectSources(args));
  print(TomSecrets.current('secret:local:[env:prod]db.main#UserName'));
}
```

The service must be running on the machine (a locked one is waited for until
it is unlocked), and the first request of a new program goes to approval (see [The service and
approvals](#the-service-and-approvals)); afterwards the service answers it from
the grant.

## Example

| Example | Demonstrates |
| --- | --- |
| [`example/tom_secrets_provider_example.dart`](example/tom_secrets_provider_example.dart) | Building the provider from configuration, loading two fields of one entry, a rotation reaching a watcher on refresh, and the version kept with the value — against an in-process stand-in for the secrets service, so it runs anywhere |

```bash
dart run example/tom_secrets_provider_example.dart
```

`test/example_test.dart` runs it and requires a clean exit.

## Configuration

A Tom server registers the provider at boot, before `TomSecrets.load`:

```dart
import 'package:tom_secrets_provider/tom_secrets_provider.dart';
import 'package:tom_core_server/tom_core_server.dart';

void registerSecrets() {
  TomSecrets.register(TomLocalSecretsProvider.fromConfiguration());
}
```

`TomLocalSecretsProvider.fromConfiguration` reads the `secrets.local` key of
the `TomSecretsConfiguration` it is given, else of
`TomSecretsConfiguration.current`, which in a Tom server is the server's
configuration (`tom_core_server` installs it); every setting is optional:

```yaml
secrets:
  local:
    clientName: billing-server   # shown in the approval prompt
    dimensions:                  # sent with every request
      env: prod
    timeoutSeconds: 30           # how long a request may wait
    waitForUnlock: true          # false: answer `locked` at once
```

| Setting | Meaning |
| --- | --- |
| `clientName` | The name shown in the approval prompt (default the executable's name). Shown, never trusted: the service identifies the process itself. |
| `dimensions` | Dimension values sent with every request, for example `{env: prod}` for the deployment. A reference that binds the same dimension to another value is refused (kind `malformed`, reason `conflicting_dimension`). |
| `timeoutSeconds` | How long a request may wait for an unlock or an approval; the service caps it. |
| `waitForUnlock` | `false` answers a locked service at once (`secrets.fetch.failed`, kind `locked`) instead of waiting. Default `true`. |

A setting of the wrong type is refused with `secrets.local.config.malformed`.
The constructor takes the same settings (`clientName`, `dimensions`, `wait`,
`timeout`), the registration `name` (default `local`), the `environment` the
service is looked for in, and a `client` of its own.

## The service and approvals

The provider reads from a running secrets service; it never starts one. On a
desktop the Tom Secrets Manager app runs it; on a headless host `tsm start`
starts it and `tsm unlock` unlocks it (`tsm` is the
[`tom_secrets_tsm`](https://pub.dev/packages/tom_secrets_tsm) command-line
tool). The service is found in the runtime directory of the OS user the server
runs as:

| OS | Where |
| --- | --- |
| any | `TSM_RUNTIME_DIR` when set (containers, tests) |
| Linux | `$XDG_RUNTIME_DIR/tsm/`, else `/tmp/tsm-<uid>/` |
| macOS | `$TMPDIR/tsm/`, else `/tmp/tsm-<uid>/` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\run\` (a localhost port and a client token) |

The service measures each connecting process itself — its executable, or for
`dart run` the interpreter and the script — and refuses a process of another
OS user. A server it holds no grant for goes to approval on its first request:
the desktop app prompts, or on a headless host the request waits with an
approval code (`tsm approvals` lists it): the app on a trusted device turns the
code into a one-time token, which `tsm approve <token>` on the host redeems. With
`waitForUnlock: true` and a `timeoutSeconds` long enough, the boot waits
through the unlock and the approval; once approved with "always", later starts
are answered from the grant. A server whose boot must not wait sets
`waitForUnlock: false`.

## Errors

A failed fetch throws `tom_core_secrets`' `TomSecretsException`. At boot
`TomSecrets.load` throws it on the first reference it cannot resolve, so the
server does not start without its secrets; `TomSecrets.refresh` keeps the
value a reference had and reports the reference as failed.

| Key | When |
| --- | --- |
| `secrets.fetch.not_found` | The service holds no entry or field for the reference. |
| `secrets.fetch.failed` | Any other refusal or failure; the parameters name the `provider`, the tsm `reference`, the `kind` — `not_running` (no service), `locked`, `denied`, `ambiguous`, `malformed`, `timeout`, `rate_limited`, ... — and the `reason` when the service gave one. |
| `secrets.local.binary_not_text` | The value is binary; a configuration value is text. |
| `secrets.local.config.malformed` | A `secrets.local` setting has the wrong type; `setting` names it. |

No message or parameter carries a secret value.

## Deploy bundles

A serverless function that should not reach the secrets service at all gets
its secrets in a bundle sealed at deploy time. A CI job seals it with `tsm
bundle` (its grant, or command-line approvals, decide what it may read):

```bash
tsm bundle --refs function.refs --kms aws:arn:aws:kms:eu-central-1:111122223333:key/web-api \
  --subject aws:111122223333:web-api --expires 30d --out secrets.tsmb
```

The function opens it at cold start with its own role, which the KMS key's
policy lets decrypt:

```dart
import 'package:tom_secrets_provider/bundle.dart';

final bundle = await TomSecretsBundle.openFile('secrets.tsmb');
final token = bundle.value('team/Api/Token').text;
```

The values are those of the deploy: a rotated secret reaches the function with
the next bundle and deploy, and a bundle past its `expires` is refused, so a
function that is not redeployed stops rather than running on an old value.
The format and the KMS binding are protocol.md 6.30; the serverless guide
(`tom_secrets_manager/doc/serverless.md`) compares bundles with syncing to the
cloud's secret store.

## The network gateway

A function in a VPC asks a gateway (a group member in server mode with
`TSM_GATEWAY_LISTEN`) at cold start. It trusts the group's approver keys,
which are public and go into its configuration:

```bash
TSM_GATEWAY=https://gateway.internal:8443
TSM_GATEWAY_GROUP=web-api
TSM_GROUP_APPROVERS='[{"device":"mbp","approverKey":{"ed25519":"…","mlDsa65":"…"}}]'
```

```dart
import 'package:tom_secrets_provider/gateway.dart';

final gateway = TomSecretsGatewayClient.fromEnvironment();
final token = (await gateway.get('team/Api/Token')).text;
```

The gateway checks the function's platform identity once per session (15
minutes) and serves it as its grants (`gateway <subject>`, e.g.
`gateway aws:111122223333:web-api`) allow; without one the call is
`denied` (`approval_needed`), or waits for an approval with `wait: true`. The
client takes the session only when an approver it trusts signed the member
statement naming the gateway and the gateway signed the TLS certificate the
connection shows, so a man in the middle gets no token. The approver keys
are in `tsm groups bundle <group>`'s output (`approvers`).

A request whose connection the gateway refuses or drops (a member
restarted in a rolling update) is tried again until `retryWindow` (the
protocol's `retryWindowMs`, 10
seconds by default, `Duration.zero` never) has passed since its first
failure, waiting 100 ms, then twice as long up to a second (protocol.md
6.31). The values the client holds stay through it, and a session the
restarted gateway forgot is opened again. `TomLocalSecretsProvider`'s
client retries a call the same way from `tom_secrets_client` 0.3.10 on.

## Limits

- **One machine.** `TomLocalSecretsProvider` reads the service of the machine the server
  runs on; a server elsewhere uses a cloud store.
- **Text only.** A binary value is refused (`secrets.local.binary_not_text`).
- **One request per field.** Each reference is fetched on its own, because the
  service answers one field per `get`: two fields of one entry are two
  requests.

## Further documentation

| Document | Covers |
| --- | --- |
| [doc/tom_secrets_provider.md](doc/tom_secrets_provider.md) | The reference syntax, configuration, approvals, versions and rotation, the error keys |
| [doc/api/api_summary_tom_secrets_provider.md](doc/api/api_summary_tom_secrets_provider.md) | Every public type and member |
| [doc/tenant_keys.md](doc/tenant_keys.md) | A tenant's own key in the Tom Secrets Manager: the `tsm` kind, the key reference, revoked or unreachable, the importer |
| [doc/api/api_summary_tenant_keys.md](doc/api/api_summary_tenant_keys.md) | `TomTsmKeyEncryptionKey` and `TomTsmKeyImporter`, member by member |
| [`tom_secrets_client`](https://pub.dev/packages/tom_secrets_client) | The Dart client the provider uses: finding the service, `get`, the reference grammar |
| [`tom_secrets_tsm`](https://pub.dev/packages/tom_secrets_tsm) | `tsm`: starting, unlocking and administering the service, approvals |
| [Client protocol](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md) | The protocol the service speaks: finding it, references (section 4), `get`, approvals and grants (section 7), error kinds |

## Dependencies

| Dependency | Kind | For |
| --- | --- | --- |
| `tom_core_secrets` | runtime | the secrets port: `TomSecretsProvider`, `TomSecretPayload`, `TomSecretsException`, `TomSecretReference`, `TomSecretsConfiguration` (the configuration the provider is built from); it depends on `tom_core_kernel_base` alone, so the provider brings no server packages |
| `tom_secrets_client` | runtime | the secrets service's client protocol: finding the service, `get`, the frames; and the tenant key service's client (`key_service.dart`); BSD-3, it reaches no KDBX |
| `tom_core_secrets_providers` | runtime | `tenant_keys.dart`: the `TomKeyImporter` interface the importer implements, `TomImportedKey`, `TomImportKeyType`, and `TomTenantKeyGeneration`, which calls it |
| `tom_crypto` | runtime | `TomProtectedValue`, the key material an import is handed |
| `tom_secrets_age`, `tom_core_pqc`, `crypto`, `http` | runtime | `gateway.dart`: the session's format and check, the member's composite identity signature, the certificate's hash, the metadata servers |
| `cryptography`, `tom_core_cloud_credentials` | runtime | `bundle.dart`: AES-256-GCM of the sealed values, and the cloud identities the KMS is reached with; the KMS keys themselves are `tom_core_secrets_providers`' |
| `tom_core_server`, `dart_jsonwebtoken` | dev | the tenant key scenario: `TomTenantKeyEncryption` over the `tsm` kind, a tenant's signing key used |
| `test`, `lints` | dev | the suites |

## Status

Version **0.5.0**. `dart test` runs the provider against an in-process
stand-in for the secrets service (a Unix socket, or on Windows a localhost
port with the client token), the example, the tenant keys against an
in-process stand-in for the tenant key service, bundles sealed and opened
against a fake of each KMS's REST API, and the gateway client against a fake
gateway on loopback (a throwaway demo certificate, a real identity key and
approver signature).
`tool/run_key_harness_tests.sh` runs the tenant keys against the relay's key
harness (`tom_secrets_relay keyharness`).
