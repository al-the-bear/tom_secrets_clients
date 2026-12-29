# @al-the-bear/tom-secrets-client

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.

The TypeScript and JavaScript client of the Tom Secrets Manager for Node.js:
finds the local secrets service, speaks its client protocol and parses and
formats secret references.

## Overview

The Tom Secrets Manager keeps secrets in KDBX vaults and serves them to the
programs of one machine through a local **secrets service**. A program reads a
secret by its **reference** (`telegram.bot_token`, `fleet/Db/Main#UserName`);
the service resolves it, asks an approver when no grant answers the request,
and returns the value.

This library is the program's side of that. It finds the service in the
runtime directory of the OS user, connects over a Unix socket (on Windows a
localhost port), checks that the user's own service answers, and sends
`get`, `getMany` and `getFile` requests. It never opens a vault and never
resolves a reference: the service does both.

One package serves both languages. It is written in TypeScript and ships as
CommonJS with its type declarations, so TypeScript, plain JavaScript
(`require`) and ES modules (`import`) use the same code. It has no runtime
dependencies; it uses Node's `net` and `fs`.

A serverless function, where no secrets service runs, uses
[`@al-the-bear/tom-secrets-serverless`](serverless/README.md) instead: the
network gateway and deploy bundles, with `@noble/post-quantum` for
ML-DSA-65.

## Installation

```sh
npm install @al-the-bear/tom-secrets-client
```

Node.js 18 or later (`engines: node >=18`) on Linux, macOS or Windows. The
secrets service must run on the same machine, for the same OS user: the
manager app starts it on a desktop, `tsm start` on a server.

## Quick start

TypeScript (or an ES module):

```ts
import { SecretsClient } from '@al-the-bear/tom-secrets-client';

const client = await SecretsClient.connect();
const value = await client.get('[env:prod]db.main', {
  field: 'UserName',
  onProgress: (p) =>
    console.error(`waiting for ${p.pending}${p.approvalCode ? ` (code ${p.approvalCode})` : ''}`),
});
console.log(value.entry.store); // the store the value came from, e.g. fleet
connectToDatabase(value.text);
value.dispose();
client.close();
```

Plain JavaScript (CommonJS):

```js
const { SecretsClient } = require('@al-the-bear/tom-secrets-client');

async function main() {
  const value = await SecretsClient.shared.get('telegram.bot_token');
  startBot(value.text);
  value.dispose();
  SecretsClient.shared.close();
}

main().catch((e) => {
  console.error(String(e)); // e.g. SecretsError(not_running): the secrets service is not running: ...
  process.exit(1);
});
```

The first read of a secret by a program may wait for an approval: the manager
app (or a trusted device) asks the user. When no approver is connected,
`onProgress` hears the approval code to answer on a trusted device.

## API

Everything below is exported from the package root.

### `SecretsClient`

| Member | What it does |
| --- | --- |
| `new SecretsClient(options?)` | A client that connects on its first call. |
| `SecretsClient.connect(options?)` | Creates a client and connects it at once, so a missing service shows as `not_running` right away. |
| `SecretsClient.shared` | One client per process, created on first use with the defaults. |
| `get(ref, options?)` | Reads one secret; resolves to a `SecretValue`. |
| `getMany(requests, options?)` | Reads 1 to 256 secrets under one approval prompt; resolves to `SecretResult[]` in request order, each `{ value }` or `{ error }`. |
| `getFile(ref, options?)` | Reads an attachment or a typed key as bytes over binary frames, checked against its size and SHA-256; resolves to a `SecretFile`. `unsupported` (`details.features`, the ones missing), with nothing sent, when the service does not offer the features `binary` and `getFile`. |
| `open()` | Connects, unless a connection is open. |
| `close()` | Closes the connection; a later call connects again. |
| `welcome` | The service's `welcome` on the current connection (`protocol`, `serviceVersion`, `features`, `host`, `platform`), or `undefined`. |
| `clientName`, `clientToken`, `connectTimeoutMs`, `retryWindowMs` | The options the client was made with. |

After `not_running` or a dropped connection, the next call connects again.
Calls may overlap on the one connection.

A call that finds the service not running (no runtime directory, no
socket or port file, a refused connection, no `welcome` in time) or whose
connection drops while it waits for its answer is tried again until
`retryWindowMs` has passed since its first failure: a service restarting in
a rolling update fails no request. The request is sent again on a new
connection, which calls waiting together share. The waits between attempts
start at 100 ms and double up to 1 s; when the window has passed, the call
fails with `not_running`. An error the service sent, `service_untrusted`, a
broken protocol, a local `malformed` and a call ended by `close()` are never
tried again.

`ClientOptions`:

| Option | Default | Meaning |
| --- | --- | --- |
| `clientName` | the script's name | Shown in approval prompts; never trusted (the service measures the process). |
| `clientToken` | none | A client token the program was granted before, sent with every connection. |
| `environment` | `process.env` | Where `TSM_RUNTIME_DIR` and the OS variables are read from. |
| `operatingSystem` | this process's | `linux`, `macos` or `windows`. |
| `connectTimeoutMs` | `10000` | How long connecting and the service's `welcome` may take. |
| `retryWindowMs` | `10000` | How long a call is tried again after `not_running` or a dropped connection, in ms; `0` never tries again. |
| `inspector` | this OS's | What is measured of the endpoint (Who answers). |

`GetOptions` (for `get`), `GetFileOptions` (for `getFile`) and
`RequestOptions` (for `getMany`):

| Option | Meaning |
| --- | --- |
| `wait` | Wait for an unlock or an approval (default `true`); `false` answers at once (`locked` when locked; `denied`, reason `approval_needed`, when no grant covers the request: its prompt still goes to the approvers, and an "always" there covers the next request). |
| `timeoutMs` | How long the service may wait, capped by the service. |
| `onProgress` | Called with a `Progress` (`pending`: `unlock` or `approval`, `approvalCode` when no approver is connected) while the request waits. |
| `waitOnRateLimit` | Wait out a `rate_limited` answer and send the request again (default off). |
| `field` (`get`, `getFile`) | The field, when the reference names none (for `getFile` `attachment:<name>` or a typed key's field). |
| `dimensions` (`get`, `getFile`) | Values for dimensions, `{ env: 'prod' }`, beside the reference. |
| `wantClientToken` (`get` only) | Ask for a client token with an "always" approval. |

A `SecretRequest` for `getMany` is `{ ref, field?, dimensions? }`.

### `SecretValue`

| Member | Meaning |
| --- | --- |
| `text` | The value as a string; throws for a binary value instead of corrupting it. |
| `bytes` | The value as a `Uint8Array` view of the buffer (text as UTF-8); copy it to keep it. |
| `encoding` | `utf8` or `base64` (binary). |
| `reference` | The reference as asked for. |
| `entry` | `{ store, uuid, source, fetchedAt }`; `source` is `github`, `file` or `cache`. |
| `bound` | The dimension values the winning entry carries. |
| `version` | `{ modified, revision }`: compare it to see a change. |
| `expires` | The entry's expiry, or `undefined`. |
| `clientToken` | A client token the service granted, or `undefined`. |
| `dispose()`, `isDisposed` | Overwrites the buffer with zeros; the value cannot be read afterwards. |

- No printable form shows the secret: `String(value)`, `JSON.stringify` and
  `console.log` give `SecretValue(db.main: ***)` or a masked object.
- A `text` string taken out is an immutable JavaScript string the library
  cannot overwrite: it is yours to handle.
- A client token is yours to keep; pass it as `clientToken` to a later
  client. The library never stores one.

### `SecretFile`

What `getFile` resolves to.

| Member | Meaning |
| --- | --- |
| `name` | The field's name: an attachment's file name (without `attachment:`). |
| `bytes` | The bytes as a `Buffer`, the one `dispose` overwrites; copy it to keep it. |
| `size` | The size in bytes. |
| `reference` | The reference as asked for. |
| `dispose()`, `isDisposed` | Overwrites the bytes with zeros; the file cannot be read afterwards. |

```js
const key = await client.getFile('fleet/SSH/bomber#attachment%3Aid_ed25519');
try {
  writeFileSync(target, key.bytes, { mode: 0o600 });
} finally {
  key.dispose();
}
```

No printable form shows the bytes: `String(file)` and `console.log` give
`SecretFile(fleet/SSH/bomber#attachment%3Aid_ed25519: id_ed25519, 411 bytes)`,
`JSON.stringify` the reference, name and size.

### `SecretReference`

| Member | What it does |
| --- | --- |
| `SecretReference.parse(text, { realms? })` | Parses a reference; a malformed one throws a `SecretsError` of kind `malformed` whose `reason` names the rule it broke. `{ realms: false }` reads it without the realm grammar, as a service without the feature does. |
| `SecretReference.format(ref)`, `ref.canonical`, `ref.toString()` | The canonical form. |
| `new SecretReference({ target, field?, fieldGiven?, qualifiers?, realm? })` | Builds a reference from its parts. |
| `target` | `{ kind: 'key', key }`, `{ kind: 'path', store, segments }` or `{ kind: 'uuid', store, uuid }`. |
| `field`, `fieldGiven` | The effective field (`Password` when none is written) and whether one was written. |
| `qualifiers` | The bindings, `{ dimension, value }`, in the order written. |
| `realm`, `realmGiven` | The realm it names (a `<realm>:` prefix or a `[realm:<name>]` binding, protocol section 4.8), or `null` for the device's default realm. |

```js
const { SecretReference } = require('@al-the-bear/tom-secrets-client');

SecretReference.parse('[host:server1,env:prod]fleet/Db/Main#Password').canonical;
// '[env:prod,host:server1]fleet/Db/Main'
```

**Realms.** A device may hold several primaries, each a realm with its own
vaults; a reference names one with a prefix or a binding, and without one
it means the device's default realm:

```js
await client.get('acme:db.main'); // the realm acme
await client.get('[realm:acme]db.main'); // the same, as a binding
await client.get('db.main'); // the device's default realm
SecretReference.parse('[realm:acme,env:prod]db.main').canonical;
// 'acme:[env:prod]db.main'
```

A value's `entry.realm` is the realm it was read in. A service that does
not offer the feature `realms` never gets a reference naming a realm: the
call fails as `unsupported` before anything is sent.

`get`, `getMany` and `getFile` parse every reference locally first: a
malformed one fails without a round trip, and so do a field named twice
(`field_twice`) and a request over 64 KiB (`frame`).

### Environment profiles

An environment profile is an entry of a vault that names environment
variables and the secret each is read from (protocol.md 5.9).

```ts
const loaded = await client.loadProfile('fleet/Profiles/Web', { env: 'prod' });
try {
  spawn('./server', [], { env: { ...process.env, ...loaded.environment() } });
} finally {
  loaded.dispose();
}
```

| Call | Does |
| --- | --- |
| `resolveProfile(profile, dims?)` | The plan (`EnvPlan`: `profile`, `dimensions`, `description`, `variables` with `name`, `reference`, `delivery` `env` / `file` / `pipe`, `profile`, `bound`, and `digest`), never a value; `unsupported` when the service does not offer the feature `profiles`. |
| `loadProfile(profile, dims?, options?)` | The plan, then every value in one `getMany` naming it (one approval); a profile changed between the two is resolved once more. A `LoadedProfile`: `plan`, `results`, `firstError`, `environment()` (the `env` variables by name), `dispose()`. |
| `getMany(requests, { profile })` | A `getMany` naming the plan whose values it reads. |

A variable delivered by `file` or `pipe` is the caller's to write or serve;
`tsm env` does it for a command.

### Lower-level exports

| Export | What it is |
| --- | --- |
| `discover(operatingSystem, environment)` | The runtime directory and endpoint files the client looks for. |
| `currentOperatingSystem()` | `linux`, `macos` or `windows` for this process. |
| `readPortFile(text)` | The port of a Windows port file, or `undefined`. |
| `errorKindFromWire(kind)`, `sourceFromWire(name)` | Map protocol names to the library's types. |
| `defaultField`, `maxReferenceBytes`, `maxGetMany` | `Password`, 1024, 256. |
| `clientFeatures` | The optional features named in every `hello`: `binary`, `getFile`. |
| `systemClientInspector` | The `ClientInspector` of this OS. |
| `peerNotHeld` | The reading of a peer the service has not accepted yet. |
| `protocolVersion`, `clientVersion` | The protocol version spoken (1) and this library's version. |

## Errors

Every failure is a `SecretsError` (an `Error`) with:

- `kind`, a `SecretsErrorKind`: the protocol's kinds `locked`, `denied`,
  `not_found`, `ambiguous`, `needs_unlock`, `unavailable`, `offline`,
  `token_expired`, `malformed`, `timeout`, `rate_limited`, `unsupported`,
  `internal`, plus `not_running` (no service found, or the connection lost)
  and `service_untrusted` (what answers is not the user's own service);
- `message`, for people; never a value, token or key;
- `details` (`reason`, `candidates`, `retryAfterMs`, ...) and the shortcut
  `reason`.

```ts
import { SecretsClient, SecretsError } from '@al-the-bear/tom-secrets-client';

try {
  const value = await SecretsClient.shared.get('db.main', { wait: false });
  useSecret(value.text);
  value.dispose();
} catch (e) {
  if (e instanceof SecretsError && e.kind === 'locked') {
    console.error('unlock the Tom Secrets Manager first');
  } else {
    throw e;
  }
}
```

An unknown kind from a later service is `internal`, and so is a service that
breaks the protocol (an answer frame over 1 MiB, an unknown frame type or a
malformed payload closes the connection). `denied`, `ambiguous` and
`not_found` are never retried; `rate_limited` is waited out only with
`waitOnRateLimit: true`. The library logs nothing: no value, token or
payload.

## Configuration

The library looks for the service in the runtime directory of the OS user:
the first of these candidates (protocol.md 3.1) that holds the service's
client endpoint, else the first:

| OS | Where |
| --- | --- |
| any | `$TSM_RUNTIME_DIR` alone when set (containers, tests); it may list several directories (`:`, `;` on Windows) |
| Linux | `$XDG_RUNTIME_DIR/tsm/`, then `/run/user/<uid>/tsm/` when that folder is the user's own (mode 0700), then `/tmp/tsm-<uid>/` |
| macOS | `$TMPDIR/tsm/`, then `/tmp/tsm-<uid>/` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\run\` (`client.port`, `client.token`) |

- No socket or port file, an unreadable port file or a refused connection is
  `not_running`.
- On Linux and macOS the endpoint is a Unix socket, whose path the OS limits
  to about 100 bytes: a `TSM_RUNTIME_DIR` may be relative to the working
  directory to stay under it.
- On Windows the client token is re-read at every connect, because it changes
  with every service start.
- Pass `environment` to the client to look elsewhere than `process.env`.

## Who answers

Before the client sends anything, `hello` included, it checks that what
answers is the user's own service. A check that fails ends the connection
and throws `service_untrusted`, with `reason`:

| `reason` | What is wrong |
| --- | --- |
| `owner` | The runtime directory or `client.sock` is another user's, a link, |
| | no directory or no socket, or cannot be read. |
| `mode` | The runtime directory or `client.sock` is open to group or others. |
| `peer_user` | The process answering runs as another user, or its user |
| | cannot be measured. |

```text
SecretsError(service_untrusted, mode): not this user's secrets service:
the runtime directory is open to others (mode 755) (/tmp/tsm-1000);
nothing was sent
```

- **The files** (Linux, macOS), before connecting: `fs.lstatSync` (a link
  is not followed) of the runtime directory and of `client.sock`. Each is
  what it should be itself, belongs to `process.getuid()` and gives group
  and others nothing. A missing one is `not_running`.
- **The process answering**, once connected. Node.js reads no peer
  credentials of a socket, so the client asks the OS's own tools, without a
  shell:

| OS | Tools | What they tell |
| --- | --- | --- |
| macOS | `/usr/sbin/lsof` | The peer address of the client's socket, and |
| | | which process of the user holds it (about 0.15 s). |
| Linux | `ss -xpn` (iproute2), | The peer's inode and the process holding it, |
| | `/proc/<pid>/status` | then that process's real uid. |
| Windows | `netstat -ano`, | The process owning the service's end of the |
| | `tasklist /V`, `whoami` | TCP connection, its user against the own. |

The tools run once per connection, not per request: a connection is kept
and reused. Until the service has accepted the connection, no process
holds its end; on Linux and macOS the reading is then taken again after
20, 40, 80, ... ms, waiting on timers, within about 1 s in all. A process
of another user is refused at once. A host without the tools (Linux
without iproute2's `ss`) cannot measure the peer, and every connection
fails with `peer_user`. A `service_untrusted` is never read from the service: one
that sends it is `internal`.

**A Kubernetes node service** (`TSM_NODE_SERVICE=1`, exactly `1`, with
`TSM_RUNTIME_DIR` naming the folder the pod mounts, usually `/run/tsm`):
the checks are made against root instead of the user. The folder is a
directory of root's that group and others cannot write, `client.sock` a
socket of root's (any mode: a pod's program runs as any user), and the
process answering runs as root, read with the same tools among root's
processes. A process found that is not root's is refused (`peer_user`).
Unlike the clients that read `SO_PEERCRED`, the Node.js client cannot see
the node service from a pod at all: its end of the connection is in the
node's namespaces, and `ss` in the pod does not list it (nor does `lsof`
list root's processes to a user who is not root, on macOS). A peer out of
sight, or tools that cannot be run, the Node.js client accepts on the
strength of the files: only root can bind a socket in a folder only root
writes. A peer it sees but no process holds is read again as for the
user's own service (right after `connect` the service has not taken the
connection yet) and refused once about 0.6 s are spent. Ignored on
Windows.

On Windows the account `NT SERVICE\TomSecrets-<user SID>` of a system
install (`tsm install --system`) answers for the user too: the client reads
its own SID with `whoami /user` and compares the name after the backslash
without case.

## Further documentation

| Document | What is there |
| --- | --- |
| [The protocol](../../protocol/protocol.md) | The reference grammar (section 4), the client endpoint (section 5), approvals and client tokens (section 7), the error kinds (section 10) |
| [Conformance suite](../../conformance/README.md) | The fake service and the cases every client runs (runners `typescript` and `javascript`) |
| [tsm](../dart/tsm/README.md) | The command line: secrets for shell scripts, and administering the service |
| [Serverless package](serverless/README.md) | The network gateway and deploy bundles, for functions without a service |
| [Dart client](../dart/tom_secrets_client/README.md) | The same client for Dart |
| [CHANGELOG](CHANGELOG.md) | The changes per version |

## Developing

```sh
npm ci
npm test        # compiles the library and the tests, runs them with node:test
npm run build   # dist/
```

## Status

Version 0.5.0, protocol version 1 with the features `binary`, `getFile`, `realms` and `profiles`.
The tests check the library against every vector of the protocol document
that a client computes (references, discovery, port files, frames) and
against a scripted service on a local socket (values, `getFile` with its
chunks and checks, the checks of who answers); the parsers of the OS tools
are tested with recorded output of each OS. The conformance suite runs it
against the fake service from TypeScript and from JavaScript.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
