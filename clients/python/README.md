# tom-secrets-client

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.

The Python client of the Tom Secrets Manager: finds the local secrets
service, speaks its client protocol and parses and formats secret
references.

## Overview

The Tom Secrets Manager keeps secrets in KDBX vaults and serves them to the
programs of one machine through a local **secrets service**. A program reads
a secret by its **reference** (`telegram.bot_token`,
`fleet/Db/Main#UserName`); the service resolves it, asks an approver when no
grant answers the request, and returns the value.

This library is the program's side of that. It finds the service in the
runtime directory of the OS user, connects over a Unix socket (on Windows a
localhost port), and sends `get`, `getMany` and `getFile` requests. It never
opens a vault and never resolves a reference: the service does both.

The package is `tom-secrets-client`; its import name is `tsm`. It has no
dependencies (the standard library only) and logs nothing.

A serverless function, where no secrets service runs, uses
[`tom-secrets-serverless`](serverless/README.md) instead: the network
gateway and deploy bundles, with pyca `cryptography` for ML-DSA-65.

## Installation

```sh
pip install tom-secrets-client
```

Python 3.9 or later on Linux, macOS or Windows. The secrets service must run
on the same machine, for the same OS user: the manager app starts it on a
desktop, `tsm start` on a server.

## Quick start

```python
import tsm

with tsm.Client() as c:
    with c.get("[env:prod]db.main", field="UserName") as v:
        connect_to_database(v.text)
```

With asyncio:

```python
import asyncio
import tsm

async def main():
    async with tsm.aio.Client() as c:
        v = await c.get(
            "telegram.bot_token",
            on_progress=lambda p: print("waiting for", p.pending),
        )
        start_bot(v.text)
        v.close()

asyncio.run(main())
```

The first read of a secret by a program may wait for an approval: the
manager app (or a trusted device) asks the user. When no approver is
connected, `on_progress` hears the approval code to answer on a trusted
device.

## API

Everything below is exported from `tsm`.

### `Client` and `aio.Client`

`tsm.Client` blocks; `tsm.aio.Client` has the same options and calls as
coroutines. Both connect on their first call.

| Member | What it does |
| --- | --- |
| `Client(**options)` | A client that connects on its first call. |
| `Client.connect(**options)` | Creates a client and connects it at once, so a missing service shows as `not_running` right away (`await aio.Client.connect()`). |
| `get(ref, **options)` | Reads one secret; returns a `SecretValue`. |
| `get_many(requests, **options)` | Reads 1 to 256 secrets under one approval prompt; returns `SecretResult`s in request order, each with `value` or `error`. |
| `get_file(ref, **options)` | Reads an attachment or a typed key as bytes; returns a `SecretFile`. Needs a service that offers the features `binary` and `getFile` (else `unsupported`). |
| `open()` | Connects, unless a connection is open. |
| `close()` | Closes the connection; a later call connects again. A `with` (`async with`) block closes it. |
| `welcome` | The service's `welcome` on the current connection (`protocol`, `service_version`, `features`, `host`, `platform`), or `None`. |

- After `not_running` or a dropped connection, the next call connects again.
- Calls may overlap on the one connection: `tsm.Client` is thread-safe, and
  `aio.Client` calls may run together under `asyncio.gather`.
- `tsm.Client` runs its connection on a thread of its own. After `os.fork`
  the child opens a connection of its own; the parent's socket is never
  shared.

Client options (keyword-only):

| Option | Default | Meaning |
| --- | --- | --- |
| `client_name` | the script's name | Shown in approval prompts; never trusted (the service measures the process). |
| `client_token` | none | A client token the program was granted before, sent with every connection. |
| `environment` | `os.environ` | Where `TSM_RUNTIME_DIR` and the OS variables are read from. |
| `operating_system` | this process's | `linux`, `macos` or `windows`. |
| `connect_timeout` | `10.0` | Seconds connecting and the service's `welcome` may take. |
| `retry_window` | `10.0` (`tsm.DEFAULT_RETRY_WINDOW`) | Seconds a call is tried again after `not_running` or a dropped connection (protocol.md 6.31 `retryWindowMs`); `0` never. |
| `inspector` | the OS's | A `tsm.trust.Inspector` measuring who answers; tests replace it. |

A call (`get`, `get_many`, `get_file`, `open`, `connect`) that finds the
service not running (no runtime directory, no socket or port file, a
refused connection, no `welcome` within `connect_timeout`) or whose
connection drops before its answer is tried again on a new connection, so a
service restarting in a rolling update fails no request. The waits between
attempts are 100 ms, then twice as long each time up to a second; after
`retry_window` seconds since the call's first failure it raises
`NOT_RUNNING`. An error the service sent, `SERVICE_UNTRUSTED`, a protocol
violation, a local `MALFORMED` and a call ended by `close()` are never
tried again. Concurrent calls each retry on their own and share the new
connection.

Request options (keyword-only):

| Option | Meaning |
| --- | --- |
| `wait` | Wait for an unlock or an approval (default `True`); `False` answers at once (`locked` when locked; `denied`, reason `approval_needed`, when no grant covers the request: its prompt still goes to the approvers, and an "always" there covers the next request). |
| `timeout_ms` | How long the service may wait, capped by the service. |
| `on_progress` | Called with a `Progress` (`pending`: `unlock` or `approval`, `approval_code` when no approver is connected) while the request waits; with `tsm.Client`, on the client's thread. |
| `wait_on_rate_limit` | Wait out a `rate_limited` answer and send the request again (default off; not for `get_file`). |
| `field` (`get`, `get_file`) | The field, when the reference names none. |
| `dimensions` (`get`, `get_file`) | Values for dimensions, `{"env": "prod"}`, beside the reference. |
| `want_client_token` (`get` only) | Ask for a client token with an "always" approval. |

A `SecretRequest` for `get_many` is `SecretRequest(ref, field, dimensions)`.

### `SecretValue` and `SecretFile`

| Member | Meaning |
| --- | --- |
| `text` | The value as a string; raises `ValueError` for a binary value instead of corrupting it. |
| `data` | The value as a `memoryview` of the buffer (text as UTF-8); copy it to keep it. |
| `encoding` | `utf8` or `base64` (binary). |
| `reference` | The reference as asked for. |
| `entry` | `SecretEntry(store, uuid, source, fetched_at)`; `source` is `github`, `file` or `cache`. |
| `bound` | The dimension values the winning entry carries. |
| `version` | `SecretVersion(modified, revision)`: compare it to see a change. |
| `expires` | The entry's expiry (an aware `datetime`), or `None`. |
| `client_token` | A client token the service granted, or `None`. |
| `close()`, `closed` | Overwrites the buffer with zeros; the value cannot be read afterwards. A `with` block closes it. |

- No printable form shows the secret: `str`, `repr`, f-strings and `%s` give
  `SecretValue(db.main: ***)`.
- A `text` string taken out is an immutable Python string the library cannot
  overwrite: it is yours to handle.
- A client token is yours to keep; pass it as `client_token` to a later
  client. The library never stores one.
- A `SecretFile` has `name`, `size`, `data` and `close()` the same way.

### `SecretReference`

| Member | What it does |
| --- | --- |
| `SecretReference.parse(text, realms=True)` | Parses a reference; a malformed one raises a `SecretsError` of kind `MALFORMED` whose `reason` names the rule it broke. `realms=False` reads it without the realm grammar, as a service without the feature does. |
| `SecretReference.format(ref)`, `ref.canonical`, `str(ref)` | The canonical form. |
| `SecretReference(target, qualifiers, field)` | Builds a reference from its parts. |
| `target` | `KeyTarget(key)`, `PathTarget(store, segments)` or `UuidTarget(store, uuid)`. |
| `field`, `field_given` | The effective field (`Password` when none is written) and whether one was written. |
| `qualifiers` | The bindings, `SecretBinding(dimension, value)`, in the order written. |
| `realm`, `realm_given` | The realm it names (a `<realm>:` prefix or a `[realm:<name>]` binding, protocol section 4.8), or `None` for the device's default realm. |

```python
tsm.SecretReference.parse("[host:server1,env:prod]fleet/Db/Main#Password").canonical
# '[env:prod,host:server1]fleet/Db/Main'
```

**Realms.** A device may hold several primaries, each a realm with its own
vaults; a reference names one with a prefix or a binding, and without one
it means the device's default realm:

```python
client.get("acme:db.main")            # the realm acme
client.get("[realm:acme]db.main")     # the same, as a binding
client.get("db.main")                 # the device's default realm
tsm.SecretReference.parse("[realm:acme,env:prod]db.main").canonical
# 'acme:[env:prod]db.main'
value.entry.realm                     # the realm the value was read in
```

A service that does not offer the feature `realms` never gets a reference
naming a realm: the call fails with `UNSUPPORTED` before anything is sent.

`get`, `get_many` and `get_file` parse every reference locally first: a
malformed one fails without a round trip, and so do a field named twice
(`field_twice`) and a request over 64 KiB (`frame`).

### Environment profiles

An environment profile is an entry of a vault that names environment
variables and the secret each is read from (protocol.md 5.9).

```python
with client.load_profile("fleet/Profiles/Web", {"env": "prod"}) as loaded:
    subprocess.run(["./server"], env={**os.environ, **loaded.environment()})
```

| Call | Does |
| --- | --- |
| `resolve_profile(profile, dims=None)` | The plan (`EnvPlan`: `profile`, `dimensions`, `description`, `variables` of `EnvVariable` with `name`, `reference`, `delivery` `env` / `file` / `pipe`, `profile`, `bound`, and `digest`), never a value; `UNSUPPORTED` when the service does not offer the feature `profiles`. |
| `load_profile(profile, dims=None, ...)` | The plan, then every value in one `getMany` naming it (one approval); a profile changed between the two is resolved once more. A `LoadedProfile`: `plan`, `results`, `first_error`, `environment()`, `close()` (also `with`). |
| `get_many(requests, profile=plan)` | A `getMany` naming the plan whose values it reads. |

`tsm.aio.Client` has the same calls as coroutines.

### Lower-level exports

| Export | What it is |
| --- | --- |
| `trust` | The checks of who answers: `check_client_files`, `check_client_peer`, the node service's `check_node_files` and `check_node_peer`, `Inspector`, `parse_tcp_owner`. |
| `discover(operating_system, environment, uid)` | The runtime directory and endpoint files the client looks for (`Endpoints`, or `NoRuntimeDirectory`). |
| `DEFAULT_FIELD`, `MAX_GET_MANY` | `Password`, 256. |
| `PROTOCOL_VERSION`, `CLIENT_FEATURES`, `__version__` | The protocol version spoken (1), the features `hello` offers, and this library's version. |

## Errors

Every failure is a `SecretsError` (an `Exception`) with:

- `kind`, an `ErrorKind`: the protocol's kinds `LOCKED`, `DENIED`,
  `NOT_FOUND`, `AMBIGUOUS`, `NEEDS_UNLOCK`, `UNAVAILABLE`, `OFFLINE`,
  `TOKEN_EXPIRED`, `MALFORMED`, `TIMEOUT`, `RATE_LIMITED`, `UNSUPPORTED`,
  `INTERNAL`, plus `NOT_RUNNING` (no service found, or the connection lost)
  and `SERVICE_UNTRUSTED` (something not the user's own answers in the
  service's place, see [Who answers](#who-answers));
  `kind.value` is the protocol's name (`not_found`);
- `message`, for people; never a value, token or key;
- `details` (`reason`, `candidates`, `retryAfterMs`, ...) and the shortcut
  `reason`.

```python
try:
    with tsm.Client() as c, c.get("db.main", wait=False) as v:
        use_secret(v.text)
except tsm.SecretsError as e:
    if e.kind is tsm.ErrorKind.LOCKED:
        print("unlock the Tom Secrets Manager first")
    else:
        raise
```

An unknown kind from a later service is `INTERNAL`, and so are
`not_running` and `service_untrusted` in an `error` message (no service
sends them), and a service that
breaks the protocol (an answer frame over 1 MiB, an unknown frame type or a
malformed payload closes the connection). `DENIED`, `AMBIGUOUS` and
`NOT_FOUND` are never retried; `RATE_LIMITED` is waited out only with
`wait_on_rate_limit=True`.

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
  `NOT_RUNNING`.
- On Linux and macOS the endpoint is a Unix socket, whose path the OS limits
  to about 100 bytes: a `TSM_RUNTIME_DIR` may be relative to the working
  directory to stay under it.
- On Windows the client token is re-read at every connect, because it
  changes with every service start.
- Pass `environment` to the client to look elsewhere than `os.environ`.

## Who answers

A program takes what it is answered as its secret, so before a client sends
anything, `hello` included, it checks that the service is its user's own
(protocol section 3.3). It does so at every connect, also after `os.fork`.

| Check | When | How |
| --- | --- | --- |
| The runtime directory | Linux, macOS, before connecting | `os.lstat` (no link followed): a directory, owned by `os.getuid()`, mode 0700 |
| `client.sock` | Linux, macOS, before connecting | `os.lstat`: a socket, owned by the user, mode 0600 |
| The process answering | Linux | `getsockopt` `SO_PEERCRED`: its uid is the user's |
| The process answering | macOS | `getsockopt` `LOCAL_PEERCRED`: its uid is the user's |
| The process answering | Windows | `ctypes`: `GetExtendedTcpTable` names the process owning the other end of the connection; its token's user SID is the user's |

On Windows the account `NT SERVICE\TomSecrets-<user SID>` of a system
install (`tsm install --system`) answers for the user too: its SID,
`S-1-5-80-...`, is derived from the service's name (`windows_service_sid`).

**A Kubernetes node service** (`TSM_NODE_SERVICE=1`, with `TSM_RUNTIME_DIR`
naming the folder the pod mounts, usually `/run/tsm`): the checks are made
against root instead of the user. The folder is a directory of root's that
group and others cannot write, `client.sock` a socket of root's (any mode:
a pod's program runs as any user), and the process answering runs as root
(`SO_PEERCRED`, whose uid is read even when the service runs in the node's
PID namespace and names no pid). Ignored on Windows.

A runtime directory or `client.sock` that does not exist is `NOT_RUNNING`.
A check that fails ends the connection before a byte is sent and raises
`SERVICE_UNTRUSTED`, whose `reason` says why:

| `reason` | What is wrong |
| --- | --- |
| `owner` | The directory or socket belongs to another user, is a link, or is no directory or socket |
| `mode` | The directory or socket is open to group or others |
| `peer_user` | The process answering runs as another user, or its user cannot be read |

```text
SecretsError(service_untrusted, mode): not this user's secrets service:
the runtime directory is open to others (mode 755) (/tmp/tsm-501);
nothing was sent
```

`/tmp/tsm-<uid>/` is a name anyone on the machine can take first: on a
shared Linux host without `$XDG_RUNTIME_DIR`, set it, or `TSM_RUNTIME_DIR`,
to a directory of your own.

## Further documentation

| Document | What is there |
| --- | --- |
| [The protocol](../../protocol/protocol.md) | The reference grammar (section 4), the client endpoint (section 5), approvals and client tokens (section 7), the optional features (section 8), the error kinds (section 10) |
| [Conformance suite](../../conformance/README.md) | The fake service and the cases every client runs (runner `python`) |
| [tsm](../dart/tsm/README.md) | The command line: secrets for shell scripts, and administering the service |
| [Serverless package](serverless/README.md) | The network gateway and deploy bundles, for functions without a service |
| [TypeScript client](../typescript/README.md) | The same client for Node.js |
| [CHANGELOG](CHANGELOG.md) | The changes per version |

## Developing

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Status

Version 0.5.0, protocol version 1 with the features `binary`, `getFile`, `realms` and `profiles`.
The tests check the library against every vector of the protocol document
that a client computes (references, discovery, port files, frames) and
against a small service on a local socket, a fork included, and the checks
of who answers against recorded facts and this OS; the conformance
suite runs it against the fake service.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
