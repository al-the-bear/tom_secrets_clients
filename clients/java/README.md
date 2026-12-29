# tom-secrets-client (Java)

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.

The Java client of the Tom Secrets Manager: finds the local secrets service,
speaks its client protocol and parses and formats secret references.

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

The artifact is `net.kyaw.tom:tom-secrets-client`; its package is
`net.kyaw.tom.secrets` (automatic module name the same). It has no
dependencies, its strict JSON included, and logs nothing.

A serverless function, where no secrets service runs, uses
[`tom-secrets-serverless`](serverless/README.md) instead: the network
gateway and deploy bundles, with Bouncy Castle for ML-DSA-65.

## Installation

```xml
<dependency>
  <groupId>net.kyaw.tom</groupId>
  <artifactId>tom-secrets-client</artifactId>
  <version>0.4.0</version>
</dependency>
```

Java 16 or later (for `UnixDomainSocketAddress`) on Linux, macOS or Windows.
The secrets service must run on the same machine, for the same OS user: the
manager app starts it on a desktop, `tsm start` on a server.

## Quick start

```java
import net.kyaw.tom.secrets.GetOptions;
import net.kyaw.tom.secrets.SecretValue;
import net.kyaw.tom.secrets.SecretsClient;
import net.kyaw.tom.secrets.SecretsException;

public final class Deploy {
    public static void main(String[] args) throws SecretsException {
        try (var c = SecretsClient.connect()) {
            var options = GetOptions.builder()
                    .field("UserName")
                    .onProgress(p -> System.err.println("waiting for " + p.pending()))
                    .build();
            try (SecretValue v = c.get("[env:prod]db.main", options)) {
                connectToDatabase(v.text());
            }
        } catch (SecretsException e) {
            if (e.kind() == SecretsException.Kind.LOCKED) {
                System.err.println("unlock the Tom Secrets Manager first");
            } else {
                throw e;
            }
        }
    }

    static void connectToDatabase(String userName) {
        System.out.println("connecting as " + userName);
    }
}
```

The first read of a secret by a program may wait for an approval: the
manager app (or a trusted device) asks the user. When no approver is
connected, `onProgress` hears the approval code to answer on a trusted
device.

## API

### `SecretsClient`

| Member | What it does |
| --- | --- |
| `new SecretsClient(options)` | A client that connects on its first call. |
| `SecretsClient.connect()`, `connect(options)` | A client connected at once, so a missing service shows as `NOT_RUNNING` right away. |
| `get(ref)`, `get(ref, GetOptions)` | Reads one secret; returns a `SecretValue`. |
| `getMany(List<SecretRequest>, RequestOptions)` | Reads 1 to 256 secrets under one approval prompt; returns `SecretResult`s in request order, each with `value()` or `error()`. |
| `getFile(ref, GetOptions)` | Reads an attachment or a typed key as bytes, checked against its size and SHA-256; returns a `SecretFile`. Needs a service that offers the features `binary` and `getFile` (else `UNSUPPORTED`, `details().get("features")` naming the missing ones). |
| `open()` | Connects, unless a connection is open. |
| `close()` | Closes the connection; a later call connects again (the client is `AutoCloseable`). |
| `welcome()` | The service's `welcome` on the current connection (`protocol`, `serviceVersion`, `features`, `host`, `platform`, `offers(feature)`), or null. |
| `clientName()` | The name `hello` gives the program. |

- A `SecretsClient` is thread-safe: calls from several threads overlap on
  its one connection.
- After `NOT_RUNNING` or a dropped connection, the next call connects again.
- A call that fails as `NOT_RUNNING` is tried again for the retry window
  (`retryWindow`, default 10 s), so a service that restarts fails no
  request: no runtime directory, no socket or port file, a refused
  connection, a connection closed before `welcome` or no `welcome` in time,
  and a connection that drops while the request waits (the request is sent
  again on a new connection). The waits are 100 ms, doubled up to 1 s,
  counted from the call's first failure. An error the service sent, a
  refused endpoint (`SERVICE_UNTRUSTED`), a protocol violation, a local
  `MALFORMED` and a call ended by `close()` are never tried again.
  Concurrent calls each retry on their own and share the new connection.

`ClientOptions.builder()`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `clientName(name)` | the main class's simple name (a jar's file name) | Shown in approval prompts; never trusted (the service measures the process). |
| `clientToken(token)` | none | A client token the program was granted before, sent with every connection. |
| `environment(map)` | `System.getenv()` | Where `TSM_RUNTIME_DIR` and the OS variables are read from. |
| `operatingSystem(name)` | this process's | `linux`, `macos` or `windows`. |
| `connectTimeout(duration)` | 10 s | How long connecting and the service's `welcome` may take. |
| `retryWindow(duration)` | 10 s (`SecretsClient.DEFAULT_RETRY_WINDOW`) | How long a call is tried again after `NOT_RUNNING` (protocol.md 6.31 `retryWindowMs`); `Duration.ZERO` never tries again. |

`GetOptions.builder()`:

| Setting | Meaning |
| --- | --- |
| `field(name)` | The field, when the reference names none. |
| `dimension(name, value)`, `dimensions(map)` | Values for dimensions, `env` = `prod`, beside the reference. |
| `noWait()` | Answer at once instead of waiting for an unlock or an approval (`LOCKED` when locked; `DENIED`, reason `approval_needed`, when no grant covers the request: its prompt still goes to the approvers, and an "always" there covers the next request). |
| `timeout(duration)` | How long the service may wait, in whole milliseconds, capped by the service. |
| `onProgress(consumer)` | Called with a `Progress` (`pending()`: `unlock` or `approval`; `approvalCode()` when no approver is connected) while the request waits; called on the connection's reader thread, so it must return quickly. |
| `wantClientToken()` | Ask for a client token with an "always" approval (`get` only; `getFile` does not send it). |
| `waitOnRateLimit()` | Wait out a `RATE_LIMITED` answer (its `retryAfterMs`, else one second) and send the request again. |

`RequestOptions.builder()` for `getMany` has `noWait()`, `timeout()`,
`onProgress()` and `waitOnRateLimit()`; each `SecretRequest(ref, field,
dimensions)` (or `SecretRequest.of(ref)`) carries its field and dimensions.

### `SecretValue` and `SecretFile`

| Member | Meaning |
| --- | --- |
| `text()` | The value as a `String`; `IllegalStateException` for a binary value instead of corrupting it, and after `close()`. |
| `bytes()` | The value as bytes (text as UTF-8): the buffer itself, which `close()` overwrites; copy it to keep it. |
| `encoding()`, `isBinary()` | `utf8` or `base64` (binary). |
| `reference()` | The reference as asked for. |
| `entry()` | `SecretEntry(store, uuid, source, fetchedAt)`; `source` is `github`, `file` or `cache`. |
| `bound()` | The dimension values the winning entry carries. |
| `version()` | `SecretVersion(modified, revision)`: compare it to see a change. |
| `expires()` | The entry's expiry, or null. |
| `clientToken()` | A client token the service granted, or null. |
| `close()`, `isClosed()` | Overwrites the buffer with zeros; the value cannot be read afterwards. |

- `toString()` never shows the secret: `SecretValue(db.main: ***)`.
- A `String` taken out with `text()` is an immutable Java string the library
  cannot overwrite: it is yours to handle. The library overwrites the frames
  it read a value from once it has decoded them.
- A client token is yours to keep; pass it as `clientToken` to a later
  client. The library never stores one.
- A `SecretFile` has `name()`, `size()`, `bytes()` and `close()` the same
  way.

### `SecretReference`

| Member | What it does |
| --- | --- |
| `SecretReference.parse(text)`, `parse(text, realms)` | Parses a reference; a malformed one is a `SecretsException` of kind `MALFORMED` whose `reason()` names the rule it broke. `realms` false reads it without the realm grammar, as a service without the feature does. |
| `SecretReference.format(ref)`, `canonical()`, `toString()` | The canonical form. |
| `target()` | `Target.key(key)`, `Target.path(store, segments)` or `Target.uuid(store, uuid)` (`kind()` says which). |
| `field()`, `fieldGiven()` | The effective field (`Password` when none is written) and whether one was written. |
| `qualifiers()` | The bindings, `Binding(dimension, value)`, in the order written. |
| `realm()`, `realmGiven()` | The realm it names (a `<realm>:` prefix or a `[realm:<name>]` binding, protocol section 4.8), or null for the device's default realm. |

```java
SecretReference.parse("[host:server1,env:prod]fleet/Db/Main#Password").canonical();
// "[env:prod,host:server1]fleet/Db/Main"
```

**Realms.** A device may hold several primaries, each a realm with its own
vaults; a reference names one with a prefix or a binding, and without one
it means the device's default realm:

```java
client.get("acme:db.main");            // the realm acme
client.get("[realm:acme]db.main");     // the same, as a binding
client.get("db.main");                 // the device's default realm
SecretReference.parse("[realm:acme,env:prod]db.main").canonical();
// "acme:[env:prod]db.main"
```

A value's `entry().realm()` names the realm it was read in. A service that does not offer the feature `realms` never gets a reference
naming a realm: the call fails as unsupported before anything is sent.

`get`, `getMany` and `getFile` parse every reference locally first: a
malformed one fails without a round trip, and so do a field named twice
(`field_twice`) and a request over 64 KiB (`frame`).

### Environment profiles

An environment profile is an entry of a vault that names environment
variables and the secret each is read from (protocol.md 5.9).

```java
try (LoadedProfile loaded = client.loadProfile("fleet/Profiles/Web", Map.of("env", "prod"),
        RequestOptions.defaults())) {
    ProcessBuilder pb = new ProcessBuilder("./server");
    pb.environment().putAll(loaded.environment());
    pb.start();
}
```

| Call | Does |
| --- | --- |
| `resolveProfile(profile, dims)` | The `EnvPlan` (`profile`, `dimensions`, `description`, `variables` of `EnvPlan.Variable` with `name`, `reference`, `delivery` `env` / `file` / `pipe`, `profile`, `bound`, and `digest`), never a value; `UNSUPPORTED` when the service does not offer the feature `profiles`. |
| `loadProfile(profile, dims, options)` | The plan, then every value in one `getMany` naming it (one approval); a profile changed between the two is resolved once more. A `LoadedProfile`: `plan()`, `results()`, `firstError()`, `environment()`, `close()`. |

### Lower-level exports

| Export | What it is |
| --- | --- |
| `Discovery.discover(os, environment, uid)` | The runtime directory and endpoint files the client looks for (`Endpoints`), or empty. |
| `Discovery.currentOperatingSystem()` | `linux`, `macos` or `windows` for this process. |
| `Discovery.readPortFile(text)` | The port of a Windows port file. |
| `Json` | The strict JSON reader and the compact writer the library uses. |
| `SecretReference.DEFAULT_FIELD`, `MAX_REFERENCE_BYTES`, `SecretsClient.MAX_GET_MANY` | `Password`, 1024, 256. |
| `SecretsClient.PROTOCOL_VERSION`, `CLIENT_FEATURES`, `CLIENT_VERSION` | The protocol version spoken (1), the features `hello` offers, and this library's version. |

## Errors

Every failure from the service or about it is a `SecretsException` (a
checked exception) with:

- `kind()`, a `SecretsException.Kind`: the protocol's kinds `LOCKED`,
  `DENIED`, `NOT_FOUND`, `AMBIGUOUS`, `NEEDS_UNLOCK`, `UNAVAILABLE`,
  `OFFLINE`, `TOKEN_EXPIRED`, `MALFORMED`, `TIMEOUT`, `RATE_LIMITED`,
  `UNSUPPORTED`, `INTERNAL`, plus `NOT_RUNNING` (no service found, or the
  connection lost) and `SERVICE_UNTRUSTED` (what answers is not the user's
  own service, see [Who answers](#who-answers)); `wireName()` is the
  protocol's name (`not_found`);
- `getMessage()`, for people; never a value, token or key;
- `details()` (`reason`, `candidates`, `retryAfterMs`, ...) and the shortcut
  `reason()`.

A call the program gets wrong (a `getMany` of no references) is an
`IllegalArgumentException`. An unknown kind from a later service is
`INTERNAL`, and so are `not_running` and `service_untrusted` from a
service (no service sends them) and a service that breaks the protocol (an
answer frame over 1 MiB, an unknown frame type or a malformed payload
closes the connection). `DENIED`, `AMBIGUOUS` and `NOT_FOUND` are never retried;
`RATE_LIMITED` is waited out only with `waitOnRateLimit()`.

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
- Pass `environment` to look elsewhere than the process's environment.

### Who answers

Before it sends anything, `hello` included, the client checks that what
answers is its user's own service (protocol.md 3.3):

- **Linux, macOS, the files**: the runtime directory and `client.sock`
  are a directory and a socket themselves (no link), the user's, and
  closed to group and others. They are read with
  `Files.readAttributes(path, "unix:mode,uid", NOFOLLOW_LINKS)` and
  compared with the process's uid (`UnixSystem` of the JDK module
  `jdk.security.auth`).
- **Linux, macOS, the peer**: the process answering runs as the user,
  read with `SO_PEERCRED` of `jdk.net.ExtendedSocketOptions`
  (`LOCAL_PEERCRED` on macOS).
- **Windows, the peer**: the process owning the service's end of the
  localhost connection runs as the user: `netstat -ano -p TCP` names its
  PID, `tasklist /V` its user, compared without case with `whoami`. The
  account `NT SERVICE\TomSecrets-<user SID>` of a system install answers
  for the user too: the own SID is read with `whoami /user`, and the name
  after the backslash is compared without case.
- **A Kubernetes node service** (`TSM_NODE_SERVICE=1`, exactly `1`, with
  `TSM_RUNTIME_DIR` naming the folder the pod mounts, usually `/run/tsm`):
  the checks are made against root instead of the user. The folder is a
  directory of root's that group and others cannot write, `client.sock` a
  socket of root's (any mode: a pod's program runs as any user), and the
  process answering runs as root (`SO_PEERCRED`, whose user the kernel
  names even when the service runs in the node's PID namespace and no pid
  is seen; uid 0, or the name `root`). Ignored on Windows.

- Java 16 has no foreign-function call, so on Windows the client runs the
  OS's own tools (from `System32`, no shell, 10 s each). Each connection
  runs `netstat` and `tasklist /V` (the slow one, often several hundred
  milliseconds), the first also `whoami` twice; a `SecretsClient`
  connects once and keeps its connection.
- A check that fails closes the connection before a byte is sent and
  throws `SERVICE_UNTRUSTED`, with `reason()` `owner` (another owner, a
  link, no directory or socket, or unreadable), `mode` (open to group or
  others) or `peer_user` (the process answering runs as another user, or
  cannot be measured):

  ```text
  not this user's secrets service: the runtime directory is open to
  others (mode 755) (/tmp/tsm-1000); nothing was sent
  ```

- A missing runtime directory or socket stays `NOT_RUNNING`. On a shared
  host without `XDG_RUNTIME_DIR`, another user who made `/tmp/tsm-<uid>`
  first cannot hand the program a value of his choosing.

## Further documentation

| Document | What is there |
| --- | --- |
| [The protocol](../../protocol/protocol.md) | The reference grammar (section 4), the client endpoint (section 5), approvals and client tokens (section 7), the optional features (section 8), the error kinds (section 10) |
| [Conformance suite](../../conformance/README.md) | The fake service and the cases every client runs (runner `java`) |
| [tsm](../dart/tsm/README.md) | The command line: secrets for shell scripts, and administering the service |
| [Serverless module](serverless/README.md) | The network gateway and deploy bundles, for functions without a service |
| [Rust client](../rust/README.md) | The same client for Rust |
| [CHANGELOG](CHANGELOG.md) | The changes per version |

## Developing

The library and its tests need nothing but a JDK. From this folder:

```sh
javac --release 16 -Xlint:all -Werror -d build/test-classes $(find src -name '*.java')
java -cp build/test-classes net.kyaw.tom.secrets.AllTests
```

`AllTests` is a plain main class (no test framework) and exits 1 when a test
fails. The `pom.xml` describes the artifact for Maven Central; its build
skips the tests, which the product's CI runs as above. Its profile `release`
adds the sources and javadoc jars, signs them with GPG and uploads them
through the Central Portal:

```sh
mvn -Prelease -Dgpg.skip verify   # the jars, unsigned, in target/
mvn -Prelease deploy              # signed and uploaded (server id central)
```

## Status

Version 0.5.0, protocol version 1 with the features `binary`, `getFile`, `realms` and `profiles`.
The tests check the library against every vector of the protocol document
that a client computes (references, discovery, port files, frames) and
against a small service on a local socket; the conformance suite runs it
against the fake service. It is built and tested with `javac --release 16`
on a JDK 17, and the `pom.xml`'s release profile builds with Maven 3.10.
Its first release on Maven Central waits for the verified namespace
`net.kyaw.tom`.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
