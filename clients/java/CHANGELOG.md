# Changelog

## 0.5.0

- **[D] Environment profiles** (protocol.md 5.9): `resolveProfile` answers a
  profile's plan (its variables, references, deliveries and the overlays
  that won, never a value); `loadProfile` reads the plan, then every value in
  one `getMany` naming it (`profile {ref, dims, digest}`), so one
  approval covers them all, and resolves a profile changed between the
  two (`profile_changed`) once more; the loaded profile's `env`
  variables as an environment for a child process. `hello` names the
  feature `profiles`. Tested against the conformance table
  `profiles.json`.

## 0.4.0

- **The runtime directory by protocol.md 3.1's candidates:** `Discovery.candidates`, `Discovery.PathFacts`, `Discovery.systemLstat`, and `Discovery.discover` with `lstat` and `lookFor`. On
  Linux `/run/user/<uid>/tsm/` comes between `$XDG_RUNTIME_DIR/tsm/` and
  `/tmp/tsm-<uid>/` when that folder is the user's own (mode 0700), and
  `TSM_RUNTIME_DIR` may list several directories (`:`, `;` on Windows). The
  client takes the first candidate holding the client endpoint, else the
  first, so it finds a system-installed service from an SSH session without
  `XDG_RUNTIME_DIR`. Tested against the discovery vectors (with the facts of
  `/run/user/<uid>`) and the conformance suite's candidate cases.

## 0.3.0

- Realms in references (protocol.md 4.8, the feature `realms`, which
  `hello` now names): `SecretReference.parse` reads a `<realm>:` prefix
  and a `[realm:<name>]` binding (`realm()`, `realmGiven()`; reasons
  `bad_realm`, `duplicate_realm`; `parse(text, false)` parses without
  them, `MAX_REALM_BYTES`), the canonical form writes the realm as a
  prefix, `SecretEntry.realm()` is the realm a value was read in. A
  reference naming a realm sent to a service without the feature fails as
  `UNSUPPORTED` (`details.features` `["realms"]`) before anything is sent.
- A call that fails as `NOT_RUNNING` (no service, a refused connection, no
  `welcome`, a connection that drops while the request waits) is tried
  again for `ClientOptions.retryWindow` (protocol.md 6.31 `retryWindowMs`,
  default 10 seconds, `Duration.ZERO` off), waiting 100 ms, doubled up to
  1 second; a dropped request is sent again on a new connection.
  `SecretsClient.DEFAULT_RETRY_WINDOW`.
- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol section 3.3):
  the runtime directory and `client.sock` are root's (the directory
  writable by root alone, the socket any mode) and the process answering
  runs as root, its user read from `SO_PEERCRED` (`LOCAL_PEERCRED` on
  macOS), which names it also across PID namespaces.
  `PeerCheck.checkNodeFiles`, `PeerCheck.checkNodePeer`,
  `Inspector.nodePeerUser`. Ignored on Windows.
- `hello` sends the version 0.3.0.

## 0.2.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too. The own
  SID is read with `whoami /user`; the peer's name after the backslash is
  compared without case.

## 0.2.0

- The client checks who answers before it sends anything, `hello`
  included (protocol.md 3.3). On Linux and macOS the runtime directory and
  `client.sock` must be a directory and a socket themselves, the user's
  and closed to group and others (read without following a link), and the
  process answering must run as the user (`SO_PEERCRED`, on macOS
  `LOCAL_PEERCRED`). On Windows the owner of the service's end of the
  localhost connection must be the user, read with `netstat`, `tasklist`
  and `whoami`.
- A new kind `SecretsException.Kind.SERVICE_UNTRUSTED` (`reason()`
  `owner`, `mode`, `peer_user`); like `NOT_RUNNING` it is never read from
  a service, which sending it gets `INTERNAL`.
- `hello` sends the version 0.2.0.

## 0.1.0

- `SecretsException`'s details are not serialized (a deserialized
  exception answers no details): JDK 21's `serial` lint, an error under
  `-Werror`, refuses a non-serializable field there.
- The client endpoint of the Tom Secrets Manager protocol, version 1, for
  Java 16 and later: finding the service (runtime directory, Unix socket
  through `UnixDomainSocketAddress`, or on Windows the localhost port and the
  client token re-read at every connect), frames with their limits and
  strict JSON payloads, `hello` / `welcome`, `get` and `getMany`.
- `getFile` for a service that offers the features `binary` and `getFile`:
  the attachment's chunks, checked against its size and SHA-256.
- Waiting for an unlock or an approval: `noWait`, `timeout`, `onProgress`
  with the approval code; `RATE_LIMITED` waited out with `waitOnRateLimit`.
- `SecretReference.parse` / `format`: the reference grammar, its canonical
  form and the malformed reasons, refused locally.
- `SecretValue`, masked in `toString`, its buffer overwritten by `close`.
- `SecretsException` with `Kind`; a thread-safe `SecretsClient`; no
  dependencies, no logging.
