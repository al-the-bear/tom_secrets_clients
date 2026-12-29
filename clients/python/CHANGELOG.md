# Changelog

## 0.5.0

- **[D] Environment profiles** (protocol.md 5.9): `resolve_profile` answers a
  profile's plan (its variables, references, deliveries and the overlays
  that won, never a value); `load_profile` reads the plan, then every value in
  one `getMany` naming it (`profile {ref, dims, digest}`), so one
  approval covers them all, and resolves a profile changed between the
  two (`profile_changed`) once more; the loaded profile's `env`
  variables as an environment for a child process. `hello` names the
  feature `profiles`. Tested against the conformance table
  `profiles.json`.

## 0.4.0

- **The runtime directory by protocol.md 3.1's candidates:** `tsm.discovery.candidates()`, and `discover()` takes `lstat` and `look_for`. On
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
  and a `[realm:<name>]` binding (`realm`, `realm_given`; reasons
  `bad_realm`, `duplicate_realm`; `realms=False` parses without them), the
  canonical form writes the realm as a prefix, `SecretEntry.realm` is the
  realm a value was read in. A reference naming a realm sent to a service
  without the feature fails as `UNSUPPORTED` (`details.features`
  `["realms"]`) before anything is sent.
- A call that finds the service not running or whose connection drops
  before its answer is tried again on a new connection for
  `retry_window` seconds (protocol.md 6.31 `retryWindowMs`; default 10,
  `0` never), waiting 100 ms, then twice as long up to a second; a call
  ended by `close()` is not. `tsm.DEFAULT_RETRY_WINDOW`; the option
  `retry_window` of `tsm.Client` and `tsm.aio.Client`.
- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol section 3.3):
  the runtime directory and `client.sock` are root's (the directory
  writable by root alone, the socket any mode) and the process answering
  runs as root, its uid read even across PID namespaces.
  `trust.node_service`, `trust.check_node_files`, `trust.check_node_peer`,
  `Inspector.node_peer_user`. Ignored on Windows.

## 0.2.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too; its SID
  is derived from the service's name. `trust.windows_service_name`,
  `trust.windows_service_sid`, `trust.peer_is_own`.

## 0.2.0

- Who answers (protocol section 3.3): before it sends anything, every
  connect checks that the runtime directory and `client.sock` are the
  user's alone (`lstat`: no link, owned by the user, closed to group and
  others) and that the process answering runs as the user (`SO_PEERCRED`
  on Linux, `LOCAL_PEERCRED` on macOS, `GetExtendedTcpTable` and the
  process token's user SID on Windows).
- `ErrorKind.SERVICE_UNTRUSTED`, with `reason` `owner`, `mode` or
  `peer_user`; a service that sends it is `INTERNAL`.
- `tsm.trust`: the checks and the `Inspector` they measure through; the
  clients' option `inspector`.

## 0.1.0

- The client endpoint of the Tom Secrets Manager protocol, version 1, for
  Python 3.9 and later: finding the service (runtime directory, Unix
  socket, or on Windows the localhost port and the client token re-read at
  every connect), frames with their limits and strict JSON payloads,
  `hello` / `welcome`, `get` and `getMany`.
- `get_file` for a service that offers the features `binary` and
  `getFile`: the attachment's chunks, checked against its size and SHA-256.
- Waiting for an unlock or an approval: `wait`, `timeout_ms`, progress
  notices with the approval code; `rate_limited` waited out on request.
- `SecretReference.parse` / `format`: the reference grammar, its canonical
  form and the malformed reasons, refused locally.
- `SecretValue`, masked in every printable form, its buffer overwritten by
  `close`.
- `tsm.Client` (blocking, thread-safe, a connection of its own after
  `os.fork`) and `tsm.aio.Client` (asyncio); no dependencies, no logging.
