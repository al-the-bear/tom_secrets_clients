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

- **The runtime directory by protocol.md 3.1's candidates:** `candidates()`, `discover_with()` with `LookFor`, and `discovery::system_lstat`. On
  Linux `/run/user/<uid>/tsm/` comes between `$XDG_RUNTIME_DIR/tsm/` and
  `/tmp/tsm-<uid>/` when that folder is the user's own (mode 0700), and
  `TSM_RUNTIME_DIR` may list several directories (`:`, `;` on Windows). The
  client takes the first candidate holding the client endpoint, else the
  first, so it finds a system-installed service from an SSH session without
  `XDG_RUNTIME_DIR`. Tested against the discovery vectors (with the facts of
  `/run/user/<uid>`) and the conformance suite's candidate cases.

## 0.3.0

- Realms in references (protocol.md 4.8, the feature `realms`, which
  `hello` now names): `Reference::parse` reads a `<realm>:` prefix and a
  `[realm:<name>]` binding (`realm`, `realm_given()`; reasons `bad_realm`,
  `duplicate_realm`; `Reference::parse_with(text, false)` parses without
  them, `MAX_REALM_BYTES`), the canonical form writes the realm as a
  prefix, `Entry::realm` is the realm a value was read in. A reference
  naming a realm sent to a service without the feature fails as
  `Error::Unsupported` (`details.features` `["realms"]`) before anything is
  sent.
- Calls tried again across a service restart (protocol.md 6.31): a call
  that fails as `NotRunning` (no service, a refused connection, no
  `welcome`, a connection dropped while the request waits) is tried again
  until `ClientOptions::retry_window` (default `DEFAULT_RETRY_WINDOW`,
  10 s; `Duration::ZERO`: never) has passed since its first failure,
  waiting 100 ms, doubled up to 1 s. A request whose connection dropped is
  sent again on a new connection. Errors the service sent,
  `ServiceUntrusted`, `Internal`, `Malformed` and calls ended by `close()`
  are not tried again. The tokio client takes the same option.
- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol.md 3.3): the
  runtime directory and `client.sock` are root's (the directory writable
  by root alone, the socket any mode) and the process answering runs as
  root, its uid read even across PID namespaces (`SO_PEERCRED` with pid
  0). `trust::node_service`, `trust::check_node_files`,
  `trust::check_node_peer`, `Inspector::node_peer_user` (a provided
  method). Ignored on Windows.

## 0.2.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too; its SID
  is derived from the service's name with the crate's own SHA-1.
  `trust::windows_service_name`, `trust::windows_service_sid`,
  `trust::peer_is_own`.

## 0.2.0

- Who answers (protocol.md 3.3): before it sends anything, the client
  checks the runtime directory and `client.sock` with `lstat` (Linux,
  macOS) and, once connected, the user of the process answering
  (`SO_PEERCRED`, `getpeereid`; on Windows `GetExtendedTcpTable` and the
  owning process's token SID).
- `Error::ServiceUntrusted` (`ErrorKind::ServiceUntrusted`,
  `service_untrusted`) with the reason `owner`, `mode` or `peer_user`; a
  service that sends the kind is answered with `Internal`.
- The module `trust` (`Inspector`, `SystemInspector`, `check_client_files`,
  `check_client_peer`) and `ClientOptions::inspector`.

## 0.1.0

- The client endpoint of the Tom Secrets Manager protocol, version 1, for
  Rust 1.70 and later: finding the service (runtime directory, Unix socket,
  or on Windows the localhost port and the client token re-read at every
  connect), frames with their limits and strict JSON payloads, `hello` /
  `welcome`, `get` and `get_many`.
- `get_file` for a service that offers the features `binary` and `getFile`:
  the attachment's chunks, checked against its size and SHA-256.
- Waiting for an unlock or an approval: `no_wait`, `timeout`, `on_progress`
  with the approval code; `rate_limited` waited out with
  `wait_on_rate_limit`.
- `Reference::parse` / `format`: the reference grammar, its canonical form
  and the malformed reasons, refused locally.
- `Value`, masked in `Display` and `Debug`, its buffer overwritten on drop.
- `Error`, one variant per kind; a blocking `Client` that is `Send` and
  `Sync`; the feature `tokio` with an async client over tokio's blocking
  pool. No dependency without that feature, no logging.
