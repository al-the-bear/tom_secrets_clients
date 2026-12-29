# Changelog

## 0.7.0

- **[D] Environment profiles** (protocol.md 5.9): `tsm_resolve_profile` answers a
  profile's plan (its variables, references, deliveries and the overlays
  that won, never a value); `tsm_load_profile` reads the plan, then every value in
  one `getMany` naming it (`profile {ref, dims, digest}`), so one
  approval covers them all, and resolves a profile changed between the
  two (`profile_changed`) once more; the loaded profile's `env`
  variables as `NAME=value` strings for a child process (`tsm_loaded_profile_environment`). `hello` names the
  feature `profiles`. Tested against the conformance table
  `profiles.json`.

## 0.6.0

- **The runtime directory by protocol.md 3.1's candidates:** `tsm_runtime_candidates`, `tsm_discover_with` (with `tsm_lstat_fn` and the endpoint looked for). On
  Linux `/run/user/<uid>/tsm/` comes between `$XDG_RUNTIME_DIR/tsm/` and
  `/tmp/tsm-<uid>/` when that folder is the user's own (mode 0700), and
  `TSM_RUNTIME_DIR` may list several directories (`:`, `;` on Windows). The
  client takes the first candidate holding the client endpoint, else the
  first, so it finds a system-installed service from an SSH session without
  `XDG_RUNTIME_DIR`. Tested against the discovery vectors (with the facts of
  `/run/user/<uid>`) and the conformance suite's candidate cases.

## 0.5.0

- Realms in references (protocol.md 4.8, the feature `realms`, which
  `hello` now names): `tsm_reference_parse` reads a `<realm>:` prefix and
  a `[realm:<name>]` binding (`tsm_reference.realm`; reasons `bad_realm`,
  `duplicate_realm`; `tsm_reference_parse_ex(text, 0, &r)` parses without
  them, `TSM_MAX_REALM_BYTES`), `tsm_reference_format` writes the realm as
  a prefix, `tsm_value_entry_realm` is the realm a value was read in. A
  reference naming a realm sent to a service without the feature fails as
  `TSM_ERR_UNSUPPORTED` before anything is sent.
- A call that fails as `TSM_ERR_NOT_RUNNING` (no runtime directory or
  socket, a refused connection, no `welcome` in time, a connection that
  drops while the request waits) is tried again until the new option
  `retry_window_ms` of `tsm_client_options` (default 10000, 0 never) has
  passed since its first failure, a dropped request sent again on a new
  connection (protocol.md 6.31): waits of 100 ms, doubled up to 1 s.
  Errors the service sent, `TSM_ERR_SERVICE_UNTRUSTED`, protocol
  violations, `TSM_ERR_MALFORMED` and calls ended by `tsm_close` are not
  tried again. `tsm_client_options` gains the field at its end (start from
  `TSM_CLIENT_OPTIONS_INIT`, which sets the default).

## 0.4.0

- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol section 3.3):
  the runtime directory and `client.sock` are root's (the directory
  writable by root alone, the socket any mode) and the process answering
  runs as root, its uid read even across PID namespaces (Linux
  `SO_PEERCRED` naming no pid). Read with `getenv` when connecting;
  ignored on Windows.

## 0.3.2

- The connection to the service stays with the program that opened it:
  closed on exec on Linux and macOS (`FD_CLOEXEC`), not inherited by a
  child on Windows (`HANDLE_FLAG_INHERIT` cleared). The service serves a
  connection only while every process holding it is the program it
  measured (protocol.md 3.3), so a program that runs others keeps its
  grants.

## 0.3.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too; its SID
  is derived from the service's name with the library's own SHA-1.

## 0.3.0

- Who answers (protocol.md 3.3), checked before anything is sent, `hello`
  included: on Linux and macOS the runtime directory and `client.sock`
  (with `lstat`, a link not followed) are a directory and a socket
  themselves, belong to the process's user and give group and others
  nothing; once connected, the process answering runs as the same user
  (`SO_PEERCRED` on Linux, `getpeereid` on macOS, on Windows the owner of
  the service's end of the TCP connection and its token's user SID).
- The error code `TSM_ERR_SERVICE_UNTRUSTED` (`service_untrusted`), appended
  to `tsm_error_kind`, with the reason `owner`, `mode` or `peer_user`. A
  service that sends the kind is read as `TSM_ERR_INTERNAL`.
- On Windows the library also links `iphlpapi` and `advapi32`.

## 0.2.0

- The passkey requests of protocol.md 5.8 (feature `passkey`), for the
  clients the service admits to them (the browser host and the Windows
  passkey plugin): `tsm_passkeys` lists a page's passkeys by name and
  credential id, `tsm_passkey_get` answers the service's signature,
  `tsm_passkey_create` makes a passkey once the user confirms it in the
  app; never a key. `TSM_ERR_UNSUPPORTED` from a service without the
  feature.
- `tsm_base64url_encode` and `tsm_base64url_decode`.

## 0.1.0

- The client endpoint of the Tom Secrets Manager protocol, version 1, in
  C99 with CMake: finding the service (runtime directory, Unix socket, or on
  Windows the localhost port and the client token re-read at every connect),
  frames with their limits and strict JSON payloads, `hello` / `welcome`,
  `tsm_get` and `tsm_get_many`.
- `tsm_get_file` for a service that offers the features `binary` and
  `getFile`: the attachment's chunks, checked against its size and SHA-256.
- Waiting for an unlock or an approval: `no_wait`, `timeout_ms`,
  `on_progress` with the approval code; rate limits waited out with
  `wait_on_rate_limit`.
- `tsm_reference_parse` / `tsm_reference_format`: the reference grammar, its
  canonical form and the malformed reasons, refused locally.
- `tsm_value`, overwritten by `tsm_value_free`; no function prints one.
- `tsm_error_kind` codes and `tsm_last_error`; a thread-safe client; no
  dependencies beyond the C library, threads and sockets; no logging.
