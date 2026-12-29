# Changelog

## 0.6.0

- **[D] Environment profiles** (protocol.md 5.9): `resolve_profile` answers a
  profile's plan (its variables, references, deliveries and the overlays
  that won, never a value); `load_profile` reads the plan, then every value in
  one `getMany` naming it (`profile {ref, dims, digest}`), so one
  approval covers them all, and resolves a profile changed between the
  two (`profile_changed`) once more; the loaded profile's `env`
  variables as an environment for a child process. `hello` names the
  feature `profiles`. Over the C client 0.7.0. Tested against the conformance table
  `profiles.json`.

## 0.5.0

- **The runtime directory by protocol.md 3.1's candidates:** Over the C client 0.6.0. On
  Linux `/run/user/<uid>/tsm/` comes between `$XDG_RUNTIME_DIR/tsm/` and
  `/tmp/tsm-<uid>/` when that folder is the user's own (mode 0700), and
  `TSM_RUNTIME_DIR` may list several directories (`:`, `;` on Windows). The
  client takes the first candidate holding the client endpoint, else the
  first, so it finds a system-installed service from an SSH session without
  `XDG_RUNTIME_DIR`. Tested against the discovery vectors (with the facts of
  `/run/user/<uid>`) and the conformance suite's candidate cases.

## 0.4.0

- Realms in references (protocol.md 4.8), over the C client's: the C
  client names `realms` in `hello`, `Reference::parse(text, realms = true)`
  reads a `<realm>:` prefix and a `[realm:<name>]` binding (`realm`,
  `realm_given()`), `format()` writes the realm as a prefix,
  `Entry::realm` is the realm a value was read in, and a reference naming
  a realm sent to a service without the feature throws `Unsupported`
  before anything is sent.
- Over the C client 0.5.0: a call that fails as `NotRunning` (no service,
  a refused connection, no `welcome` in time, a connection that drops
  while the request waits) is tried again for
  `ClientOptions::retry_window` (default 10 s, zero never) from its first
  failure (protocol.md 6.31). Errors the service sent, `ServiceUntrusted`,
  protocol violations, `Malformed` and calls ended by `close()` are not
  tried again.

## 0.3.0

- Over the C client 0.4.0: a Kubernetes node service
  (`TSM_NODE_SERVICE=1`) is checked against root, its runtime directory,
  `client.sock` and the process answering. Ignored on Windows.

## 0.2.2

- Over the C client 0.3.2: the connection is closed on exec (Linux,
  macOS) and not inherited by a child (Windows).

## 0.2.1

- Over the C client 0.3.1: on Windows the account of the user's
  system-installed service (`NT SERVICE\TomSecrets-<user SID>`) answers
  for the user too.

## 0.2.0

- Over the C client 0.3.0, which checks who answers before it sends
  anything (protocol.md 3.3): the runtime directory and `client.sock` are
  the user's alone, and the process answering runs as the user.
- `ErrorKind::ServiceUntrusted` (`service_untrusted`), with `reason()`
  `owner`, `mode` or `peer_user`.

## 0.1.0

- The C++17 client of the Tom Secrets Manager, header-only (`tsm/tsm.hpp`,
  CMake target `tsm::cpp`) over the C client 0.1.0: `Client` (move-only,
  thread-safe, `connect`, `get`, `get_many`, `get_file`, `welcome`),
  `GetOptions` / `RequestOptions` as aggregates (C++20 designated
  initializers work), progress through `std::function`, rate limits waited
  out on request.
- `tsm::Error` (a `std::runtime_error`) with `kind()`, `reason()` and
  `retry_after()`.
- `Value` and `File`: move-only, overwritten by their destructors, masked by
  `operator<<`.
- `Reference::parse` / `format`.
- `hello` names the language `cpp` (the C client's new `client_language`
  option).
