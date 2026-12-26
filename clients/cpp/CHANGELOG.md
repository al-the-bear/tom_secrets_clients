# Changelog

## 0.4.0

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
