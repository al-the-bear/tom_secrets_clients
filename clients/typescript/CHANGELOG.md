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

- **The runtime directory by protocol.md 3.1's candidates:** `candidates()`, and `discover()` takes `lstat` and `lookFor`. On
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
  and a `[realm:<name>]` binding (`realm`, `realmGiven`; reasons
  `bad_realm`, `duplicate_realm`; `{ realms: false }` parses without them,
  `maxRealmBytes`), the canonical form writes the realm as a prefix,
  `SecretEntry.realm` is the realm a value was read in. A reference naming
  a realm sent to a service without the feature fails as `unsupported`
  (`details.features` `['realms']`) before anything is sent.
- A service restarting fails no request (protocol.md 6.31): a call that
  fails as `not_running` (no runtime directory, no socket or port file, a
  refused connection, no `welcome` in time, a connection dropped while the
  request waits) is tried again, on a new connection, until the new option
  `retryWindowMs` (default 10000 ms, `0` never) has passed since its first
  failure, waiting 100 ms, then twice as long up to 1 s. Errors the service
  sent, `service_untrusted`, protocol violations, local `malformed` and a
  call ended by `close()` are not retried. `defaultRetryWindowMs`.

- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol.md 3.3): the
  runtime directory and `client.sock` are root's (the directory writable
  by root alone, the socket any mode) and the process answering runs as
  root, read with `lsof` or `ss` among root's processes. A process found
  that is not root's is refused, and so is one seen but never held; a peer
  out of sight (a pod's view of the node's namespaces) is accepted on the
  strength of the files. `nodeService`, `checkNodeFiles`, `checkNodePeer`,
  `nodeUser`, `peerOutOfSight`, `ClientInspector.nodePeerUser`. Ignored on
  Windows.

## 0.2.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too. The own
  SID is read with `whoami /user`; `ClientInspector.ownSid`.

## 0.2.0

- Who answers (protocol.md 3.3): before anything is sent, the runtime
  directory and `client.sock` must be the user's alone (Linux, macOS), and
  the process answering must run as the user, read with `lsof` (macOS),
  `ss` and `/proc` (Linux) or `netstat`, `tasklist` and `whoami`
  (Windows). A failed check is the new error kind `service_untrusted`,
  `reason` `owner`, `mode` or `peer_user`; nothing is sent.
- A peer the service has not accepted yet is held by no process: on Linux
  and macOS it is read again with growing delays, within about 1 s.
- `ClientOptions.inspector` and `systemClientInspector`: what is measured
  of the endpoint, replaceable in tests.

## 0.1.0

- The client endpoint of the Tom Secrets Manager protocol, version 1, for
  Node.js 18 and later: finding the service (runtime directory, Unix socket,
  or on Windows the localhost port and the client token re-read at every
  connect), frames with their limits and strict JSON payloads, `hello` /
  `welcome`, `get` and `getMany`.
- `getFile`: an attachment or a typed key as bytes over binary frames
  (features `binary` and `getFile`, named in every `hello`), checked against
  its size and SHA-256; `unsupported` when the service does not offer both.
  `SecretFile`, masked in every printable form, with `dispose`.
- Waiting for an unlock or an approval: `wait`, `timeoutMs`, progress
  notices with the approval code; `rate_limited` waited out on request.
- `SecretReference.parse` / `format`: the reference grammar, its canonical
  form and the malformed reasons, refused locally.
- `SecretValue`, masked in every printable form, with `dispose`.
- One package for TypeScript and JavaScript: CommonJS with type
  declarations, no runtime dependencies.
