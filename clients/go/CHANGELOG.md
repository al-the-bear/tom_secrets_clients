# Changelog

## 0.6.0

- **[D] Environment profiles** (protocol.md 5.9): `ResolveProfile` answers a
  profile's plan (its variables, references, deliveries and the overlays
  that won, never a value); `LoadProfile` reads the plan, then every value in
  one `getMany` naming it (`WithProfile`, `profile {ref, dims, digest}`), so one
  approval covers them all, and resolves a profile changed between the
  two (`profile_changed`) once more; the loaded profile's `env`
  variables as an environment for a child process. `hello` names the
  feature `profiles`. Tested against the conformance table
  `profiles.json`.

## 0.5.0

- **The runtime directory by protocol.md 3.1's candidates:** `Candidates` and `DiscoverWith` (with `lstat` and `lookFor`). On
  Linux `/run/user/<uid>/tsm/` comes between `$XDG_RUNTIME_DIR/tsm/` and
  `/tmp/tsm-<uid>/` when that folder is the user's own (mode 0700), and
  `TSM_RUNTIME_DIR` may list several directories (`:`, `;` on Windows). The
  client takes the first candidate holding the client endpoint, else the
  first, so it finds a system-installed service from an SSH session without
  `XDG_RUNTIME_DIR`. Tested against the discovery vectors (with the facts of
  `/run/user/<uid>`) and the conformance suite's candidate cases.

## 0.4.0

- Realms in references (protocol.md 4.8, the feature `realms`, which
  `hello` now names): `ParseReference` reads a `<realm>:` prefix and a
  `[realm:<name>]` binding (`Realm`, `RealmGiven`; reasons `bad_realm`,
  `duplicate_realm`; the option `WithoutRealms()` parses without them,
  `MaxRealmBytes`), the canonical form writes the realm as a prefix,
  `Entry.Realm` is the realm a value was read in. A reference naming a
  realm sent to a service without the feature fails as `KindUnsupported`
  (`details.features` `["realms"]`) before anything is sent.
- A call that finds the service not running, or whose connection drops
  while it waits for its answer, is tried again on a new connection until
  the retry window has passed since its first failure (protocol.md 6.31
  `retryWindowMs`): waits of 100 ms doubling up to a second, ended at once
  by a cancelled context. `WithRetryWindow` (default `DefaultRetryWindow`,
  10 seconds; 0 never tries again). Errors the service sends,
  `service_untrusted`, protocol violations, `malformed` and a call ended
  by `Close` are not tried again. `ClientVersion` 0.4.0.

## 0.3.0

- A Kubernetes node service (`TSM_NODE_SERVICE=1`, protocol.md 3.3): the
  runtime directory and `client.sock` are root's (the directory writable
  by root alone, the socket any mode) and the process answering runs as
  root, its uid read even across PID namespaces (`SO_PEERCRED` with pid 0
  on Linux). `NodeInspector` with `NodePeerUser`, which `SystemInspector`
  implements; an `Inspector` without it is asked `PeerUser`. Ignored on
  Windows. `ClientVersion` 0.3.0.

## 0.2.1

- Who answers on Windows: the account `NT SERVICE\TomSecrets-<user SID>`
  of the user's system-installed service answers for the user too; its SID
  is derived from the service's name (`crypto/sha1`).

## 0.2.0

- Who answers (protocol.md 3.3): before it sends anything, `hello`
  included, the client checks on Linux and macOS that the runtime directory
  and `client.sock` themselves (no link followed) belong to the process's
  uid and give group and others nothing, and once connected that the
  process answering runs as the same user (`SO_PEERCRED` on Linux,
  `LOCAL_PEERCRED` on macOS, on Windows the owner of the TCP connection's
  other end and its token's user SID). The standard library only.
- The error kind `KindServiceUntrusted` with `Reason()` `owner`, `mode` or
  `peer_user` (`ReasonOwner`, `ReasonMode`, `ReasonPeerUser`); a service
  that sends it is `KindInternal`.
- `WithInspector`, `Inspector`, `SystemInspector` and `FileFacts`: the
  measuring, replaceable in tests.

## 0.1.0

- The client endpoint of the Tom Secrets Manager protocol, version 1, for
  Go 1.22 and later: finding the service (runtime directory, Unix socket, or
  on Windows the localhost port and the client token re-read at every
  connect), frames with their limits and strict JSON payloads (no duplicate
  member names), `hello` / `welcome`, `Get` and `GetMany`.
- `GetFile` for a service that offers the features `binary` and `getFile`:
  the attachment's chunks, checked against its size and SHA-256.
- Waiting for an unlock or an approval: `NoWait`, `WithTimeout`,
  `WithProgress` with the approval code; `rate_limited` waited out with
  `WaitOnRateLimit`; every call takes a `context.Context`.
- `ParseReference` / `FormatReference`: the reference grammar, its canonical
  form and the malformed reasons, refused locally.
- `Value`, masked in every `fmt` verb, `encoding/json` and `log/slog`, its
  buffer overwritten by `Close`.
- `*tsm.Error` with `Kind` for `errors.As`; a `Client` safe for concurrent
  use; the standard library only, no logging.
