# C client (`clients/c`)

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.

The C client of the Tom Secrets Manager: finds the local secrets service,
speaks its client protocol and parses and formats secret references.

## Overview

The Tom Secrets Manager keeps secrets in KDBX vaults and serves them to the
programs of one machine through a local **secrets service**. A program reads
a secret by its **reference** (`telegram.bot_token`,
`fleet/Db/Main#UserName`); the service resolves it, asks an approver when no
grant answers the request, and returns the value.

This library is the program's side of that. It finds the service in the
runtime directory of the OS user, connects over a Unix socket (on Windows a
localhost port, through Winsock), and sends `get`, `getMany` and `getFile`
requests, and for the clients the service admits to them the passkey
requests. It never opens a vault and never resolves a reference: the
service does both.

It is C99, distributed as source with CMake: the static library `tsm`
(target `tsm::tsm`), header `tsm/tsm.h`. It links only the C library,
threads (pthreads; Windows threads) and sockets, and on Windows the system's
`ws2_32`, `iphlpapi` and `advapi32`; its strict JSON, SHA-256 and RFC 3339
times are its own. It logs nothing.

## Installation

Add it to a CMake build:

```cmake
add_subdirectory(path/to/clients/c tsm)
target_link_libraries(my_program PRIVATE tsm::tsm)
```

or fetch a release by its tag (CMake 3.18 or later):

```cmake
include(FetchContent)
FetchContent_Declare(tsm
  GIT_REPOSITORY https://github.com/al-the-bear/tom_secrets_clients.git
  GIT_TAG clients/c/v0.7.0
  SOURCE_SUBDIR clients/c)
FetchContent_MakeAvailable(tsm)
target_link_libraries(my_program PRIVATE tsm::tsm)
```

or build and install it (`cmake -S clients/c -B build`, `cmake --build
build`, `cmake --install build --prefix /usr/local`) and find it with
`find_package(tsm)`, then link `tsm::tsm`. CMake 3.16 or later and a C99
compiler, on Linux, macOS or Windows. The secrets service must run on the same machine,
for the same OS user: the manager app starts it on a desktop, `tsm start` on
a server.

## Quick start

```c
#include <stdio.h>
#include <tsm/tsm.h>

static void waiting(const tsm_progress *p, void *context) {
    (void)context;
    fprintf(stderr, "waiting for %s\n", p->pending);
}

int main(void) {
    tsm_client *c;
    tsm_get_options opts = TSM_GET_OPTIONS_INIT;
    tsm_value *v;
    int rc;

    if (tsm_connect(&c, NULL) != TSM_OK) {
        fprintf(stderr, "%s\n", tsm_last_error(NULL)->message);
        return 1;
    }
    opts.field = "UserName";
    opts.on_progress = waiting;
    rc = tsm_get(c, "[env:prod]db.main", &opts, &v);
    if (rc == TSM_ERR_LOCKED) {
        fprintf(stderr, "unlock the Tom Secrets Manager first\n");
    } else if (rc != TSM_OK) {
        fprintf(stderr, "%s\n", tsm_last_error(c)->message);
    } else {
        printf("connecting as %s\n", tsm_value_text(v));
        tsm_value_free(v);
    }
    tsm_client_free(c);
    return rc == TSM_OK ? 0 : 1;
}
```

The first read of a secret by a program may wait for an approval: the
manager app (or a trusted device) asks the user. When no approver is
connected, `on_progress` hears the approval code to answer on a trusted
device.

## API

Every call that can fail returns a `tsm_error_kind` (`TSM_OK` on success).

### The client

| Function | What it does |
| --- | --- |
| `tsm_client_new(&c, options)` | A client that connects on its first call; `options` may be NULL. |
| `tsm_connect(&c, options)` | A client connected at once, so a missing service shows as `TSM_ERR_NOT_RUNNING` right away. |
| `tsm_get(c, ref, options, &v)` | Reads one secret into a `tsm_value`; `options` may be NULL. |
| `tsm_get_many(c, requests, count, options, &results)` | Reads 1 to 256 secrets under one approval prompt; `results` is an array of `count` `tsm_result`s in request order (`value`, or `kind`, `message`, `reason`); free it with `tsm_results_free`. |
| `tsm_get_file(c, ref, options, &f)` | Reads an attachment or a typed key as bytes, checked against its size and SHA-256. `TSM_ERR_UNSUPPORTED` when the service does not offer the features `binary` and `getFile`. |
| `tsm_open(c)` | Connects, unless a connection is open (tried again within the retry window). |
| `tsm_close(c)` | Closes the connection; a later call connects again. A call it ends is not tried again. |
| `tsm_client_free(c)` | Closes and frees the client; no call may run on it then. |
| `tsm_welcome_get(c, &w)` | The service's `welcome` on the current connection (`protocol`, `service_version`, `host`, `platform`, `features`, `feature_count`); 0 when there is none. |

- A client is thread-safe: calls from several threads overlap on its one
  connection (a reader thread takes the answers).
- After `TSM_ERR_NOT_RUNNING` or a dropped connection, the next call
  connects again.
- A call that fails as `TSM_ERR_NOT_RUNNING` is tried again for
  `retry_window_ms` (default 10 s) from its first failure, so a service
  restarting in an update fails no request (protocol.md 6.31): no runtime
  directory or socket, a refused connection, no `welcome` in time, or a
  connection that drops while the request waits (the request is sent
  again on a new connection). It waits 100 ms, then twice as long each
  time up to one second, and tries once more at the deadline. An error
  the service sent, `TSM_ERR_SERVICE_UNTRUSTED`, a protocol violation
  (`TSM_ERR_INTERNAL`), `TSM_ERR_MALFORMED` and a call ended by
  `tsm_close` are never tried again. Calls running at the same time each
  try again on their own and share the one new connection.

`tsm_client_options` (start from `TSM_CLIENT_OPTIONS_INIT`):

| Field | Default | Meaning |
| --- | --- | --- |
| `client_name` | the program's name | Shown in approval prompts; never trusted (the service measures the process). |
| `client_token` | none | A client token the program was granted before, sent with every connection. |
| `runtime_dir` | none | The runtime directory instead of the environment's (as `TSM_RUNTIME_DIR` names one). |
| `operating_system` | this platform's | `linux`, `macos` or `windows`. |
| `connect_timeout_ms` | 10000 | How long connecting and the service's `welcome` may take. |
| `client_language` | `c` | The language `hello` names for the library; the C++ client sets `cpp`. |
| `retry_window_ms` | 10000 | How long a call that fails as `TSM_ERR_NOT_RUNNING` is tried again, in ms (protocol.md 6.31 `retryWindowMs`); 0: never; negative: the default. |

`tsm_get_options` (start from `TSM_GET_OPTIONS_INIT`):

| Field | Meaning |
| --- | --- |
| `field` | The field, when the reference names none. |
| `dimensions` | Values for dimensions beside the reference: `{"env", "prod", NULL}`. |
| `no_wait` | Answer at once instead of waiting for an unlock or an approval (`TSM_ERR_LOCKED` when locked). |
| `timeout_ms` | How long the service may wait, capped by the service; -1 (the default) sends none. |
| `on_progress`, `progress_context` | Called with a `tsm_progress` (`pending`: `unlock` or `approval`; `approval_code` when no approver is connected) while the request waits; called on the connection's reader thread, so it must return quickly. |
| `want_client_token` | Ask for a client token with an "always" approval (`tsm_get` only). |
| `wait_on_rate_limit` | Wait out a `TSM_ERR_RATE_LIMITED` answer (its `retryAfterMs`, else one second) and send the request again. |

`tsm_request_options` (`TSM_REQUEST_OPTIONS_INIT`) for `tsm_get_many` has
`no_wait`, `timeout_ms`, `on_progress`, `progress_context` and
`wait_on_rate_limit`; each `tsm_request` carries `ref`, `field` and
`dimensions`.

### Values and files

| Function | Meaning |
| --- | --- |
| `tsm_value_text(v)` | The value as a NUL-terminated string; NULL for a binary value (read it with `tsm_value_bytes`). A value holding a NUL byte reads up to it here. |
| `tsm_value_bytes(v, &size)` | The value's bytes (text as UTF-8) and their count. |
| `tsm_value_encoding(v)` | `utf8` or `base64` (binary). |
| `tsm_value_reference(v)` | The reference as asked for. |
| `tsm_value_entry_store/uuid/source(v)`, `tsm_value_entry_fetched_at_ms(v)` | The entry it was read from; `source` is `github`, `file` or `cache`. |
| `tsm_value_version_modified_ms(v)`, `tsm_value_version_revision(v)` | The entry's version: compare it to see a change. |
| `tsm_value_expires_ms(v, &ms)` | 1 and the expiry when the entry has one. |
| `tsm_value_client_token(v)` | A client token the service granted, or NULL. |
| `tsm_value_bound_count(v)`, `tsm_value_bound_dimension/value(v, i)` | The dimension values the winning entry carries, sorted. |
| `tsm_value_free(v)` | Overwrites the buffer with zeros and frees the value. |

- There is no function that prints a value: nothing in the library shows a
  secret. The library overwrites the frames it read a value from once it has
  decoded them, and the client token on free.
- A string you copy out of `tsm_value_text` is yours to handle.
- A client token is yours to keep; pass it as `client_token` to a later
  client. The library never stores one.
- A `tsm_file` has `tsm_file_name`, `tsm_file_bytes`, `tsm_file_reference`
  and `tsm_file_free` (which overwrites the bytes).

### References

| Function | What it does |
| --- | --- |
| `tsm_reference_parse(text, &r)` | Parses a reference into a `tsm_reference` (`kind`, `key`, `store`, `segments`, `uuid`, `dimensions`/`values`, `field`, `field_given`, `realm`); a malformed one is `TSM_ERR_MALFORMED` whose `reason` names the rule it broke. |
| `tsm_reference_parse_ex(text, realms, &r)` | The same; `realms` 0 reads it without the realm grammar (protocol section 4.8), as a service without the feature does. |
| `tsm_reference_format(r, &text)` | The canonical form (free it with `tsm_free`); `TSM_ERR_INVALID_ARGUMENT` for a reference that has none. |
| `tsm_reference_free(r)` | Frees a parsed reference. |

```c
tsm_reference *r;
char *text;
tsm_reference_parse("[host:server1,env:prod]fleet/Db/Main#Password", &r);
tsm_reference_format(r, &text); /* "[env:prod,host:server1]fleet/Db/Main" */
tsm_free(text);
tsm_reference_free(r);
```

**Realms.** A device may hold several primaries, each a realm with its own
vaults; a reference names one with a prefix (`acme:db.main`) or a binding
(`[realm:acme]db.main`), and without one it means the device's default
realm. `r->realm` is the realm parsed (NULL: the default realm),
`tsm_value_entry_realm(v)` the realm a value was read in, and
`tsm_reference_format` writes the realm as a prefix
(`[realm:acme,env:prod]db.main` becomes `acme:[env:prod]db.main`). A
service that does not offer the feature `realms` never gets a reference
naming a realm: the call fails as `TSM_ERR_UNSUPPORTED` before anything is
sent.

`tsm_get`, `tsm_get_many` and `tsm_get_file` parse every reference locally
first: a malformed one fails without a round trip, and so do a field named
twice (`field_twice`) and a request over 64 KiB (`frame`).

### Passkeys

The passkey requests of protocol.md 5.8 (feature `passkey`) are for the
clients the service admits to them: the browser host and the Windows
passkey plugin, each found beside the service. Every other client is
refused (`TSM_ERR_DENIED`, reason `not_allowed_op`). No key ever reaches
the client: the service lists, signs and makes the passkeys.

| Function | What it does |
| --- | --- |
| `tsm_passkeys(c, url, rp_id, allow, n, no_wait, &list, &count)` | The page's passkeys of relying party `rp_id` (`entry_id`, `title`, `user_name`, `credential_id` base64url), only those `allow` names when `n > 0`; free with `tsm_passkeys_free`. |
| `tsm_passkey_get(c, url, rp_id, entry_id, hash, &s)` | The service's signature over the 32-byte client data `hash` with that passkey (`credential_id`, `authenticator_data`, `signature`, `user_handle`, base64url); free with `tsm_passkey_signature_free`. |
| `tsm_passkey_create(c, &request, &made)` | A new passkey for `request` (`url`, `rp_id`, `user_id`, `user_name`, `display_name`, `algorithms`, `exclude_credentials`, `timeout_ms`, `on_progress`), kept once the user confirms it in the app; free with `tsm_passkey_created_free`. `TSM_ERR_DENIED` with reason `excluded` when the site holds this account's passkey already. |
| `tsm_base64url_encode(bytes, n)`, `tsm_base64url_decode(text, &bytes, &n)` | base64url without padding, and back (either alphabet, padded or not); free with `tsm_free`. |

### Environment profiles

An environment profile is an entry of a vault that names environment
variables and the secret each is read from (protocol.md 5.9).

```c
const char *dims[] = {"env", "prod", NULL};
tsm_loaded_profile *loaded;
char **env;
if (tsm_load_profile(c, "fleet/Profiles/Web", dims, NULL, &loaded) == TSM_OK &&
    tsm_loaded_profile_environment(loaded, &env) == TSM_OK) {
    /* env: "NAME=value", ..., NULL: add it to the child's environment */
    tsm_environment_free(env);
}
tsm_loaded_profile_free(loaded); /* NULL allowed */
```

| Function | Does |
| --- | --- |
| `tsm_resolve_profile(c, profile, dims, &plan)` | The plan (`tsm_env_plan`: `profile`, `dimensions`, `description`, `variables` with `name`, `reference`, `delivery` `env` / `file` / `pipe`, `profile`, `bound`, and `digest`), never a value; free with `tsm_env_plan_free`. `TSM_ERR_UNSUPPORTED` when the service does not offer the feature `profiles`. |
| `tsm_load_profile(c, profile, dims, options, &loaded)` | The plan, then every value in one getMany naming it (one approval); a profile changed between the two is resolved once more. Free with `tsm_loaded_profile_free`, which overwrites the values. |
| `tsm_loaded_profile_environment(loaded, &env)` | The `env` variables as `NAME=value` strings, NULL-terminated; free with `tsm_environment_free`. |

### Lower-level functions

| Function | What it is |
| --- | --- |
| `tsm_discover(os, getenv_fn, context, uid, &endpoints)` | The runtime directory and endpoint files the client looks for; `TSM_ERR_NOT_RUNNING` when none can be named. |
| `tsm_current_operating_system()` | `linux`, `macos` or `windows` for this platform. |
| `tsm_read_port_file(text)` | The port of a Windows port file, or 0. |
| `tsm_error_kind_name(kind)`, `tsm_error_kind_from_wire(name)` | The protocol's name of a kind, and back. |
| `TSM_DEFAULT_FIELD`, `TSM_MAX_REFERENCE_BYTES`, `TSM_MAX_GET_MANY` | `Password`, 1024, 256. |
| `TSM_PROTOCOL_VERSION`, `TSM_CLIENT_VERSION` | The protocol version spoken (1) and this library's version. |

## Errors

A failing call returns its `tsm_error_kind`: the protocol's kinds
`TSM_ERR_LOCKED`, `TSM_ERR_DENIED`, `TSM_ERR_NOT_FOUND`, `TSM_ERR_AMBIGUOUS`,
`TSM_ERR_NEEDS_UNLOCK`, `TSM_ERR_UNAVAILABLE`, `TSM_ERR_OFFLINE`,
`TSM_ERR_TOKEN_EXPIRED`, `TSM_ERR_MALFORMED`, `TSM_ERR_TIMEOUT`,
`TSM_ERR_RATE_LIMITED`, `TSM_ERR_UNSUPPORTED`, `TSM_ERR_INTERNAL`, plus
`TSM_ERR_NOT_RUNNING` (no service found, or the connection lost),
`TSM_ERR_SERVICE_UNTRUSTED` (what answers is not this user's service; see
[Who answers](#who-answers)) and the library's own
`TSM_ERR_INVALID_ARGUMENT` and `TSM_ERR_NO_MEMORY`. The codes are ABI: a
new kind is appended, never renumbered.

`tsm_last_error(c)` gives the calling thread's last error (of any client;
`c` may be NULL): `kind`, `message` (for people; never a value, token or
key), `reason` (or NULL) and `retry_after_ms` (or -1). It stays valid until
the thread's next failing call.

An unknown kind from a later service is `TSM_ERR_INTERNAL`, and so are
`not_running` and `service_untrusted` sent by a service (no one sends
them), and a service that breaks the protocol (an answer frame over 1 MiB,
an unknown frame type or a malformed payload closes the connection).
Denied, ambiguous and not found are never retried; rate limits are waited
out only with `wait_on_rate_limit`.

## Configuration

The library looks for the service in the runtime directory of the OS user:
the first of these candidates (protocol.md 3.1) that holds the service's
client endpoint, else the first:

| OS | Where |
| --- | --- |
| any | `$TSM_RUNTIME_DIR` alone when set (containers, tests), or the `runtime_dir` option; either may list several directories (`:`, `;` on Windows) |
| Linux | `$XDG_RUNTIME_DIR/tsm/`, then `/run/user/<uid>/tsm/` when that folder is the user's own (mode 0700), then `/tmp/tsm-<uid>/` |
| macOS | `$TMPDIR/tsm/`, then `/tmp/tsm-<uid>/` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\run\` (`client.port`, `client.token`) |

- No socket or port file, an unreadable port file or a refused connection is
  `TSM_ERR_NOT_RUNNING`.
- On Linux and macOS the endpoint is a Unix socket, whose path the OS limits
  to about 100 bytes: a `TSM_RUNTIME_DIR` may be relative to the working
  directory to stay under it.
- On Windows the client token is re-read at every connect, because it
  changes with every service start.

### Who answers

A program takes what it is answered as its secret, so before the library
sends anything, `hello` included, it checks that the endpoint is its
user's own (protocol.md 3.3):

- **Linux and macOS, before connecting:** `lstat` (a link is not
  followed) of the runtime directory and of `client.sock`. Each must be
  what it should be itself (a directory; a socket), belong to the
  process's user (`getuid`) and give group and others nothing (mode 0700
  and 0600). A missing directory or socket is `TSM_ERR_NOT_RUNNING`.
- **Once connected:** the process answering runs as the same user:
  `SO_PEERCRED` on Linux, `getpeereid` on macOS. On Windows, the process
  owning the service's end of the localhost connection
  (`GetExtendedTcpTable`: the row whose local port is the service's and
  whose remote port is the client's) and its token's user SID, compared
  with the process's own (`EqualSid`). The account
  `NT SERVICE\TomSecrets-<user SID>` of a system install answers for the
  user too: its SID, `S-1-5-80-...`, is derived from the service's name
  with the library's own SHA-1. A peer that cannot be measured fails the
  check. Windows has no file checks.

**A Kubernetes node service** (`TSM_NODE_SERVICE=1`, exactly `1`, with
`TSM_RUNTIME_DIR` naming the folder the pod mounts, usually `/run/tsm`):
the checks are made against root instead of the user. The runtime
directory is a directory itself that belongs to root and that group and
others cannot write (mode `& 022` is 0), `client.sock` a socket itself
that belongs to root (any mode: a pod's program runs as any user), and the
process answering runs as root. On Linux the uid of `SO_PEERCRED` is taken
even when it names no pid (0): the node service runs in the node's PID
namespace, not the pod's. The library reads the variable with `getenv`
when it connects. Ignored on Windows.

A check that fails closes the connection and returns
`TSM_ERR_SERVICE_UNTRUSTED`; `tsm_last_error` gives the `reason` (`owner`:
another owner, a link or no directory or socket, or unreadable; `mode`:
open to group or others; `peer_user`: the process answering runs as
another user) and a message saying what is wrong and that nothing was
sent:

```text
not this user's secrets service: the runtime directory is open to others
(mode 755) (/run/user/1000/tsm); nothing was sent
```

Unlike `TSM_ERR_NOT_RUNNING`, it is not a stopped service: something that
is not the user's own sits in the service's place.

## Further documentation

| Document | What is there |
| --- | --- |
| [The protocol](../../protocol/protocol.md) | The reference grammar (section 4), the client endpoint (section 5), approvals and client tokens (section 7), the optional features (section 8), the error kinds (section 10) |
| [Conformance suite](../../conformance/README.md) | The fake service and the cases every client runs (runner `c`) |
| [tsm](../dart/tsm/README.md) | The command line: secrets for shell scripts, and administering the service |
| [Java client](../java/README.md) | The same client for Java |
| [CHANGELOG](CHANGELOG.md) | The changes per version |

## Developing

From this folder:

```sh
cmake -S . -B build -DTSM_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

The tests run from this folder (they read `../../protocol/vectors`); `ctest`
sets that. On Windows, MSBuild refuses paths over 260 characters: a clone
deep in the file system, with a build folder below it, can exceed that
(enable long paths in Windows, or clone to a shorter path).

## Status

Version 0.7.0, protocol version 1 with the features `binary`, `getFile`,
`passkey`, `realms` and `profiles`; it checks who answers before it sends anything and tries a
call again across a service restart.
The tests check the library against every vector of the protocol document
that a client computes (references, discovery, port files, frames), the
checks of who answers on recorded facts and on a real runtime directory
and socket, and against a small service on a local socket; the
conformance suite runs it against the fake service. It builds with
warnings as errors and passes its tests and every conformance table on
macOS (Apple clang), Linux (gcc 13 and clang 18) and Windows (MSVC 2022,
`/W4 /WX`; the conformance case for the Windows endpoint included). The
tests also pass under AddressSanitizer and UBSan (with LeakSanitizer on
Linux) and ThreadSanitizer, and the conformance tables under
AddressSanitizer and UBSan.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
