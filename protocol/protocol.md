# Tom Secrets Manager protocol, version 1

This document is the authority for how programs talk to the Tom Secrets
Manager's secrets service: how a client finds the service, the frames on a
connection, the reference grammar, every message of the client and the admin
endpoint, the error kinds and versioning. The JSON Schemas in
[`schema/`](schema/) and the test vectors in [`vectors/`](vectors/) are
derived from it and checked against it by `tool/check_protocol.py`; where
they disagree with this text, this text wins and they are wrong.

Every part is **phase A** unless marked **[B]**, **[C]** or **[D]**. A part
of a later phase is specified here with the rest, so that its wire format
is fixed; an implementation of an earlier phase does not send it and
refuses it as section 8 says.

Section 9 specifies the signed objects (grants, revocations, approval records
and key-change statements), the approval code and its token, and the approval
link with its handshake.

## 1. Endpoints

The service offers two local endpoints, kept apart so that a client library
can never reach an admin operation by mistake:

| Endpoint | Who | Messages |
| --- | --- | --- |
| client | any program of the service's OS user | `hello`, `get`, `getMany`; **[B]** `getFile`, `match`, `propose`; **[C]** `passkeys`, `passkeyGet`, `passkeyCreate`; **[D]** `rekeyFile`, `generate`, `entry.request`, `entry.state` |
| admin | the manager app and `tsm` | the challenge (`challenge`, `identify`, `identity`, `auth`, `authed`, `claim`, `claimed`), then the admin requests of section 6 |

A third, the **approval link** between a host's service and the manager apps
of the user's other devices, runs over its own handshake (section 9).

**[B]** The service also serves an **ssh-agent** endpoint that speaks the SSH
agent protocol (draft-miller-ssh-agent), not these frames: `agent.sock` in the
runtime directory on Linux and macOS, the named pipe `\\.\pipe\tsm-ssh-agent`
on Windows. `ssh` finds it through `SSH_AUTH_SOCK` or `IdentityAgent`. What it
answers and how its signatures are approved is 7.6.

Clients read. The one client message that writes is **[C]** `passkeyCreate`,
which the user confirms in the app first (5.8).

## 2. Framing

### 2.1 Frames

A connection carries frames in both directions. A frame is:

| Bytes | Content |
| --- | --- |
| 4 | the payload length `n`, unsigned, big-endian; the length counts the payload only, not this field or the type |
| 1 | the frame type |
| `n` | the payload |

| Type | Payload |
| --- | --- |
| `0` | one UTF-8 JSON object (2.2) |
| `1` | **[B]** a binary chunk (2.5) |
| other | reserved; a receiver closes the connection |

### 2.2 JSON payloads

- The payload is exactly one JSON object (RFC 8259) in UTF-8, without a byte
  order mark. Any whitespace and member order is accepted; the vectors use the
  compact form.
- An object with a duplicate member name, or a payload that is empty, not
  UTF-8, not JSON or not an object, is **malformed** (2.4).
- Every object has the member `op`, a string naming the message. Its other
  members are listed in sections 5 and 6 and in the message's schema.
- A receiver ignores members it does not know (section 8).
- Byte strings (keys, nonces, MACs, binary values, files) are standard base64
  with padding (RFC 4648 section 4). Times are RFC 3339 date-times in UTC
  ending in `Z` (`2026-11-13T09:00:00Z`, fractional seconds allowed), except
  `serviceStart` and `service.start`, which are integers of milliseconds since
  the Unix epoch.

### 2.3 Limits

| What | Limit |
| --- | --- |
| a frame sent to the service (a request) | payload at most 64 KiB (65,536 bytes) |
| a frame sent by the service (an answer, a progress notice, an event) | payload at most 1 MiB (1,048,576 bytes) |
| a reference | at most 1 KiB (1,024 bytes) of UTF-8, as sent |

A receiver checks the length field before reading the payload: a frame over
its limit closes the connection without the payload being read. Content
larger than an answer frame is sent as binary chunks **[B]**: a `getFile`
answer on the client endpoint (2.5), and on the admin endpoint any request
or answer over its limit, by chunked members (2.7).

### 2.4 Invalid frames

| Received | What the receiver does |
| --- | --- |
| a length over the limit | closes the connection |
| an unknown frame type, or type `1` where binary frames were not negotiated (section 8) | closes the connection |
| a malformed JSON payload (2.2) | the service answers `error` with kind `malformed` (no `id`) and closes the connection; a client closes the connection |
| a client's first frame that is not `hello`, or an admin's first frame that is not `identify`, `auth` or `claim` | as a malformed payload |

`vectors/frames.json` lists these cases (`invalid`) with the outcome
expected.

### 2.5 Binary chunks [B]

On the client endpoint a binary frame (type `1`) carries part of a
`getFile` answer. Its payload is the request `id` as 8 bytes, unsigned,
big-endian, followed by the chunk (at most 1 MiB minus 8 bytes). The chunks
of one answer follow its `file` message in order and are ended by its `end`
message, whose `sha256` is the SHA-256 of all chunks joined. Binary frames
are sent there only on a connection where both sides announced the feature
`binary` (section 8). On the admin endpoint binary frames carry chunked
members (2.7), under the feature `chunked`.

### 2.6 Requests, answers and ids

- Every request after the first frame carries `id`: a JSON integer from 1 to
  2^53 − 1, chosen by the client and unique among that client's requests that
  are still open on the connection. Its answer, any `progress` notice for it
  and an error about it repeat the `id`.
- Requests on one connection may overlap: a `get` waiting for an unlock does
  not block a second `get`, and answers may come in any order. A request whose
  `id` equals an open request's is answered `error` `malformed` (reason
  `duplicate_id`) and the open request goes on.
- `hello`, `welcome`, the challenge messages and the admin events have no
  `id`. An `error` without an `id` concerns the connection and is followed by
  the connection closing.
- A connection stays open for as long as the client likes. A library keeps
  one per process and reconnects after a dropped connection or `not_running`,
  trying a call again within its retry window (6.31).

### 2.7 Chunked members (admin endpoint)

A file crosses the admin endpoint inside a message: `save` and `vault.create`
carry a vault file, `vaultFileData` answers one (6.4). A message whose
payload would exceed its frame's limit (a request's 64 KiB, an answer's
1 MiB) carries its large string members as binary frames instead:

1. The JSON message goes first, without those members. Its `chunked` names
   them in order: `[{name, size, sha256}]`, each member's `size` and
   lowercase hex `sha256` taken over its UTF-8 bytes.
2. The members' UTF-8 bytes follow, joined in that order, as binary frames
   (type `1`) of the message's `id`: the id as 8 bytes, unsigned, big-endian,
   then a chunk of at most the frame's limit minus 8 bytes.
3. The receiver reads the message once all `size` bytes are in. It puts each
   member back as a string, and checks it against its `sha256`.

A sender moves the string members of at least 1,024 bytes; whatever is left
must fit one frame. All members of one message are at most 512 MiB. Chunked
members are used only on a connection where both sides announced the
feature `chunked`:

- the service in its `challenge` (`features`);
- the admin in `auth` or `claim` (`features`).

A sender may flush as it goes and tell its user how far a large message
has been written (the manager app does, for a save over 1 MiB); the
receiver sees nothing of that.

The service reads chunked requests only after the admin has authenticated,
so a peer that has not proved itself is never read past 64 KiB. A peer
without the feature is sent whole messages, and a `vaultFile` of a file over
the answer limit is refused to it (6.4).

Refused, and the connection closed:

- a chunk of an id with no message pending;
- more bytes than announced;
- a member whose SHA-256 differs;
- a chunked message on a connection without the feature.

## 3. Finding the service

### 3.1 The runtime directory

A service binds its endpoints in the **runtime directory** of its OS user,
and a client looks for them there. Both take it from the same ordered list
of **candidates**:

| OS | Candidates, in order |
| --- | --- |
| any | `$TSM_RUNTIME_DIR` alone, when it is set and not empty (containers and tests); it may list several directories, separated by `:` (`;` on Windows) |
| Linux | `$XDG_RUNTIME_DIR/tsm/` when `$XDG_RUNTIME_DIR` is set to an absolute path; `/run/user/<uid>/tsm/` when `/run/user/<uid>` is a directory (not a link) owned by the user with no access for group or others (mode 0700); `/tmp/tsm-<uid>/` |
| macOS | `$TMPDIR/tsm/` when `$TMPDIR` is set to an absolute path (the per-user `/var/folders/…/T/`); `/tmp/tsm-<uid>/` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\run\` when `LOCALAPPDATA` is set, else `%USERPROFILE%\AppData\Local\TomSecretsManager\run\`; with neither there is no candidate, and the service is `not_running` |

Trailing separators of an environment value are dropped before the name is
joined; an empty entry of a list is skipped and a repeated one counted once.
`<uid>` is the user's numeric id.

- **A service** binds in the **first** candidate, making the directory
  (mode 0700) when it is missing.
- **A client or admin** takes the first candidate that holds the endpoint it
  looks for (`client.sock` or `admin.sock`; on Windows `client.port` or
  `admin.port`), whatever its type, without following a link. With none, it
  takes the first, where the endpoint is then missing (`not_running`). The
  directory taken is checked as always (3.3, 6.0): a candidate holding an
  endpoint that is not the user's own is refused, never passed over.

`/run/user/<uid>` is the folder logind makes at a login. It is there also
where `XDG_RUNTIME_DIR` is not set: an SSH session that does not set it, or
a system-installed service, which takes nothing of its caller's
environment. So a service and its clients started with different environments
still meet. logind removes the folder when the user's last session ends,
unless lingering is on (`loginctl enable-linger <user>`). A service with
Unix sockets checks every 30 seconds that its runtime directory still holds
them. When they are gone, it makes the directory, its lock, its endpoints
and `service.json` again where they were. When the directory cannot be
made (its parent gone), the service logs `runtime_directory_gone` once and
tries again at each check, so it is back at the next login.

`/tmp/tsm-<uid>/` is a name anyone on the machine can take first. A
directory there that is not the user's own (another owner, a link, or open
to group or others) is never used: the service refuses to start in it and
does not change it, an admin refuses to connect (6.0), and so does every
client (3.3). A shared Linux host without `/run/user/<uid>` and without
`$XDG_RUNTIME_DIR` should set `TSM_RUNTIME_DIR` to a directory of the user's
own.

**[C] The App Group container (macOS).** A sandboxed client reaches no
runtime directory in `$TMPDIR`. The Safari Web Extension's handler, and the
browser host it starts, are such clients. When the service runs from the
manager app's tools folder and the app names its App Group (`TSMAppGroup`
in the app's `Info.plist`, the team-signed build), the service also offers
its client endpoint at
`~/Library/Group Containers/<group>/tsm/client.sock` (the folder mode
0700). The handler sets `TSM_RUNTIME_DIR` to that folder for the host. It
is the same endpoint: the same messages, the same measurement of the peer
(7.1) and the same grants. Nothing else of 3.2 is there.

### 3.2 What is in it

| File | OS | Content |
| --- | --- | --- |
| `client.sock` | Linux, macOS | the client endpoint, a Unix domain socket |
| `admin.sock` | Linux, macOS | the admin endpoint, a Unix domain socket |
| `client.port` | Windows | the client endpoint's localhost TCP port |
| `client.token` | Windows | the client token of this service start |
| `admin.port` | Windows | the admin endpoint's localhost TCP port |
| `agent.sock` | Linux, macOS | **[B]** the ssh-agent endpoint, a Unix domain socket (7.6); on Windows the agent is the named pipe `\\.\pipe\tsm-ssh-agent` (a system install's `\\.\pipe\tsm-ssh-agent-<the user's SID>`), whose ACL admits only the service's user and SYSTEM |
| `service.lock` | all | the single-instance lock (not for clients) |
| `service.json` | all | `{pid, start, protocol, client, admin, agent?}`: the service's PID, its start (milliseconds since the epoch), the protocol version and the endpoints (`{socket}` or `{port}`; **[B]** the ssh-agent's `{socket}` or `{pipe}` while it runs); no secret, for diagnostics |
| `in-app.lock` | all | held by an in-app service while it runs (6.7), which opens no endpoint; an admin that finds it held and no endpoint says the service runs inside the manager app (not for clients) |

- A **port file** holds the port in decimal, 1 to 65535, without a sign or
  leading zeros, optionally followed by one line end (LF or CR LF).
- **`client.token`** holds 32 random bytes in base64 (44 characters),
  optionally followed by one line end. It changes with every service start,
  so a library re-reads it at every connect and sends it as `hello.token`.
- The directory is the user's alone (mode 0700; on Windows an ACL of the user
  and SYSTEM, and under a system install the account of the user's system
  service, which writes the files but owns nothing). The service checks its
  owner and mode at every start, the directory itself and never what a link
  there points to.
- The sockets are the user's alone (mode 0600), whatever the umask the
  service started under.

A library that finds no runtime directory, no socket or port file, finds an
unreadable port file, or has its connection refused reports
**`not_running`**. `not_running` is not a message: no one sends it. What it
finds there it checks before it sends anything (3.3).

`vectors/discovery.json` pins the directory per OS and environment, and the
port files with the port each yields.

### 3.3 Who answers a client

A client sends no secret, but it takes what it is answered as the secret: a
process of another user in the service's place could hand a program a
database password or a token of its own choosing. So a client library,
like an admin (6.0), checks who answers before it sends anything, `hello`
included:

1. **The files**, before it connects (Linux, macOS). With `lstat` (a link
   is not followed): the runtime directory is a directory itself (no link to
   one), belongs to the user and gives group and others nothing (mode
   0700); `client.sock` is a socket itself, belongs to the user and gives
   group and others nothing (0600). A runtime directory or a socket that
   does not exist is `not_running`.
2. **The user of the process answering**, once connected: `SO_PEERCRED`
   on Linux, `LOCAL_PEERCRED` (or `getpeereid`) on macOS; on Windows the
   process owning the other end of the TCP connection
   (`GetExtendedTcpTable`: the row whose local port is the service's and
   whose remote port is the client's) and its token's user SID. It is the
   client's own user, or on Windows the account of that user's own system
   service (below). A peer that cannot be measured fails the check.

**A Windows system install** runs the user's service under an account of
its own, `NT SERVICE\TomSecrets-<the user's SID>`, a virtual account only
an administrator creates (with the service). Its SID follows from the
name: `S-1-5-80-` and the SHA-1 of the name in upper case, UTF-16LE, read
as five little-endian 32-bit numbers. A library computes it from its own
user's SID and accepts that account as answering for the user; a
library that reads no token (Node.js, Java) accepts the process whose
owner the OS's tools name `TomSecrets-<its own SID>`. Nothing else
changes: the runtime directory is the user's, and the files are checked
as above.

**[D]** **A node service** (K-A, 6.29) serves the pods of a Kubernetes
node: it runs as root, and its client socket lies in a folder of root's on
the node (`/run/tsm`, a hostPath the pod mounts read-only). A program in a
pod names it with `TSM_NODE_SERVICE=1` and `TSM_RUNTIME_DIR` (the folder);
the library then checks the same two things against root instead of its
own user: the folder is a directory of root's that group and others cannot
write, `client.sock` a socket of root's (open to every user: a pod's
program runs as any user), and the process answering runs as root. Root on
a node is trusted with everything on it anyway. The process answering is
read from the kernel's credentials of the connection (`SO_PEERCRED`, whose
user is given even when its pid is not: the node service runs in the node's
PID namespace, not the pod's). A library that reads no such credential
(Node.js, which asks the OS's tools for the process) cannot see the node
service's end of the connection from a pod at all (it lies in the node's
namespaces); it then takes check 1 alone, since only root can bind a socket
in a folder only root writes, and refuses a peer it does see that is not
root's or that no process holds. The variable is ignored on
Windows.

A library reaches these the way its language allows: the runtime's own
call, a foreign-function call into the OS, or, where the language has
neither (Node.js, Java on Windows), the OS's own tools; its README says
which. The service executable (6.0, check 3) is the admin's check only: a
client does not know which service its user runs.

A check that fails ends the connection before a byte is sent, and the
library reports **`service_untrusted`** with `details.reason`: `owner` (the
directory or socket belongs to someone else, or is no directory or socket),
`mode` (it is open to group or others) or `peer_user` (the process
answering runs as another user, or cannot be measured). Like `not_running`
it is not a message: no one sends it. A program can tell it from a stopped
service: something that is not the user's own sits in the service's place.

## 4. References

A reference names a secret: an entry and one of its fields, optionally with
dimension values. Every component that handles references — the service, the
client libraries, `tsm`, the editor, the Tom servers' provider
(`tom_secrets_provider`) — parses and formats them by this section. A
client never resolves a reference; it sends it and the service answers.

### 4.1 Grammar

```ebnf
reference   = [ qualifiers ] , target , [ "#" , field ] ;
qualifiers  = "[" , binding , { "," , binding } , "]" ;
binding     = name , ":" , value ;
target      = key | path | uuid-ref ;
key         = name , { "." , name } ;              (* no "/" : a key *)
path        = store , "/" , segment , { "/" , segment } ;
uuid-ref    = store , "/~" , 32 * hexdigit ;       (* the entry's UUID *)
store       = ( lower | digit ) , { lower | digit | "_" | "-" } ;
field       = segment ;
name        = lower , { lower | digit | "_" | "-" } ;
value       = segment ;
segment     = char , { char } ;
char        = any character except the reserved and the control characters
            | escape ;
reserved    = "/" | "#" | "[" | "]" | "," | ":" | "%" ;
escape      = "%" , hexdigit , hexdigit ;          (* one UTF-8 byte *)
lower       = "a" … "z" ;
digit       = "0" … "9" ;
hexdigit    = digit | "a" … "f" | "A" … "F" ;
```

- The control characters are U+0000 to U+001F and U+007F; they appear only
  escaped.
- A target without an unescaped `/` is a key; with one, a path (or a uuid
  reference). A path always names its store.
- The escapes of a segment, taken together with its other characters as
  UTF-8, must decode as well-formed UTF-8 (no overlong forms, no surrogates).
- A reference is at most 1,024 bytes of UTF-8, counted as sent (escapes
  count as three bytes).

### 4.2 What the parts mean

- A **key** is the value of an entry's `tsm.key` field (`telegram.bot_token`);
  the service looks it up in every store it serves.
- A **path** is a store name, the group path below the store's root group and
  the entry title: `fleet/Cloud/AWS/root`.
- A **uuid reference** names an entry by its KDBX UUID: `fleet/~<32 hex>`. It
  survives renames and moves.
- A **field** is a KDBX string field (`Title`, `UserName`, `Password`, `URL`,
  `Notes`, or a custom one), an attachment (`attachment:<name>`, written
  `attachment%3A<name>` because `:` is reserved), or the virtual field `totp`
  (the current code). Without `#field` the field is `Password`. Field names
  match case-sensitively.
- A **binding** `<dimension>:<value>` gives a dimension a value for this
  request: `[env:prod]db.main`.

### 4.3 Escaping

A reserved character inside a group name, title, field or value is written
as `%` and the two hex digits of each of its UTF-8 bytes: `/` `%2F`, `#`
`%23`, `[` `%5B`, `]` `%5D`, `,` `%2C`, `:` `%3A`, `%` `%25`.
Percent-encoding rather than a backslash keeps a reference splittable at its
last `#` by `tom_core_server`'s secret references. Any other character may
also be escaped; the canonical form (4.5) escapes only what it must.

### 4.4 Reserved prefixes

A path segment whose first character is an unescaped `@` or `~` is
malformed, except the single segment of a uuid reference (`~` and exactly 32
hex digits, nothing after it). `@` begins the overlay groups that the service
resolves itself, so they are never addressed by path, and `~` begins a uuid
reference. A group or entry whose name begins with `@` or `~` is written
`%40…` or `%7E…`.

### 4.5 The canonical form

Formatting a parsed reference gives its **canonical form**, which grants,
the audit log and approval prompts use:

- the bindings sorted by dimension name (byte order of their UTF-8);
- every segment escaped in exactly the reserved characters, the control
  characters and, in a path segment, a leading `@` or `~`, with upper-case hex
  digits;
- the uuid in lower case;
- the field omitted when it is `Password`.

So `[host:bomber,env:prod]fleet/Cloud/AWS/root#Password` and
`[env:prod,host:bomber]fleet/Cloud/AWS/root` are the same reference. Parsing a
canonical form and formatting it again gives the same text.

### 4.6 Malformed references

A reference that does not parse is refused with kind `malformed`, and
`details.reason` names the first rule it broke:

| Reason | The reference |
| --- | --- |
| `empty` | is empty |
| `too_long` | is over 1,024 bytes |
| `empty_segment` | has an empty segment, binding value, field or bracket pair (`fleet//X`, `[env:]x`, `[]x`, `x#`) |
| `unclosed_qualifiers` | opens `[` without a closing `]` |
| `empty_target` | has no target (`[env:prod]`, `#UserName`) |
| `bad_binding` | has a binding that is not one `name:value` pair |
| `bad_dimension` | binds a name that is not a dimension name |
| `duplicate_dimension` | binds the same dimension twice |
| `bad_key` | has a key that is not dotted names (`Db.main`, `db..main`) |
| `bad_store` | has a path whose store is not a store name |
| `bad_uuid` | has a `~` segment that is not 32 hex digits |
| `reserved_prefix` | has a path segment beginning with an unescaped `@` or `~` (4.4) |
| `reserved_character` | has an unescaped reserved character where none may stand (a second `#`, a `:` in a segment) |
| `bad_escape` | has a `%` not followed by two hex digits |
| `bad_utf8` | has escapes that do not decode as well-formed UTF-8 |
| `control_character` | has an unescaped control character |

A library refuses such a reference locally, without a round trip.
`vectors/references.json` pins every valid input with its parse result and
canonical form, every reason with inputs, and formatting from parse results.

### 4.7 Dimensions in a request

The service, not the client, decides a request's value per dimension: a
binding in the brackets, else a value in the request's `dimensions`, else the
machine's current value, else the configured default, else `default`. These
are refused by the service as `malformed` (they need the service's
configuration, so a library cannot check them):

| Reason | The request |
| --- | --- |
| `conflicting_dimension` | binds a dimension in the brackets and gives it another value in `dimensions` |
| `undeclared_dimension` | names a dimension the shared configuration does not declare |
| `field_twice` | names a field both in the reference and in `field` |

How the service then finds and ranks candidates is the resolution of the
idea document's part-structure (overlays, ranking, `fallback_to_default`).

### 4.8 Realms **[D]**

A device may hold several primaries (6.15). Each primary with the vaults it
lists is a **realm**, and a reference may name the realm it is read in.
This is the client feature `realms` (section 8): a service that offers it
parses the grammar below, a library that takes it parses it locally, and a
library or service without it reads a realm prefix as 4.1 does and
refuses it as `malformed` (`bad_key`, `bad_store` or `reserved_character`,
the first rule the `:` breaks), as before.

```ebnf
reference   = [ realm , ":" ] , [ qualifiers ] , target , [ "#" , field ] ;
realm       = name ;                               (* at most 64 bytes *)
binding     = name , ":" , value ;                 (* "realm" is reserved *)
```

- **The prefix** `acme:` names the realm whose local name is `acme`:
  `acme:db.main`, `acme:[env:prod]fleet/Cloud/AWS/root#UserName`. It
  stands first, before the brackets. A reference begins with a realm prefix
  when its text up to the first unescaped `:` holds no `[`, `/` or `#`;
  every other reference reads as in 4.1.
- **The binding** `[realm:acme]` says the same inside the brackets, for a
  tool that only adds bindings (`tom_core_server`'s secret references, a
  configuration with one bracket). `realm` is therefore no dimension name:
  the shared configuration refuses a dimension of that name, and a binding
  `realm:<value>` is read as the realm, never as a dimension.
- **No realm** means the device's **default realm** (6.15). A device with
  one primary has the realm `default`, so every reference written before
  realms reads as before.
- The realm is the device's **local name** of the realm (6.15), never a
  server's realm id: two clients' realms both called `main` on one device
  have the local names the user gave them, e.g. `acme` and `family`.
- **The canonical form** (4.5) writes the realm as a prefix, never as a
  binding, and only when the reference named one: `[realm:acme,env:prod]x`
  and `acme:[env:prod]x` are the same reference, canonically
  `acme:[env:prod]x`; `default:x` stays `default:x` (it names the realm
  called `default`, while `x` names the device's default realm, which may
  be another).
- **The 1,024-byte limit** counts the whole text, the prefix included.
- In `tom_core_server`'s secret references the realm stands after the
  provider: `secret:local:acme:db.main#UserName`; the provider takes
  everything after `secret:local:` as the tsm reference.

The parse result gains `realm` (the local name, or `null`) and
`realmGiven` (whether a prefix or a binding named it). Malformed realm
references add these reasons (4.6):

| Reason | The reference |
| --- | --- |
| `bad_realm` | has a realm prefix or a `realm:` binding whose value is not a name of at most 64 bytes (`Acme:x`, `[realm:a%2Fb]x`) |
| `duplicate_realm` | names the realm twice: a prefix and a `realm:` binding, or two `realm:` bindings |

A request whose realm the service does not hold is answered `not_found`,
`details.reason` `realm` (the realm's name echoed, nothing else).

A library that takes `realms` names it in `hello.features` and parses
references with the grammar above. It sends a reference naming a realm
(a prefix or a `realm:` binding) only to a service whose
`welcome.features` offers `realms`; to another it refuses the call
locally as `unsupported` (`details.features` `["realms"]`) before
anything is sent, so the reference is never read in that service's
default realm (a `realm:` binding would be a dimension there). An
unqualified reference goes to every service as before. A value's
`entry.realm` names the realm it was read in. `tsm`'s `--realm <name>`
(and `TSM_REALM`) reads every reference of one call in that realm: a
reference naming no realm gets the prefix, one naming that realm is kept,
one naming another is refused (`duplicate_realm`).
`vectors/references_realms.json` pins the realm grammar: every case of
`references.json` that keeps its meaning, the cases whose meaning the
feature changes (a prefix that was malformed before), realm prefixes
and bindings with their parse results and canonical forms, and the two
reasons. A library taking `realms` must pass both files: `references.json`
with the feature off, `references_realms.json` with it on.

## 5. The client endpoint

### 5.1 `hello` and `welcome`

The client's first frame is `hello`:

| Member | Content |
| --- | --- |
| `protocol` | the protocol version the client speaks, `1` |
| `client` | `{name, version, language}`: the program's name (default its executable's), the library's version and language; shown in prompts, never trusted |
| `token` | Windows: the text of `client.token` (3.2); a wrong or missing token is `denied` |
| `clientToken` | a client token the program was given before (7.4), when it has one |
| `features` | **[B]** the optional features the client takes (section 8), e.g. `["binary","getFile"]`; absent is none |

The service answers `welcome`:

| Member | Content |
| --- | --- |
| `protocol` | the version it will speak on this connection, `1` |
| `service` | `{version}` |
| `features` | the optional features it offers (section 8): a phase-B service offers `binary`, `getFile`, `match` and `propose`, a phase-C service `passkey` too; a phase-A service none |
| `host` | its host name (the current value of the `host` dimension) |
| `platform` | `macos`, `linux`, `windows`, `ios` or `android` |

When it does not speak the client's protocol it answers `error` `unsupported`
with `details.protocols` (the versions it speaks) and closes the connection; a
wrong Windows token is answered `error` `denied` (reason `bad_token`) and the
connection closed.

### 5.2 `get` and `value`

`get` reads one secret:

| Member | Content |
| --- | --- |
| `id` | the request id |
| `ref` | the reference (section 4) |
| `dimensions` | values for dimensions, beside the reference: `{"env": "prod"}` |
| `field` | the field, when the reference names none |
| `wait` | whether to wait for an unlock or an approval, default `true`; **[D]** `false`: a locked service answers `locked` at once, and a request no grant covers is answered at once with `denied` reason `approval_needed` while its prompt still goes to the approvers (5.6 step 5) |
| `timeoutMs` | how long to wait, capped by the service's approval timeout; **[D]** 0: not at all, a request no grant covers is answered at once with `denied` reason `approval_needed` (no prompt) |
| `wantClientToken` | ask for a client token with an "always" approval (7.4) |
| `command` | the real path of the program the client starts with the value: `tsm run` names the command it starts (7.3); the service believes it only from its own `tsm` and ignores it from any other client |
| `purpose` | **[D]** why the value is read, one line of at most 512 bytes (`deploy web-api to integration (release 1.2.0)`): the approval prompt shows it (`approval_needed.purpose`, 6.5) and the audit records it with each reference (`audit.query`), never used to decide (decision 104); a service that does not know it ignores it (section 8) |

The answer is `value`:

| Member | Content |
| --- | --- |
| `id` | the request id |
| `value` | the value: the text, or the bytes in base64 |
| `encoding` | `utf8` for text, `base64` for bytes; a library refuses text access to a `base64` value |
| `entry` | `{store, uuid, source, fetchedAt}`: the entry's store and UUID; `source` is `github` when the store was fetched from GitHub in this refresh cycle, `file` when it is a `file:` vault read from the local disk in this cycle, and `cache` when the service serves the copy of a GitHub store it holds (in memory since the last fetch, or from its offline cache) because the store cannot be fetched now; `fetchedAt` the last successful fetch or read |
| `bound` | the bindings the winning entry carries, `{dimension: value}` |
| `version` | `{modified, revision}`: the entry's last modification time and the store file revision it was read from; a client caching the value compares it to see a change |
| `expires` | the entry's expiry time, when it has one; a derived credential's own expiry |
| `derived` | `aws` or `github` when the value is a credential derived from a source entry (below) |
| `clientToken` | the client token, when one was asked for and granted |

or an `error` (section 10). The service serves the copy it holds (in
memory, or its offline cache when the device keeps one) without an age
limit; a client that needs the latest value checks `entry.source` itself.

**Derived credentials.** An entry marked as a **source** is never served
to a program: every `get`, `getMany` or `getFile` of it that the grants
allow is answered with a short-lived credential derived from it, `derived`
naming what it is and `expires` when it stops working (decision 78). An
entry is a source when it has the field `tsm.derive` (`aws` or `github`)
or any field `tsm.derive.aws.*` or `tsm.derive.github.*`.

| Source | Its fields | The answer |
| --- | --- | --- |
| `aws` | UserName (the access key id), Password (the secret); `tsm.derive.aws.roleArn` (optional: without it `GetSessionToken`), `tsm.derive.aws.externalId`, `tsm.derive.aws.durationSeconds` (900–43200, default 3600), `tsm.derive.aws.region` (default the global endpoint) | STS `AssumeRole` or `GetSessionToken`, signed with SigV4 by the service, session name `tsm-<host>-<program>`: the JSON AWS's `credential_process` prints, `{"Version":1,"AccessKeyId","SecretAccessKey","SessionToken","Expiration"}` |
| `github` | `tsm.derive.github.appId`, `tsm.derive.github.installationId`, the App's private key as the attachment `github-app.pem`; `tsm.derive.github.repositories` (names, comma-separated) and `tsm.derive.github.permissions` (`name:level`, comma-separated) to narrow the token | an installation access token (one hour), asked for with a JWT the service signs (RS256) |

- A login entry whose field `tsm.derive.source` names a source in the
  same vault answers its Password with the source's credential; its other
  fields are served as stored. A source in another vault is not followed.
- `getFile` of a source sends the credential as `aws-credentials.json` or
  `github-token`.
- The service keeps a credential per program and source until 5 minutes
  before it expires, in memory only; the lock forgets them.
- When STS or GitHub cannot be reached or refuses, or the source's fields
  do not make a source, the answer is `unavailable` with reason `derive`:
  never the source.
- On a device of a development security profile (6.12) that allows
  `serveDerivationSource`, a development vault's source entry whose field
  `tsm.derive.serveSource` is `allowed` is served as stored when the
  request names a field; without a field it is derived too.
- Each derivation is audited (outcome `derived`, `derived` naming the
  kind, the expiry and whether it came from the cache; `unavailable:derive`
  when it failed); the credential itself never.
- Revoking a grant or a device stops new derivations at once; a credential
  already handed out works until it expires.

### 5.3 `getMany` and `values`

`getMany` reads several secrets under one approval prompt (`tsm run` uses
it): `refs` is a list (1 to 256) of `{ref, dimensions?, field?}`; `wait` and
`timeoutMs` apply to the whole request, and so do `command` and **[D]**
`purpose` (5.2). The
answer `values` carries
`results`, one per reference in request order, each a `value` or an `error`
object without `id`.

### 5.4 `progress`

When a request starts waiting, the service sends `progress` once, with
`pending`: `unlock` (the service is locked and an admin was told) or
`approval` (the request went to approval). On a host where no approver is
connected it carries `approvalCode`, the one-time approval code (7.5), so a
command line can show it.

### 5.5 Phase-B messages

| Request | Answer | What |
| --- | --- | --- |
| **[B]** `getFile {id, ref, dimensions?, field?, wait?, timeoutMs?, command?, purpose?}` | `file {id, name, size}`, binary chunks (2.5), `end {id, sha256}` | an attachment or a typed key as bytes, for the ssh-agent and `tsm run --file` |
| **[B]** `match {id, url?, fileKey?, frameUrl?, userName?, pick?, wait?, timeoutMs?}` | `matches {id, candidates[{entryId, title, userName, matchedUrl, hasTotp, realm?}]}` | the login entries matching a page, or **[D]** a file (`fileKey`, the helpers only), never a value; exactly one of `url` and `fileKey`; only for the browser host and the helpers, others get `denied` (reason `not_allowed_op`); `pick` (the helpers) asks for one login of the host or file; the browser host's match that no grant covers asks the approvers (a browser prompt); audited |
| **[B]** `propose {id, url?, fileKey?, title?, userName?, password, toModify?, wait?, timeoutMs?}` | `accepted {id, known?}` | a login for the app to save, passed to the attached app as the event `proposal`; with no app attached `unavailable` (reason `no_app`); only for the browser host or a helper holding a grant; a helper's credential the vaults hold already is not passed on (`known`); `url` with `userName`, or **[D]** a helper's file password with `fileKey` and `title` (the file's name) |
| **[D]** `rekeyFile {id, fromKey, toKey}` | `rekeyed {id, entries}` | a helper moves a file key to the file's new key on the entries its grants cover, without a prompt; feature `fileKeys` |

**`getFile`** is checked and decided as `get` is (5.6) and answered with the
value as bytes: `file` names the field (an attachment field
`attachment:<name>` without its prefix) and gives its size, the binary
chunks follow in order (2.5), and `end` carries the SHA-256 of all of them
in lower-case hex. A refusal is an `error` as for `get`. A connection whose
`hello.features` does not name both `binary` and `getFile` is answered
`unsupported` with `details.features`, the ones missing.

**[C] A typed key without a field.** When neither `field` nor the
reference names a field, `getFile` of a typed key entry answers its key
material instead of `Password`: a `certificate`
entry its private key `attachment:private-key.pem`, else its PKCS#12
bundle `attachment:certificate.p12`, else its certificate
`attachment:certificate.pem`; a `pgp-key` entry its secret key
`attachment:private-key.asc`, else its public key
`attachment:public-key.asc`. Every other entry, and `get`, answer
`Password`; a field the request or the reference names always wins.

**Who `match` and `propose` answer.** The service tells them by the
client's measured executable (7.1), never by what `hello` says:

- the **browser host** is the product's native-messaging host
  `tsm-browser-host` (`.exe` on Windows) beside the service's executable
  (its real path); it may send `match` and `propose`;
- the **helpers** are `tsm` beside the service, under any of its names
  (`git-credential-tsm`, `docker-credential-tsm`, `office-credential-tsm`:
  links or copies of it); they may send `match` (also with `pick` and, with
  the feature `fileKeys`, `fileKey`), `propose` and `rekeyFile`. A
  `fileKey` or a `rekeyFile` from the browser host is `denied` (reason
  `not_allowed_op`): the browser host keeps web URLs.

Any other client is answered `denied` (reason `not_allowed_op`), which
counts as a refusal (section 11).

**Which extension the browser host serves** (decision 64). The browser
names the calling extension in the host's command line, and the service
reads it from the arguments it measured of the host's process (7.1), never
from `hello`: `chrome-extension://<id>/` (a Chromium browser), the
manifest's path followed by the extension's id (Firefox), or
`safari-web-extension://<bundle id>` (the macOS app's Safari handler).
The service admits:

- the published Chromium extension (its Chrome Web Store and Edge Add-ons
  ids, fixed by keys only the stores hold);
- the Firefox extension `tom-secrets@enterprise-flutter.dev`;
- the Safari extension `de.kyaw.tomSecretsApp.safari`, signed with
  the app;
- the Chromium development build (`lcejninmlbnhfnpedlgjjfeelhbgmach`),
  whose key is public, only in a **development build** of the service
  (compiled with `-Dtsm.development=true`) whose device setting
  `browserDevelopmentExtension` is on. A release build never admits it and
  refuses to turn the setting on (`denied`, reason `release_build`).

**The browser itself.** The service reads the browser's command line, the
measured parent of the browser host (7.1; on Windows the process above
`cmd.exe`), and refuses a browser under remote control or with an option
that runs another program in its place: for Firefox `marionette`,
`remote-debugging-port`, `remote-allow-hosts`, `remote-allow-origins`,
`start-debugger-server`; for Chromium `renderer-cmd-prefix`,
`utility-cmd-prefix`, `gpu-launcher`, `plugin-launcher`,
`ppapi-plugin-launcher`, `zygote-cmd-prefix`, `browser-subprocess-path`,
`remote-debugging-port`, `remote-debugging-pipe`, `enable-automation`
(each with one or two dashes, with or without `=value`, any case; Safari,
whose host the app's handler starts, has no list). A browser whose command
line could not be read is refused too. Such a host is answered `denied`
(reason `browser_automation`) at `hello` and on each request, audited, and
the connection ends.

A browser host serving any other extension, or naming none, is answered
`denied` (reason `extension`) at `hello`, audited, and the connection
ends; so is a request once the extension is no longer admitted (the
setting turned off). While the service is locked the device setting is not
known: a development build lets its development extension greet, and
answers its requests `locked` until the unlock. The extension admitted is
the identity's `browserExtension` (7.1), and the browser grants name it.

**`match`** answers the login entries (type `login`, no overlay entries)
of the open stores whose URLs match `url` by 5.7, among the entries an
`allow` grant of the client covers: for an entry, the grants whose subject
names the client (7.3) are ranked as for a value (subject, then secret: a
reference naming that entry, its store, `all`), and the entry is covered
when the best of them is `allow` (`never` beats `allow` at equal rank).
For a helper no prompt is raised (but see `pick` below); an entry no grant
covers is left out. The browser host is never given an entry of a system
vault (the vault's kind, its metadata `tsm.kind`), and never a system
vault's value either: its `get`, `getMany` and `getFile` of one are
answered `denied` (reason `system_vault`), whatever a grant says. `url`
and `frameUrl` are strings of at most 4 KiB (else
`malformed`, reason `url`). With `frameUrl` (a login form in a frame) the
frame is matched instead of the page, and only when it is the same site as
the page (its host, or its registrable domain); a frame of another site
matches nothing. A candidate carries `entryId`, the entry as a uuid
reference (`<store>/~<32 hex>`, section 4) the browser host reads for a
fill (a `match` again, then `getMany` of `UserName`, `Password` and, when
the form has a one-time-code field, `totp`), the title, the user name, the
entry's URL that matched as written, and `hasTotp` (the entry carries a TOTP
secret); never a password
or another value. Every `match` is audited (`refs` `match <host>`, the
outcome and the candidates' entries). A locked service waits for an unlock
as `get` does. With `userName` (a string) only that user's logins are
answered.

**[D] Across realms** (section 6.15): to a client that named the feature
`realms`, `match` (without `pick`) and `passkeys` are answered by every
realm of the device: the default realm (which waits for its unlock as
above) and each further realm that is unlocked; a locked further realm is
left out. Each realm decides its own part: its grants, its approvals (a
browser prompt of a further realm names it) and its system vaults, which
never fill. Each candidate names its `realm`; a further realm's `entryId`
is prefixed `<realm>:` (`work:team/~<32 hex>`), so the fill (`getMany` of
that reference, 4.8) and `passkeyGet` of that entry id go to its realm. A
helper's `pick` and `passkeyCreate` stay the default realm's.

**The browser prompt** (the browser host): when the browser host's
`match` finds no login a grant covers, but the personal and shared vaults
hold logins of the page, the approvers are asked once for all of those
(`approval_needed` with `browser` `true` and `url`, the logins as `refs`
`<store>/~<32 hex>` and `resolved`; `progress` `pending` `approval`). Logins
a grant decides already are not asked about (a `never` keeps one out).

1. `always` writes the grants as for a value (7.2): the scope picked
   (these logins, their stores, or `all`), the subject always the browser
   host as started by its browser for its extension
   (`exe-from-extension <extension> <browser> => <host>`, 7.3), so each
   browser and extension gets its own grant; `never` writes `never` grants
   the same way; `folder` is refused (`malformed`). The logins allowed are
   answered.
2. `once` writes nothing; the browser host started by that browser for that
   extension may list
   those logins and read each once (all the fields of one `get` or
   `getMany`) for 10 minutes, from any of its connections (the
   extension's list and its fill are separate host processes). The lock
   forgets it.
3. Refused, unanswered within the approval timeout, or with no approver
   connected (a browser prompt has no approval code): no candidate.

A page whose logins are covered asks nothing, even when other logins of it
are not covered.

**`match` with `pick`** (the helpers only, else `denied`; git's credential
lookup, part-os-integration) answers one login of the host, by the host
rule (only entries whose URL's host is the page's):

1. the one login the client's grants cover; of several covered, the one an
   `allow` grant names by its reference (a remembered pick);
2. else, when the vaults hold logins of the host (covered or not; of
   several covered, those), the approvers pick one at a prompt
   (`approval_needed` with `pick`, the logins as `{entryId, title,
   userName, matchedUrl}`, and `url`; `progress` `pending` `approval`):
   `approve` with `decision` `once`, `always` or `confirm` and `pick`, the
   `entryId` picked, or `never`. `always` writes a grant for the picked
   entry's reference, its subject the helper as started by its tool and by
   who started the tool (`exe-from-chain <launcher> => <tool> => <tsm>`,
   7.3; `exe-from <tool> => <tsm>` when the launcher could not be read);
   `confirm` writes it with decision `confirm`, so later `get`s of it ask
   for a confirmation (7.3); `once` and the pick itself let this connection
   read that entry once with `get` without a prompt; `never` writes nothing;
3. refused, unanswered within the approval timeout, or with no approver
   connected (a pick has no approval code): no candidate.

**`propose`** carries `url`, `userName`, `password` and an optional
`title`, or **[D]** a file's `fileKey`, `title` and `password` (below;
else `malformed`, reason `propose`). It is answered for the
browser host and the helpers only when an `allow` grant names the client
(any secret). A helper's proposal (git's `store`) of a credential
a login of the vaults matching `url` (5.7) holds already, user name and
password, is answered `accepted` with `known` `true` and not passed on.
Otherwise the service passes the login to every attached manager app as the
event `proposal` (6.5), keeps nothing, and answers `accepted`; with no app
attached it answers `unavailable` (reason `no_app`). A locked service waits
for an unlock as `get` does. Every `propose` is audited without the values.

**[D] A file's password** (feature `fileKeys`; the helpers only, so an
office application's helper fills the password of a document it opens).
A login entry names a file by its key (5.7) in its URL fields, and:

- **`match` with `fileKey`** in place of `url` answers the logins carrying
  that key (the rule `file`, 5.7), `matchedUrl` the key; with `pick` it
  answers one of them as for a host: the one the grants cover, else the
  approvers' pick at a prompt (whose `url` is the key), else none. A
  `match` with both `url` and `fileKey`, or with neither, is `malformed`
  (reason `match`).
- **`propose` with `fileKey`** carries `title` (the file's name), the
  `password` and an optional `userName` and `toModify` (the password to
  modify the file, kept in the entry's field `OfficeModifyPassword`; the
  entry's `Password` opens it). A login carrying the key that holds that
  password already (in `Password`, or with `toModify` in
  `OfficeModifyPassword`) is answered `known`; otherwise the event
  `proposal` names `fileKey`, `title` and `toModify`, and the app offers to
  add the key to the entry of that title or to save a new login.
- **`rekeyFile {fromKey, toKey}`** follows a file whose bytes changed (it
  was saved): on every login carrying `fromKey` that the client's `allow`
  grants cover (an entry's reference, its vault, or every secret), the
  service adds `toKey` and removes `fromKey` in the same URL field, writes
  each vault changed (as a `save` does, merged with a branch that moved),
  and answers `rekeyed` with how many entries it changed; a vault that
  cannot be written answers the error its `save` would (`store` naming
  it), the vaults written before it keeping the new key. It raises no
  prompt: an entry no grant covers is left alone, and none at all answers
  `entries` `0`. A system vault's entry is never changed. Every
  `rekeyFile` is audited (`refs` `rekeyFile <entries>`), never a key's
  file name.
- A text that is no file key (upper-case hex, a web URL, a shorter
  digest) is `malformed`: from the service with the reason of its request
  (`match`, `propose`, `rekeyFile`), and a client library refuses it
  before it sends anything, with the reason `fileKey`.

### 5.6 What the service checks, in order

For a `get` (and each reference of a `getMany`):

1. **Frame and reference**: a malformed frame or reference costs nothing more.
2. **Rate limit** of the client's measured identity (section 11).
3. **Locked**: with `wait` set and an admin subscribed to the events
   (`subscribe`), the service sends the event `unlock_needed` and `progress`
   (`unlock`), and waits up to the timeout before answering `locked`; with no
   subscribed admin, `locked` at once.
4. **Resolve**: a missing or ambiguous reference is answered `not_found` or
   `ambiguous` without a prompt (names are not secret, values are); a passkey
   field (`KPEX_PASSKEY_*`) is `denied` (reason `reserved_field`) whatever the
   grants say; a store that could not be fetched and has no offline copy is
   `unavailable`.
5. **Allow list**: a matching grant answers at once, a `never` grant answers
   `denied` (reason `never`); otherwise the request goes to approval (7.2)
   and the client gets `progress` (`approval`). **[D]** With `wait` `false`
   the client is answered at once, `denied` reason `approval_needed`, and
   the prompt still goes to the approvers (a repeat joins it, 7.2), its own
   timeout ending it: an answer `always` writes the grant the next request
   finds, `once` serves nobody. A grant that asks for a confirmation at
   each use (`confirm`) answers `approval_needed` at once, no prompt.
   `timeoutMs` 0 answers the same at once, without a prompt.
6. **Answer**, and an audit record of the outcome.

### 5.7 URL matching [B]

How an entry's URLs match a page (`match`, the OS autofill). An entry's URLs
are its `URL` field and every field whose name begins with `KP2A_URL`.

- **[D] A file key** names a file instead of a page:
  `tom-file:sha256:<64 lower-case hex>`, the SHA-256 of the file's bytes as
  stored. It is no web URL: a file key never matches a page, and a page
  never matches a file key. It matches only a `match` with `fileKey`, by
  the rule `file`: the entry URL equals the key exactly (no normalising,
  upper-case hex is no key), whatever `tsm.urlMatch` says, except that
  `never` stays never. Of several, the last used first, then by title.

- **Normalising:** only `http` and `https` URLs are web URLs (others, such
  as `androidapp://`, never match); a text without a scheme is read as
  `https`; the host lower-case, a trailing dot dropped, every non-ASCII
  label as punycode (RFC 3492, `xn--`); a default port (443, 80) dropped.
- **The registrable domain** is the public suffix after the Public Suffix
  List (both its sections, the private one included) with one more label;
  a host that is itself a public suffix has none. The list is the one
  published at publicsuffix.org, as the implementation carries it.
- **The entry field `tsm.urlMatch`** chooses the rule:

  | Value | An entry URL matches when |
  | --- | --- |
  | `domain` (the default, also for an unknown value) | the host is the page's (exact host), or the registrable domains are equal (domain) |
  | `host` | the host is the page's |
  | `exact` | scheme, host and port are the page's and the page's path is the entry's path or below it |
  | `never` | never |

- An entry URL with `https` never matches an `http` page.
- An IP address or `localhost` (on either side) matches only by host and
  port exactly, whatever the rule.
- **Order:** the exact host before the domain, then the last used first (the
  entry's last access time, else its last modification), then by title.

### 5.8 Passkeys [C]

The browser host takes over a page's WebAuthn calls (part-browser,
part-password-manager), and on Windows 11 the passkey plugin
answers Windows' own passkey dialog (part-os-integration). The passkeys
stay in the vaults: the service lists them by their names and signs with
them. No answer carries a private key, and `get` keeps refusing the
`KPEX_PASSKEY_*` fields (`reserved_field`, 5.6). The messages are the
feature `passkey` (section 8), for these two clients only, each told by
its measured executable (7.1):

- the **browser host** of 5.5;
- the **passkey plugin** `tsm-passkey-plugin.exe` beside the service's
  executable (its real path; in the app's MSIX package). It may send
  only these three messages: `get`, `getMany`, `getFile`, `match` and
  `propose` are refused to it.

Any other client is answered `denied` (reason `not_allowed_op`). Byte
values are base64url without padding.

| Request | Answer | What |
| --- | --- | --- |
| **[C]** `passkeys {id, url, rpId, allowCredentials?, wait?, timeoutMs?}` | `passkeyCandidates {id, candidates[{entryId, title, userName, credentialId, realm?}]}` | the page's passkeys a grant covers, never a key |
| **[C]** `passkeyGet {id, url, rpId, entryId, clientDataHash}` | `passkeyAssertion {id, credentialId, authenticatorData, signature, userHandle?}` | a sign-in signed with the passkey picked |
| **[C]** `passkeyCreate {id, url, rpId, userId, userName, displayName?, algorithms, excludeCredentials?, wait?, timeoutMs?}` | `passkeyCreated {id, credentialId, authenticatorData, attestationObject, publicKey, publicKeyAlgorithm}` | a new passkey, once the user confirms, kept in a vault |

**The relying party.** `url` is the page (at most 4 KiB, else `malformed`,
reason `url`). `rpId` must be the page's host or a domain above it that is
not a public suffix (5.7's list); the page must be `https`, or `http` on
`localhost`. Anything else is `denied` (reason `rp_id`). The browser host
tells the page by the address the browser reports, never by what the page
says. The passkey plugin names `https://<rpId>/`: Windows checked the
caller's origin against the relying party and signed the request with
the plugin's operation-signing key, which the plugin verifies.

**`passkeys`** answers the passkeys (entries holding `KPEX_PASSKEY_*`
fields) of the personal and shared vaults whose relying party is `rpId`;
with `allowCredentials` (credential ids, strings, else `malformed`, reason
`credentials`) only those. A candidate is covered
as a `match` candidate is: an `allow` grant of the browser host names the
entry, its store or `all`, or a `once` of the browser prompt holds it. When
none is covered but the vaults hold passkeys of `rpId`, the approvers are
asked once (the browser prompt of 5.5, with `passkey` `true`), with the same
answers and the same `exe-from` grants. A system vault's passkey is never
answered. Every `passkeys` is audited (`refs` `passkeys <rpId>`).

**`passkeyGet`** signs for the entry `entryId`, which must be a candidate
`passkeys` answers for the same `url` and `rpId` (else `denied`, reason
`not_matched`). `clientDataHash` is the SHA-256 of the client data the
browser host made (32 bytes, else `malformed`, reason `client_data`). The
authenticator data holds the relying party's hash, the flags user present,
user verified, backup eligible and backed up, and the counter 0, as a
synced passkey's do. `signature` is ES256 (DER) or Ed25519 by the key's
kind. `userHandle` is answered when the passkey has one. A key that cannot
sign is `unavailable` (reason `key`). It needs no
prompt: the user picked the passkey in the extension's own list, or in
Windows' dialog, which the page cannot reach. Audited
(`passkey <rpId>`).

**`passkeyCreate`** asks the approvers whether to save a passkey for
`userName` at `rpId` (`approval_needed` with `passkeyCreate`
`{rpId, userName, url, vaults, home?}` and `confirmOnly` `true`: answered
`once` or `never`, no grant written; `progress` `pending` `approval`).
`vaults` are the vaults that may take it (item 4), `home` the one that
does, when one holds the site. Without `home` and with more than one vault
the approver picks the vault: `approve` carries `store`, one of `vaults`;
an answer `once` without it, or naming another, is `malformed`. With no
approver connected it is `denied` (reason `no_approver`); refused or
unanswered, `denied` (reason `refused`, `timeout`).

1. `algorithms` lists COSE algorithms in the site's order; the first of
   ES256 (`-7`) and Ed25519 (`-8`) is made. Neither: `unsupported`
   (reason `algorithm`).
2. A passkey of the vaults whose credential id is in `excludeCredentials`
   (the site holds it already) is `denied` (reason `excluded`), before any
   prompt.
3. `userId` is the user handle, 1 to 64 bytes. A request without it,
   `userName` or `algorithms` (a list of integers) is `malformed` (reason
   `passkey`).
4. Once confirmed, the service makes the key pair and keeps the passkey in
   a personal or shared vault this machine serves and may write. It goes
   into the vault holding a passkey of that site and user, else one with a
   login of the site (`home`); when none does, into the vault the approver
   picked (`store`), or the only one. In the vault it goes into the login
   entry of the site and user name, else a new login entry.
5. It writes the vault as an edit of the app is written. When no vault
   may take it, `unavailable` (reason `no_vault`); when the vault cannot
   be written now, `unavailable` (reason `offline`). Either way the site
   gets no credential the vaults do not hold.
6. The answer carries the `none` attestation object, the authenticator
   data, the public key as DER SubjectPublicKeyInfo and its COSE algorithm.
   Audited (`passkey-create <rpId>`).

### 5.9 Environment profiles [D]

An environment profile is an entry of type `env-profile` (`tsm.type`)
whose field `tsm.profile` holds its definition as JSON (version 1):

```json
{
  "version": 1,
  "description": "the web shop",
  "dimensions": {"env": {"required": true, "values": ["dev", "prod"]},
                 "region": {"default": "eu"}},
  "includes": ["fleet/Profiles/Base"],
  "variables": [
    {"name": "DB_URL", "reference": "fleet/Db#URL"},
    {"name": "DB_PASSWORD", "reference": "fleet/Db", "delivery": "pipe"}
  ]
}
```

A variable names an environment variable (`[A-Za-z_][A-Za-z0-9_]*`, at
most 128 characters), a reference and optionally its delivery: `env` (in
the environment), `file` (the path of a file only the user reads) or `pipe`
(the path of a named pipe served once; Linux and macOS). A dimension may be
required, may list its allowed values, and may have a default (one of its
values). Overlays apply to the profile entry itself as to any entry: the
overlay its dimensions choose is the profile.

Two messages, under the feature `profiles`:

- `profile.resolve {id, profile, dims?}` answers `profile.plan {id,
  profile, dimensions, description, variables, entry, digest}`: the plan,
  never a value, and asked of no approver (it reads no secret). The
  service resolves it so:
  1. the profile entry under the dimensions given (its overlay wins),
     then each default the given ones leave out (and the entry again);
     a required dimension missing is `malformed` (reason
     `dimension_required`), a value not allowed `malformed` (reason
     `dimension_value`);
  2. its includes with the same values, depth first, the includes'
     variables first; a cycle, or deeper than 8, is `malformed` (reason
     `include_cycle`);
  3. every variable once across them all (`malformed`, reason
     `duplicate_variable`), at most 256 (reason `too_many`), every
     reference resolving under the plan's dimensions (`not_found` or
     `ambiguous`, reason `variable`, naming it). No such profile is
     `not_found` (reason `profile`); another entry `malformed` (reason
     `not_a_profile`); a definition that does not read `malformed` (reason
     `profile`).

  Each variable of `variables` is `{name, reference, delivery, profile,
  entry {store, path, uuid}, bound}`: `profile` the profile naming it,
  `bound` the dimension values of the overlay its reference resolved to.
  A variable whose profile names no delivery gets `pipe` when its
  reference is in a `system` vault and the device's security profile is
  `production` (6.12), where the OS has named pipes; else `env`.
  `digest` is the SHA-256 (hex) of the canonical JSON of `{dimensions,
  profile, variables: [{delivery, name, reference}]}`, members sorted.
- A `getMany` (5.3) reading a plan's values names it with `profile
  {ref, dims, digest}`, each reference one of the plan's with the plan's
  dimensions. Only from the service's own `tsm` (`tsm env`, `tsm run
  --profile`) is it believed: the service resolves the plan again, refuses
  a digest that changed (`malformed`, reason `profile_changed`, with the
  new `digest`) and a reference that is no variable of it (`malformed`,
  reason `profile`), and decides the request for the identity carrying the
  profile (7.1 `profile`), so the prompt and the audit name it and a
  lasting answer is a `tsm-env` grant (7.3). From any other client the
  member is ignored.

The profile and its variables are of one realm (4.8): the profile's.

### 5.10 Generated entries [D]

A program has the service make an entry's value, so the value is never in
the program's memory while it is made: it receives the reference and, for
a key pair, the public half; it reads the value later with `get` or
`getFile` when a tool needs it, decided by its grants as any value is
(feature `generate`).

| Request | Answer | What |
| --- | --- | --- |
| **[D]** `generate {id, ref, kind, params?, dimensions?, purpose, replace?, wait?, timeoutMs?}` | `generated {id, ref, store, uuid, replaced, public?}` | a new entry whose value the service makes, or with `replace` a new value of the entry there |

| Member | Content |
| --- | --- |
| `ref` | the entry: `<store>/<groups>/<title>`, a path reference without a field (4.1); its qualifiers are dimensions, as `dimensions` |
| `kind` | what the value is (below) |
| `params` | the kind's parameters; absent ones take their defaults, an unknown one is refused |
| `dimensions` | the entry is the overlay of these values (`{"env": "prod"}`): a new entry is placed under `@<dimension>:<value>` groups at the vault's root, sorted by dimension; a dimension the vault binds itself to the same value needs none, to another value is refused |
| `purpose` | why, one line of at most 512 bytes: shown in the prompt, written to the audit and to the entry's `tsm.generated` |
| `replace` | `true`: an entry there gets a new value, the entry as it was kept in its history; default `false`, and an entry there is `denied` reason `exists` |
| `wait`, `timeoutMs` | as for `get` (5.2); `wait` `false` or `timeoutMs` 0 answers a generation that needs an approval `denied` reason `approval_needed` at once, with no prompt |

| Kind | Parameters (defaults) | The entry | `public` |
| --- | --- | --- | --- |
| `password` | `length` 8–1024 (32), `alphabet` of `lower`, `upper`, `digits`, `symbols` (all four, each at least once), `excludeAmbiguous` (`false`) | `Password` | — |
| `random` | `bytes` 16–1024 (32), `encoding` `base64` (default), `base64url` (no padding), `hex` | `Password` | — |
| `ed25519` | — | `Password` the private key (PKCS#8 PEM), `PublicKey` the public key (SPKI PEM) | `spki-pem` |
| `rsa` | `bits` 2048, 3072, 4096 (default), 8192 | as `ed25519` | `spki-pem` |
| `ec` | `curve` `P-256` (default), `P-384`, `P-521` | as `ed25519` | `spki-pem` |
| `ssh` | `algorithm` `ed25519` (default) or `rsa`, `bits` (RSA: 3072 or 4096, the default), `comment` (the title) | an `ssh-key` entry, the key `id_ed25519` / `id_rsa` in OpenSSH's format | `openssh`, the `authorized_keys` line |
| `pgp` | `userId` (required), `algorithm` `ecc` (ECDSA P-384, default) or `rsa` (4096), `expiresDays` (0: never) | a `pgp-key` entry, the passphrase in `Password` | `pgp`, the armoured public key |
| `android-keystore` | `alias` (`upload`), `validityYears` 1–100 (25), `dname` (`CN=<title>`; `CN`, `OU`, `O`, `L`, `ST`, `C`), `bits` 2048, 3072, 4096 (default) | a `certificate` entry: the PKCS#12 keystore `certificate.p12` (an RSA key and its self-signed certificate, 3DES, SHA-1 MAC), its password in `Password` (the key's too), the alias in `KeyAlias`, Expires the certificate's | `x509-pem`, the certificate |
| `x509-self-signed` | `subject` (the title), `sans` (the subject), `validityDays` 1–36500 (365), `algorithm` `ec` (P-384, default) or `rsa` (4096) | a `certificate` entry: `certificate.pem`, `private-key.pem`, Expires its `notAfter` | `x509-pem`, the certificate |
| `release-key` | — | `Password` the release key (6.31) as `tsm release keygen` writes it, `{key: {ed25519, mlDsa65}, publicKey, keyId}` (the seeds in base64), `PublicKey` its public half | `tsm-release-key`, `{keyId, key}` as `tsm release keys add --public` takes it |

`public` is `{format, value}`; a password or random bytes has none. The
entry's field `tsm.generated` records `{kind, params, purpose, at}`, never
a value. `getFile` of a typed entry without a field answers its key
material (5.5: the keystore, the private key, the PGP secret key).

**Who may generate, and who decides** (decision 102):

- Any client but the browser host and the passkey plugin (`denied`,
  reason `not_allowed_op`); the reference names a store the device serves
  (`not_found` otherwise), never a reserved name or the product's own
  groups (`malformed`, reason `path`).
- The grant that would decide a value request of the reference decides
  first (7.3, same ranks): a `never` grant refuses (`denied`, reason
  `never`).
- In a `development` vault (6.12) on a device whose security profile is
  not `production`, an `allow` grant of that reference decides it: no
  prompt.
- Everywhere else an approver confirms it: `approval_needed` with
  `generate {ref, store, path, kind, purpose, replace, dimensions?}` and
  `confirmOnly`, answered `once` or `never` and never written as a grant
  (a value made or replaced is a write, not a read); with no approver
  connected the request waits with an approval code (7.5).
- It is made after the approval, written as the service's own edit (6.4,
  merged with a branch that moved; an entry another writer made there
  meanwhile is `denied`, reason `exists`), and audited with its purpose
  (outcome `generated` or `replaced`, the entry's UUID, the approver or
  the grant), never the value.

### 5.11 Requested entries [D]

A program asks the user for a secret only the user has (a store token, a
signing identity, a cloud credential) without it passing through the
program or a chat: the service makes the entry with the fields named and
empty, the apps list it until the user filled them, and the program learns
only whether each field is set (feature `requests`).

| Request | Answer | What |
| --- | --- | --- |
| **[D]** `entry.request {id, ref, fields, dimensions?, purpose, wait?, timeoutMs?}` | `entry.requested {id, ref, store, uuid, link, existed}` | an entry with the fields named and empty, marked requested; an entry there keeps its values and gains the fields it lacks |
| **[D]** `entry.state {id, ref, dimensions?, fields?, wait?, timeoutMs?}` | `entry.fields {id, ref, store, uuid, fields, requested?}` | which fields of the entry are set, never a value |

| Member | Content |
| --- | --- |
| `ref` | the entry: a path reference without a field (4.1), as for `generate` (5.10); `entry.state` also takes a key or uuid reference |
| `fields` | `entry.request`: 1 to 32 `{name, kind?, label?, hint?}`; `kind` `text` (a plain field), `secret` (a protected field, the default) or `file` (an attachment of that name); `label` (at most 128 bytes) and `hint` (where to find it, at most 512 bytes) are shown in the apps. `Title`, reserved names (`tsm.`, `@`) and passkey fields may not be named; a file field's name holds no path separator and is no standard field. `entry.state`: the names to report (default the fields the entry was requested with) |
| `dimensions` | as for `generate`: the entry is the overlay of these values |
| `purpose` | why, one line of at most 512 bytes: shown in the apps with the program that asked |
| `link` | the link that opens the entry in the app: `tsm-entry:<store>/~<uuid>`, in a further realm `tsm-entry:<realm>:<store>/~<uuid>` (4.8); the desktop app registers the scheme, as it does `tsm-invite:` (6.19) |
| `existed` | whether the entry was there already |
| `fields` (answer) | `{<name>: "set" \| "empty"}`: a field is set when it holds a non-empty value, a file field when the attachment of its name is not empty |
| `requested` | the entry's marker, `{program, client?, purpose, at}`, when it was requested; absent for an entry no program requested |

**The entry.** The entry's field `tsm.requested` (plain JSON) records the
program as the service measured it, the name it gave itself, the purpose,
the time and the fields; a request of an entry that was requested before
lists the fields of both. The apps list an entry whose marker names a
field that is not set under the requested entries (the desktop app's
Proposals screen) with the program, the purpose and each field, and open
it in the entry editor, where a file field is attached under its name.
The marker stays once the fields are filled.

**Who may ask** (decision 103): any client but the browser host and the
passkey plugin (`denied`, reason `not_allowed_op`). The grant that would
decide a value request of the reference decides both requests: `allow`
answers them, `never` refuses them (`denied`, reason `never`), and no
grant refuses them too (`denied`, reason `not_granted`), with no prompt:
neither request carries or reveals a value, so it needs no approver, and
only a program that may read the entry may ask for it or learn what it
holds. A store the device does not serve is `not_found`; an entry
`entry.state` names that is not there `not_found`. `wait` and `timeoutMs`
apply to a locked service only. Each `entry.request` is audited (outcome
`requested`, the purpose in `refs`, the entry's UUID); `entry.state` is
not.

### 5.12 Fingerprints of values [D]

A program that pushed a value somewhere else (a platform's secret store, a
secret file of a deployment) tells whether that copy still equals the
vault's value, and whether the vault's value changed, without holding the
value or a key that could check guesses (feature `fingerprints`).

| Request | Answer | What |
| --- | --- | --- |
| **[D]** `fingerprint {id, refs, context, wait?, timeoutMs?, purpose?}` | `fingerprints {id, context, results}` | the fingerprint and version of each reference's value |
| **[D]** `fingerprint.compare {id, ref, dimensions?, field?, context, candidate, encoding?, wait?, timeoutMs?, purpose?}` | `fingerprint.compared {id, ref, same, fingerprint, entry, version}` | whether `candidate` is the same value as the reference's |

| Member | Content |
| --- | --- |
| `refs` | 1 to 256 `{ref, dimensions?, field?}`, as for `getMany` (5.3), all of one realm (else `malformed`, reason `realms`) |
| `context` | what the fingerprints are for, one line of printable text of 1 to 256 bytes (`deploy:<product>/<environment>`): a value has an unrelated fingerprint in every other context |
| `candidate` | the copy to compare, as text (`encoding` `utf8`, the default) or bytes (`base64`), at most 1 MiB |
| `results` | one per reference in request order: `{op: "fingerprint", ref, fingerprint, entry, version}` or an `error` object without `id` |
| `fingerprint` | `tsmfp1:` and 64 lower-case hex digits (below) |
| `entry`, `version` | as a `value` has them (5.2): `{store, uuid, realm?}` and `{modified, revision}`; the version tells that the vault's value changed, the fingerprint whether it is still the value a copy was made of |
| `same` | whether the candidate's fingerprint in the context is the value's, compared in constant time |

**The fingerprint.** Every vault has a fingerprint key of its own: 32
random bytes in its metadata entry (`.tom-secrets`, the field
`tsm.fingerprintKey`, protected), made by the service at the vault's
first fingerprint and written with the vault, so every device serving the
vault computes the same fingerprints; an export leaves it out. The key of
a context is HKDF-SHA-256 of the vault's key (salt `tsm-fingerprint-v1`,
info the context's UTF-8 bytes, 32 bytes); the fingerprint is
HMAC-SHA-256 of the value's bytes (a text's UTF-8 bytes, an attachment's
bytes) under it. With the vault key 32 bytes of `0x07`, the context
`deploy:shop/prod` and the value `demo-db-pw` the fingerprint is
`tsmfp1:63c63c0ae49a960198003483950184111e8950c69c5e8859f4b34b0cf19452bc`.
Two devices that make the key at the same moment keep one of them when the
vault merges; a fingerprint recorded under the other then differs once.

**Who may ask** (decision 105): a fingerprint request is decided as a
`getMany` (or `get`) of the same references is, by the grants and else by
the approvers' prompt, which names `fingerprint` `{context, compare?}` and
says no value leaves the service. A derived credential (5.2) has no
fingerprint (`unsupported`, reason `derived`); a vault without a key yet
that this device cannot write is `unavailable`, reason `fingerprint_key`
(a device that writes the vault makes it). Each reference is audited as a
value request is, with `fingerprint` `{context, compare?}` and the
request's `purpose`. No answer carries a value or the key.

### 5.13 Configuration entries [D]

Configuration that is shared like a secret (every machine, every quest,
kept beside the credentials it goes with) but is not secret: a publisher
profile (its name, reverse-DNS prefix, package scopes, contacts). It lives
in an entry of type `config` (`tsm.type`), whose fields are plain text,
and a program reads it without a prompt (feature `config`).

| Request | Answer | What |
| --- | --- | --- |
| **[D]** `config.get {id, ref, dimensions?, wait?, timeoutMs?, purpose?}` | `config {id, ref, store, uuid, fields, version}` | the plain fields of a configuration entry |

| Member | Content |
| --- | --- |
| `ref` | the entry: a reference without a field (4.1; a path, key or uuid reference) |
| `fields` | `{<name>: <text>}`: every plain string field with text but `Title` and the product's own fields (`tsm.` names, passkey fields) |
| `version` | as a `value` has it (5.2), `{modified, revision}` |

**The entry.** A configuration entry holds no secret: no protected value
with text (a `Password` with text, a protected custom field) and no
attachment. The apps create and edit it like any entry, show it as
configuration and refuse a protected field or an attachment in it; an
entry of that type that holds one anyway is refused (`denied`, reason
`secret_field`, `field` naming it), so `config.get` never answers a
secret.

**Who may ask** (decision 106): any client but the browser host and the
passkey plugin (`denied`, reason `not_allowed_op`). The grant that would
decide a value request of the reference decides it with no prompt, as for
a requested entry (5.11): `allow` answers, `never` refuses (`denied`,
reason `never`), no grant refuses too (`denied`, reason `not_granted`).
An entry of another type is refused (`denied`, reason `not_config`)
whatever the grants say, so `config.get` never reads a secret. A store the
device does not serve or an entry that is not there is `not_found`;
`wait` and `timeoutMs` apply to a locked service only. Each `config.get`
is audited (outcome `config`, the reference in `refs`, the entry's UUID,
the `purpose`).

### 5.14 The vaults a program may use [D]

A program that sets something up for several environments (a deployment
tool mapping each environment to a vault) lists the vaults this device
serves with the environments each holds, instead of asking a person to
type store names (feature `vaults`).

| Request | Answer | What |
| --- | --- | --- |
| **[D]** `vaults.list {id, realm?, wait?, timeoutMs?}` | `vaults {id, items}` | the stores this device serves, their kinds and environments, no entry and no value |

| Member | Content |
| --- | --- |
| `realm` | a further realm's vaults (4.8, feature `realms`); default this device's default realm |
| `items` | one per store, sorted by name: `{store, realm?, kind, dimensions, securityProfile}` |
| `kind` | the vault's kind (`personal`, `shared`, `system`, `development`, 6.4) |
| `dimensions` | `{<dimension>: [values]}`, sorted: the values the vault's binding, its overlay groups (`@env:prod`) and its environment profiles' dimensions (5.9) name; `{}` for a vault without environments |
| `securityProfile` | the realm's security profile on this device (6.12): a `production` device serves development secrets with every check, a development one relaxes them (7.3) |

**Who may ask** (decision 107): any client but the browser host and the
passkey plugin (`denied`, reason `not_allowed_op`) that holds at least one
`allow` grant in the realm, with no prompt; a client without one is
refused (`denied`, reason `not_granted`). The answer names stores, kinds
and dimension values only, the same for every such client; whether a
program may read a vault is decided by its grants when it reads. `wait`
and `timeoutMs` apply to a locked service only. Each `vaults.list` is
audited (outcome `vaults`).

## 6. The admin endpoint

### 6.0 Who answers

An admin sends nothing, neither `auth` nor `claim`, before it has checked
that the endpoint is its own user's service. It checks, in this order:

1. **The files**, before it connects. On Linux and macOS the runtime
   directory is a directory (itself, no link to one), belongs to the user
   and gives group and others nothing (0700); `admin.sock` is a socket,
   belongs to the user and gives group and others nothing (0600). On
   Windows the runtime directory's access list grants only the user and
   SYSTEM, and the account of the user's own system service (3.3).
2. **The user of the process answering**, once connected: `SO_PEERCRED` on
   Linux, `LOCAL_PEERPID` and `LOCAL_PEERCRED` on macOS; on Windows the
   process owning the other end of the TCP connection
   (`GetExtendedTcpTable`: the row whose local port is the service's and
   whose remote port is the admin's) and its token's SID. It is the admin's
   own user, or the account of that user's own system service (3.3).
3. **The executable of that process** (`/proc/<pid>/exe`, `proc_pidpath`,
   `QueryFullProcessImageNameW`), as a real path: the service executable
   the admin expects. That is `tom_secrets_service` beside the admin's own
   executable or in its distribution's tools folder (`tsm/bin`), or the one
   its configuration names (`TSM_SERVICE`, `tsm start --service`), or the
   one a system install put in its programs' folder (the record only
   administrators or root may write names it). Windows paths compare
   without case. An admin that serves the endpoint itself
   (the same process) passes.

A check that fails ends the connection, and the library reports
**`service_untrusted`** with `details.reason`: `owner` (the directory or
socket belongs to someone else, or is not what it should be), `mode` (it is
open to others), `peer_user` (the process answering runs as another user, or
cannot be measured) or `peer_executable`. Like `not_running` it is not a
message: no one sends it. The admin says what is wrong and what to do; it
asks for no master password.

The one thing the OS does not always show: on Linux a process that made
itself not dumpable, as the service does at its start (so that no process
of the user reads its memory), hides `/proc/<pid>/exe` from its own user.
For such a peer checks 1 and 2 hold and check 3 cannot be made; a peer whose
executable can be read must match.

The checks say which user's which program answers. Which service it is,
the service proves with its identity key (6.1), before the admin sends an
`auth` or a `claim`.

### 6.1 The identity key and the challenge

**The identity key.** Every service has a signing key pair of its own: the
composite ML-DSA-65 with Ed25519 of RFC 10073 (public key 1,984 bytes: the
ML-DSA-65 key, then the Ed25519 key). The service makes it at its first
start and keeps it in its data directory (`service-identity.json`, the
user's alone); it is the same after every restart and update, and a file
that cannot be read stops the start. Its **fingerprint** is the SHA-256 of
the public key, shown in hexadecimal or as eight **words**: one word per
byte of the fingerprint's first eight, from the list of 256 words in
`vectors/identity_words.json`, joined by hyphens.

**The pins.** An admin keeps the public keys of the services it knows, each
for a host and a runtime directory, or for a host wherever its service
answers. The manager app and `tsm` share one file: `services` in
`$TSM_CONFIG_DIR`, else `%APPDATA%\tsm` on Windows, else
`$XDG_CONFIG_HOME/tsm` or `~/.config/tsm`; JSON `{version: 1, services:
[{host, runtime?, key, source, at}]}`, the user's alone. A key is pinned

- when the admin started the service: the service's `ready` line on its
  standard output names it (`identity`, base64), through the pipe of the
  process the admin started (`source` `start`);
- from the primary vault's device records and from a pairing (9.8), which
  name each device's service key (`source` `pairing`);
- when the user compared the words and said so: `tsm trust`, the app's
  "The words are the same" (`source` `trust`);
- when the pinned key signed the key that replaced it (`source`
  `rotation`).

**The exchange.** The admin endpoint answers nothing but this before both
sides have proven they hold the **admin key** (32 random bytes the service
got from its starter), or the admin has claimed it (6.2):

1. The service sends `challenge {serviceNonce, serviceStart, protocol,
   service, features}`: 32 random bytes, its start time in milliseconds
   since the epoch, its protocol version, `{version}` and the admin features
   it offers (`chunked`, 2.7; `identity`).
2. The admin sends `identify {clientNonce}`, 32 random bytes. The service
   makes a **one-time key** for this connection, an X-Wing key pair
   (ML-KEM-768 with X25519, public key 1,216 bytes), and answers
   `identity {publicKey, oneTimeKey, signature, changes?}`: its public
   identity key, the one-time public key, and the composite signature,
   with the context `tsm-identity-v1`, over
   `clientNonce || serviceNonce || serviceStart || oneTimeKey` (the nonces'
   32 raw bytes each, `serviceStart` as 8 bytes big-endian, the one-time
   public key's bytes). `changes` are the statements of the keys it
   replaced, oldest first, at most 8: `{from, to, signature}`, the key
   `from` having signed the key `to` with the context
   `tsm-identity-change-v1`.
3. The admin checks the signature, then the key against its pins:
   - the pinned key: it goes on;
   - a key the pinned one leads to through `changes`, each statement
     checked with the key it leads from: the new key takes the pin's place;
   - no pin for this service: **`service_untrusted`**, reason `unpinned`,
     with `details.words`, `details.fingerprint` and `details.key`. Nothing
     is sent; the user compares the words;
   - another key than the pinned one: **`service_key_changed`**, with
     `details.pinned` and `details.presented` (the words). Nothing is sent,
     and no admin offers a way to go on with it: the pin is removed by
     hand, and the new key compared like a first one.

   A service that does not offer `identity` is `service_untrusted`, reason
   `no_identity`. An `identity` answer whose members cannot be read is
   `service_untrusted`, reason `peer_user`. A signature that does not
   verify, or a key or one-time key of the wrong length, is
   `service_impostor`. An admin with no means to check reports `unpinned`
   and sends nothing: no service is trusted unchecked.
4. The admin answers `auth {adminNonce, mac, client, features}` (the
   features it takes of those offered):

   ```text
   mac = HMAC-SHA256(adminKey, "tsm-admin-v1" || serviceNonce
                     || adminNonce || serviceStart)
   ```

5. The service answers `authed {mac2}`: the same HMAC under the label
   `tsm-service-v1`.

The service answers `identify` only to a program that may administer (its
measured executable, below), and once per connection.

`tsm` links no post-quantum code: the two operations an admin needs, the
signature check and the encapsulation of 6.2, are run for it by the service
executable's helper mode (a first standard-input line `{"identityHelper":
1}`, then one JSON line per request, `{op: "verify", publicKey, message,
signature, context}` answered `{valid}`, `{op: "encapsulate", publicKey}`
answered `{ciphertext, sharedSecret}`, everything in base64). No secret of
a vault passes the helper.

The MAC input is the label's ASCII bytes, the two nonces' 32 raw bytes each,
and `serviceStart` as 8 bytes, unsigned, big-endian; no separators.
`vectors/hmac.json` pins inputs and outputs. The admin checks `mac2` before it
sends anything secret, so it never gives a master password to a process that
only pretends to be the service. A wrong `mac` is answered `error` `denied`
(reason `bad_mac`) and the connection closed; repeated failures are delayed,
1 s, 2 s, 4 s … up to 60 s. The admin's measured executable must also be the
manager app's or `tsm`'s (beside the service's executable, or named in its
bootstrap's `admin_executables`); a wrong one is refused even with the right
key (`denied`, reason `wrong_executable`), before the key is checked.

### 6.2 Claim

An admin without the admin key sends `claim {sealed, client, features}`
instead of `auth`, after the identity exchange of 6.1. The master password
never crosses the connection in the clear: `sealed` is `{kem, nonce,
ciphertext}` (base64), where

- `kem` is the X-Wing ciphertext of an encapsulation to the one-time key
  the service signed (6.1);
- the key is HKDF-SHA-256 of the shared secret, salted with the SHA-256 of
  the bytes the service signed, info `tsm-claim-v1`, 32 bytes;
- `ciphertext` is AES-256-GCM (12-byte `nonce`, the 16-byte tag appended)
  over the JSON `{password, keyFile?}` (`keyFile` in base64).

So only the process holding the one-time secret key reads the password,
and the admin knows whose key that is: the pinned service signed it for
this connection. Something that passes the bytes on reads nothing, and
something that swaps the one-time key breaks the signature.

The service opens the claim, checks the master password (and key file) against
the primary file it has open, and answers `claimed {adminKey}` with a new
admin key of the claiming **program**, by the admin's measured executable
(decision 65): the service keeps one claimed key per admin program beside the
starter's key. A claim replaces that program's earlier claimed key and closes
its admins authenticated with it; the starter's key and the other program's
key stay. `auth` proves the program's own claimed key or the starter's; a key
claimed by one program is no key for another. On macOS the manager app and
`tsm` keep their admin keys in keychain items only they read, so the one that
did not start the service claims once. A wrong password is `denied` (reason
`bad_password`), a claim that does not open `denied` (reason `bad_seal`); both
are logged and count as failed authentications. The password is checked
against the primary opened with the keys the unlock takes (the keychain's key
file and repository key, this device's slot secret); a primary no held key
opens is `denied` (reason `needs_key`). A claim without `sealed`, or
before the identity exchange, is `malformed` (reason `unsealed`) and the
connection closed. An admin runs the checks of 6.0 and the identity exchange
before it asks the user for the password (`checkService`).

### 6.3 Requests and answers

After `authed` (or `claimed`), every admin request carries an `id`. A
request that succeeds is answered `ok {id}`, with the members its row names
(`revision`, `merged`, `pending`, `store`, `location`, `name`, `conflicts`,
`nextUnlock`), or with a named result message; a failure is `error`
(section 10).

| Request | Answer | What |
| --- | --- | --- |
| `unlock {id}` | `ok`, or `error` `unavailable` (reason `identity_store` with `fix`, `host_keys`, `hardening`) | server mode (6.11): open the device settings under the identity key's derived key, then the key file and its vaults; no master password; `identity_store`: a production server whose identity key only the user's account protects (a plain file, Windows DPAPI in the user's scope), `fix` the install that protects it; `hardening`: a production server without core dumps off and attaching denied, and the service stops |
| `unlock {id, password, keyFile?, outerKey?}` | `ok`, or `error` `denied` (reason `needs_key` with `key` `repositoryKey`: a `.tsmx` primary no key held or given opens; `bad_password` with `keyFileHeld`: false when neither the request nor the keychain carried a key file, so the vault may need one) | open the primary file and the stores it names; without `keyFile` the service takes the primary's key file from the device keychain (`tsm.key-file.<id>`), and without `outerKey` a `.tsmx` primary's repository key from there (`tsm.repository-key.<id>`; the ids are the first 16 hex digits of SHA-256 over the vault's or the repository's identity, part-stores); `keyFile` and `outerKey` are the emergency sheet's key file and repository key (or a format-2 primary's recovery key) where the device lost them: once they opened the primary the key file is kept in the keychain, and so is a format-1 primary's repository key (a recovery key never is: the device gets its slot by a device change, 6.6); a primary that cannot be fetched while the device keeps no copy of it (the offline cache off) is `offline` / `token_expired` with reason `no_copy`: the app waits for GitHub |
| **[B]** `unlock {id, vault, bundle{nonce, ciphertext}}` | `ok`, or `error` `denied` (reason `bad_bundle`: the bundle does not open on this connection, which counts as a failed authentication; `bad_password`: it opens, but its composite key no longer opens the vault, which was re-keyed), `not_found` (no such store; while locked: the primary the bundle opened has another name, and the service locks again), `unsupported` (sent on a connection that claimed the service) | open a vault with the key bundle the app read from the OS-gated store (6.4): `vault` is a store's name as `status` lists it; while the service is locked every bundle is taken as the primary's and unlocks the service as `unlock` with the password does; unlocked, a bundle opens the store it names as `unlockStore` does |
| `unlockStore {id, store, password, keyFile?}` | `ok` | open a store with a password of its own |
| `unlock {id, pin{nonce, ciphertext}}` / `unlock {id, quick{nonce, ciphertext}}` | `ok`, or `error` `denied` (reason `bad_pin` with `attemptsLeft`, `pin_wiped` (the fifth wrong PIN wiped the sealed keys), `quick_expired` (the age limit), `no_quick_unlock` (nothing sealed: a restart, "Lock completely"), `bad_token`, `rekeyed` (the keys sealed no longer open the primary), `bad_bundle` (the field does not open on this connection), `wrong_executable` (not the manager app)), `unsupported` (a connection that claimed the service) | the quick unlock (6.4): the PIN or the biometric's token, sealed under the connection's bundle key, opens the primary's keys the service holds sealed in its memory, and unlocks as `unlock` with the password does |
| `quickUnlock.set {id, pin{nonce, ciphertext}}` | `ok`, or `error` `malformed` (reason `pin`: fewer than 6 characters), `denied` (reason `password_first`: no unlock with the master password in this run, or one older than the age limit; `wrong_executable`), `locked` | seal the primary's keys under the PIN (replacing a PIN set before) and turn the PIN's switch on in the device settings (6.4) |
| `quickUnlock.token {id}` | `quickToken {id, token{nonce, ciphertext}}` | seal the primary's keys under a new random token and answer it sealed, for the app to keep behind the biometric (6.4); refused like `quickUnlock.set` |
| `quickUnlock.remove {id, pin?, token?}` | `ok`, or `error` `locked` (`pin` while locked), `denied` (reason `wrong_executable`), `unsupported` (a connection that claimed the service) | forget the PIN (`pin` `true`; its switch off) and/or the token (`token` `true`) (6.4) |
| `lock {id, completely?}` | `ok` | lock: clear every secret from memory; with `completely` the quick unlock ends too |
| `shutdown {id}` | `ok`, then the connection closes | lock and stop |
| `status {id}` | `statusReport {id, locked, realm?, host, realms?[{name, kind, locator, default, locked, primary, serverMode?}], lockMode, protocol, service{version, start}, versions{service, protocol, features[], state{container, hostKeys, groupKeys}}, state{versions, migratedFrom?{service, stateVersion, at?, backups, olderReads, rollback}}, mode, notReady?, hostKeys?{locator, state?, reason?, version?, writer?, fetchedAt?}, control?{location, layout, readOnly, routes[], token?{repositories[], readOnly, expires?}, warnings?[], realmKeyVaults?[]}, securityProfile?{profile, approver?, set?, ignored?[], refused?}, audit?{seq, signedSeq, acked, signedAt?}, quickUnlock{pin, pinArmed, token, attemptsLeft, until?}, identity{fingerprint, words, since, kept, protection, adHocSigned?, enclave?, confidential?}, adminRisk?{needed, reason?, vaults[], level, acknowledgement?}, stores[{name, state, source, backend?, via?, parallelAccess?, fetchedAt?, notPushed, rewritten?{head}, keyChanged?, reason?, rollback?{known, found}}], slotKey?, slotKeyId?, keepsUnwritten?, offlineCacheRemoved?, admins, hardening, hardeningWarnings?[{kind, message, limit?, areas?}], expiring?[{kind, key, vault?, expiresAt, daysLeft}], links?[{device, role, state, via?, reason?}], splitViews?[{realm, server, client, serverRealm, vault, store?, held?, stores?[], reason, heads[], raised}], push?[{address, server?, client, serverRealm, state, admin?, since?, reason?, pushes}], storeAlerts?[{realm, kind, ...}], remoteAdmin?{listen?, address?, devices}, agent?, github?{state, login?}, browser?{developmentBuild, developmentExtension}}` | the service's state; `host` the device it runs as (its trust's name; 6.11); **[D]** `realm` the realm reported, and `realms` (from the default realm's status) every realm of the device as `realm.list` answers it (6.15); **[D]** `versions` the versions it runs (6.32) and `state` its state versions (6.31): `versions` per component, and after a migration not yet confirmed by a good start `migratedFrom` (the service version and state versions before, when, how many backups are kept, whether the versions before still read the state as it is now, and `tsm state rollback`); **[D]** `notReady` why the service does not serve yet, absent when it does (6.31, 6.32: `draining`, `locked`, in server mode `key_file:<state>`, its key file not current, or `no_route`, no route for a waiting request); `mode` is `primary`, or `server` in server mode with its key file's state `hostKeys` (6.11) and its control location `control` (6.14: where its control files are, its layout, whether it is read-only, the routes it has now, its token's reach without the token, and the warnings `control_beside_primary`, `token_writes`, `token_reaches_primary`, **[D]** `realm_key` with `realmKeyVaults`, the `tsm:` vaults its key file still names with a realm key, 6.11); `securityProfile` (while unlocked) this device's security profile (6.12): `profile`, the `approver` that set it and when (`set`), `ignored` the `security.*` settings looser than the profile, `refused` (server mode) a vault its key file names that the profile may not serve; `audit` (while unlocked) this device's audit chain (7.7): its last entry, the last one a signed head covers (signed at `signedAt`) and the last one an approver acknowledged; `quickUnlock` is the quick unlock's state (6.4); `identity` is the service's identity key (6.1): its fingerprint, its words, when it was made and where its secret is kept (`kept`: `keychain` the macOS keychain item that trusts the service's signature, `dpapi` Windows' DPAPI, `system` a system install's directory (Linux: the group's, Windows: the data folder of the service's own account), `tpm` a system install's key with the secret sealed to the TPM (Windows: its data folder, a non-exportable key of the service's account wraps it; Linux: the identity directory, sealed to the TPM's storage hierarchy with tpm2-tools), **[D]** `measured` in a Nitro enclave, out of the state KMS released to its image, `file` the key file), `protection` how well that protects it (6.11: `measured`, **[D]** `confidential`, `system`, `tpm`, `signature`, `user`, `file`), `adHocSigned` for a macOS service whose keychain item trusts an ad-hoc signature, **[D]** `enclave` in a Nitro enclave and `confidential {platform, releasedBy?, releasedAt?}` on a confidential VM whose slot key an approver released (6.11); `adminRisk` (server mode, unlocked) what root or an administrator of the server reads (6.11): the vaults it serves and its protection `level` now, the `acknowledgement` its operator gave on the machine, and `needed` with its `reason` (`unacknowledged`, `vaults`, `level`) while one is due; `lockMode` is the service's lock mode: `a` never relocks, `b` relocks on idle, `c` (phase B) on idle or screen lock; a store's `state` is `current`, `offline`, `token_expired`, `needs_unlock`, `unavailable` or `rolled_back` (its file is older than the version this device has seen, 6.8; `rollback` names the version known and the one found); its `source` is as in 5.2 (`github`, `file`, **[D]** `tsm`, `cache` or **[D]** `mirror`); **[D]** its `backend` is where it is kept, by its locator's kind (`file`, `github`, `tsm`); **[D]** `mirror` a `tsm:` store's mirror on GitHub (6.17): its locator and `state` (`current`, `pending`: a push waits for the next refresh, `serving`: the vault is served from it read-only while its server cannot be reached, its `source` `mirror`, `refused`: older than this device has seen, `unreadable`), the version pushed or served and why it failed; **[D]** `via` `server` marks a `github:` store this device reaches through a tsm server (an adopted repository, 6.20), and `parallelAccess` that its realm still lets devices write the repository directly; `notPushed` counts its changes not yet written to GitHub; `rewritten` names the head of a branch rewritten without a compaction awaiting `history.resolve` (6.4); **[C]** `keyChanged` (with `needs_unlock`, `source` `cache`) marks a store served read-only from a copy under its old key, because another device re-keyed it and its new key is not listed here yet (6.4); a store's `reason` says why an `unavailable` store waits for its remote while no copy of it is held (`offline`, `token_expired`); **[C]** `slotKey` is this device's slot public key (6.6, base64), made at its first unlock and kept across a lock, with `slotKeyId` its key id in hex (the first 8 bytes of its SHA-256): what another device sets for it by hand (`device.change` `slot`) when its record has none; `keepsUnwritten` (while unlocked) whether a save the remote cannot take waits in memory (6.4); `offlineCacheRemoved` when this start applied the in-memory default to device settings stored before it and deleted their offline cache (the app tells the user once); `hardening` names the protections achieved at start, each `true` or `false`: `noCoreDumps` (no core file; on Windows the error mode against crash dumps), `notDumpable` (Linux: not dumpable, so no debugger of the same user attaches), `privateFiles` (Linux and macOS: umask 077, every file the service writes 0600), `memoryAccessDenied` (Windows: the process DACL refuses `PROCESS_VM_READ` and `PROCESS_VM_WRITE` to all but SYSTEM), `notAttachable` (macOS: `PT_DENY_ATTACH`), and in server mode `memoryLocked` (Linux: `mlockall`, 6.11); `hardeningWarnings` (server mode, 6.11) what the process lacks, warnings only: `memory_lock` (its memory not locked; `limit` the memory-lock limit in bytes), `swap` (`areas` the swap not known to be encrypted), and on a development profile `core_dumps` and `attach`, which a production server refuses to unlock without, and `identity_store` (its identity key protected only by the user's account, which a production server refuses); `identity_signature` (a macOS service that is ad-hoc signed, 6.11); `expiring` lists the keys due for a reminder now (part-key-rotation), each with its `kind`, its `vault` when it has one, `expiresAt` and the whole `daysLeft` (negative once expired): `github_token` (key `github-token:<owner>/<repository>`, from the device setting's warning period, default 14 days, before the expiry GitHub reports for the token, or before the expiry recorded with the token when it was entered while GitHub has reported none), `vault_keys` (key `vault-keys:<vault>`, a vault's key file and repository key, from 30 days before their due date: for a further vault the Expires of its entry in the primary, for the primary its metadata's `tsm.keys-due`), `approver_key` and `link_key` (keys `approver-key:<device>` and `link-key:<device>`, this device's approver and approval-link key pairs and those of the peers it recorded, from 30 days before their rotation age of 24 months is over, counted from their creation, their recording at pairing, a key change or a new link key), **[B]** `github_app` (key `github-app:<device>`, this device's GitHub App sign-in, from the warning period of the GitHub token before its refresh token runs out unused); **[C]** `member_key` (key `member-key:<the first 16 characters of its fingerprint>`, the user's member key, from 30 days before its rotation age, `memberKeyAgeMonths`, default 24 months, counted from its entry's creation, is over); **[C]** `certificate` and `pgp_key` (keys `certificate:<vault>/<title>` and `pgp-key:<vault>/<title>`, with `vault`, a typed certificate or PGP key entry of an open vault whose Expires is set (a certificate's notAfter, a PGP key's own expiry), from 30 days before it); `secret_age` (key `secret-age:<reference>`, with `vault`, an entry of a `system` vault served here at its maximum age, 7.3, from 30 days before it, `key_expiry` once a week); `server_token` (key `server-token:<server>`, a server's own GitHub token `tsm-<server>`, 6.14, on its approvers and on the server, from the GitHub token's warning period before its expiry); `tsm status` shows it where no app is attached; **[B]** `agent` is the ssh-agent's endpoint (`{socket}` or `{pipe}`) while it runs; **[B]** `github` is the GitHub App sign-in's `state` (as `github.app`) and the signed-in user's `login`; **[C]** `links` (while unlocked) are the approval links (9.7): `role` `host` for a host this device approves for, `approver` for an approver of this host; `state` `connected`, `waiting` (a relay channel open, the other side not there), `connecting` or `unreachable`; `via` `address` (the VPN or the LAN) or `relay`; `reason` what failed (a relay that refuses the link, e.g. without the instance token, reads as an unreachable link with the relay's reason); **[D]** `splitViews` (while unlocked) the open split views of tsm server vaults, as the event `split_view` names them (6.21); **[D]** `push` (while unlocked) this device's subscriptions to the realms of its tsm server vaults (6.17): the server's address and fingerprint, the client and realm, `state` `connecting`, `connected`, `reconnecting`, `refused` or `revoked`, `admin` when it is the client admin's (it receives the realm's audit), since when, why it is not connected, and how many pushes it took; `storeAlerts` (while unlocked) the realms' alerts since the unlock, the newest last, as the event `store_alert` names them; `remoteAdmin` (a standalone service, 6.9): `listen` the device setting `remoteAdmin`, `address` where the listener is bound while it runs, `devices` how many devices are paired; **[B]** `browser` (a development build only, 5.5): `developmentBuild` `true`, and `developmentExtension` whether it admits the browser extension's development build now |
| `reload {id}` | `ok`, or `error` `offline` / `token_expired` | fetch every store now and reopen those whose file moved; on a failed fetch the stores stay on the copy held or cached, and the error's `stores` names them (`token_expired` when GitHub refused a token, else `offline`) |
| `vaultKeys {id, stores?}` | `vaultKeySet {id, stores[{store, location, served?, keys}], unserved?[{store, location}], slots?{self, devices[], scoped?{}}}` | the keys of the open vaults, for the app's editing path (6.4); **[B]** a vault the service opened with an OS unlock's bundle carries `keys.compositeKey` (base64) in place of `password` and `keyFile`; **[C]** during a guided rotation's migration period `keys.previousOuterKey` (base64) names the old repository key the `.tsmx` file keeps a slot for, which every write keeps (6.4); `stores` may also name a vault the primary lists that this machine does not serve (`served` false); `unserved` lists those vaults, without keys; **[C]** `slots{self, devices[], scoped?}`: this device's slot secret (base64, written from its bytes), the slot public keys every format-2 write carries and, in `scoped`, by vault identity, the ones only that vault's writes carry (the servers in server mode, 6.6), so the app opens and writes a format-2 file |
| `vaultFile {id, store}` | `vaultFileData {id, store, location, revision, served?, bytes}`, or `error` `not_found` (neither an open store nor a vault the primary lists), `needs_unlock` (a vault not served whose listed keys do not open it), `unavailable` (one that cannot be read), `offline` / `token_expired` (`stores`), `unsupported` reason `too_large` | the copy of a store the service holds, for the app's editing path (6.4): an open store, or a vault not served, which the service then reads and holds for editing |
| `save {id, store, bytes, baseRevision?, keys?{password, keyFile?, outerKey?, previousOuterKey?}, recipients?}` | `ok {revision, merged?, pending?}` | hand an edited store file to the service, which writes it (6.4); a re-keyed file is taken as 6.4 says, `keys` carrying the primary's own new keys (a further vault's save with `keys` is `malformed`, reason `keys`); **[B]** after an OS unlock `keys` may carry the primary's `compositeKey` (base64, 32 bytes) in place of `password` and `keyFile`, with `keyFile` beside it for the keychain; **[C]** `recipients` (base64), a shared vault's recipients file written beside the re-keyed vault in the same commit (a member removed, 6.4); with a save that is not re-keyed `malformed` (reason `recipients`) |
| `vault.move {id, store, location, bytes, baseRevision?, keys{password, keyFile?, outerKey?}}` | `ok {id, location, revision}`, or `error` `malformed` (reason `location`: not the store's locator with `.tsmx` added or removed; `keys`: an outer-encrypted file without its repository key, or a plain one with one; `bytes`; `move`), `denied` (reason `stale_base`, `target_exists`, `branch_moving`, `wrong_executable`), `not_found` (no open store), `offline` / `token_expired` (`stores`) | add or remove a store's outer encryption, which moves it to its locator with `.kdbx.tsmx` or `.kdbx` (6.4); **[B]** the primary's `keys` may carry its `compositeKey` in place of `password` and `keyFile`, as for `save`; accepted only from the manager app's executable |
| `vault.relocate {id, store, location, keepSource?, githubToken?, serverIdentity?, recipients?, sharedKey?, password?}` | `ok {id, store, location, revision, previous, keptSource}`, or `error` `malformed` (reason `relocate`; `store`: the primary, which is not moved here; `location`: not a vault locator, a `git:` locator, the store's own or another listed vault's, or one that adds or removes `.tsmx` (that is `vault.move`); `githubToken`: for a target that is no `github:` vault; `serverIdentity`: missing for a `tsm:` target, or given for another), `denied` (reason `target_exists`, `service_key_changed`, `password_needed`, `bad_password`), `not_found` (no open store), `offline` / `token_expired` (`stores`: the store must be current; the new place cannot be reached or refused its credentials) | **[D]** move a further vault to another backend, `file:`, `github:` or `tsm:` in either direction (6.4): the file as the service holds it (its keys and outer encryption unchanged) is written at `location` first, then the primary's entry names the new place (a `github:` target's token, a `tsm:` target's server key and a new realm key, 6.4), then the old copy is removed unless `keepSource` (default true) keeps it for `vault.dropCopy`; **[D]** a shared vault takes its recipients file (`recipients`, base64: as the app wrote it for the new place, with its server key set or dropped; default the file as it is) and its inbox packages along, removed with the old copy, and on a `tsm:` target its own key `sharedKey` (as on `vault.create`); from the manager app, or another admin (`tsm vaults move`) with the master password (`password`, sealed as for `settings.set`) |
| `vault.mirror {id, store, mirror, password?}` | `vaultMirror {id, store, mirror?{locator, state, version?, reason?, at?}}`, or `error` `malformed` (reason `store`: no vault on a tsm server; `mirror`: no `github:` locator), `not_found` (reason `store`), `denied` (reason `password_needed`, `bad_password`) | **[D]** set the mirror on GitHub of a `tsm:` vault, or remove it (`mirror` null) (6.17): the primary's entry keeps it as `tsm.mirror`, and the version held is pushed at once; answered with the mirror's state; from the manager app, or another admin with the master password |
| `vault.restoreFromMirror {id, store, location?, serverIdentity?, password?}` | `vaultRestored {id, store, version, revision?, location?, logRestarted}`, or `error` `denied` (reason `not_newer`: the server holds that version or a newer one), `not_found` (reason `store`; reason `mirror`: the vault has no mirror), `malformed` (reason `location`: only one of location and serverIdentity, or no `tsm:` realm, or a vault there already; `serverIdentity`; `shared`), `denied` (reason `rolled_back`: the mirror older than this device has seen), `offline` | **[D]** "Restore the server from the mirror" (6.17): the mirror's newest version written to the vault's server, new or emptied (the realm and the vault made first, as the client's admin), as a new version signed as every write; this device's book of the realm's head log begins again (`logRestarted`). With `location` and `serverIdentity`: onto that realm of another server, the old one and its keys lost; the entry moved in the same save of the primary (`location` answered) |
| `vault.dropCopy {id, location, password?}` | `ok {id, location}`, or `error` `denied` (reason `not_moved`: no copy a `vault.relocate` left there; `password_needed`, `bad_password`), `offline` / `token_expired` (the old place cannot be reached; the copy stays) | **[D]** remove the copy a `vault.relocate` left at its old place, once the user confirmed; nothing else is deleted this way |
| `serverRealm.keys {id, server, client, serverIdentity, request, password?}` | `ok {id, keyService}`, or `error` (the server's refusal; `unavailable`, reason `server`) | **[D]** a client-admin request of the tenant key service (6.33): `request` is `{op, ...}` with `op` one of `key.list`, `key.create`, `key.disable`, `key.enable`, `key.delete`, `key.rotate`, `key.trust.set`, `key.trust.remove`, `key.grant.set`, `key.grant.revoke`, signed as this device, a client admin; `keyService` the server's `key.done` or `key.listed` |
| `serverRealm.list {id, server, client, serverIdentity?, password?}` | `ok {id, realms, policy}`, or `error` (the server's refusal with its reason; `unavailable`, reason `server`: it cannot be reached; `denied`, reason `service_key_changed`) | **[D]** the client's realms on a tsm server and its policy as `store.realms` answers them (6.18, 6.20), asked as this device, a client admin there (its approver key, or the realm key of a realm of that client it holds); the server proves its pinned identity key first (`serverIdentity`, default that of a realm of the client this device holds) |
| `serverRealm.create {id, server, client, serverIdentity, realm, storage?, repository?, token?, password?}` | `ok {id, realms}`, or `error` `malformed` (reason `token`: the token does not reach or cannot write the repository), `denied` (reason `policy`, `exists`) | **[D]** create a realm on a tsm server: `local` (the default), or `github` in `repository` with its fine-grained `token`, which the server checks with a short-lived branch and keeps sealed (6.20); further vaults are then created there or moved there (`vault.create`, `vault.relocate`) |
| `serverRealm.adopt {id, server, client, serverIdentity?, realm, token, repository?, deviceRealm?, password?}` | `ok {id, repository, realms, heads}`, or `error` `malformed` (reason `primary`: no repository named and the primary is not on GitHub; `token`), `denied` (reason `exists`, `empty`: no vault the primary knows in the repository, or none there) | **[D]** adopt `repository` (default the repository of the `github:` primary of the realm `deviceRealm` names, default the default realm) as a `github` realm of the server, nothing copied (6.20); `serverIdentity` defaults to that of a realm of the client this device holds: the device lists of the primary and of every further vault in that repository name a new realm key and this device, both approvers; the realm's record (server, client, realm, server key, realm key) goes into the primary's `.tom-secrets/server-realms` |
| `serverRealm.adopted {id}` | `ok {id, adopted, candidates}` | **[D]** the repositories of this realm's primary adopted by a tsm server (6.20), each with its server, client and server realm, `serverOnly`, `viaServer` (this device reaches it through the server), `parallelAccess` (not server-only and a device still direct or unknown) and `devices` (each `{device, platform?, self?, state}`, `state` `server`, `direct` or `unknown`, from the device records' `viaServer`, which each device writes itself, and this device's own route); `candidates`: the GitHub repositories of the primary's list not adopted yet, the primary's first |
| `serverRealm.useServer {id, repository?, on?, password?}` | `ok {id, repository, realm, on}`, or `error` `not_found` (reason `realm`: no adopted realm of that repository), `denied` (reason `server_only`: switching back from a server-only realm), `unavailable` (reason `keychain`) | **[D]** reach the adopted repository (default the primary's) through the server on this device, or directly again (`on` false): the record is kept in the keychain (`tsm.server-realm.<owner>/<repo>`, listed in `tsm.server-realms`) so the primary itself is fetched through the server before it is open, and every store is fetched again (6.20) |
| `serverRealm.serverOnly {id, repository?, on?, password?}` | `ok {id, repository, serverOnly, revoke}`, or `error` `denied` (reason `use_server_first`: this device still reaches it directly) | **[D]** end parallel access to the adopted repository (or allow it again): the server records `serverOnly`, the primary's record says so (every device reaches the realm's vaults through the server), the repository's tokens are removed from the primary's list and this device's keychain; `revoke` names the devices whose own GitHub access the user revokes on GitHub (6.20) |
| `serverRealm.migrate {id, server, client, serverIdentity?, realm, storage, repository?, token?, dryRun?, deviceRealm?, password?}` | `ok {id, migration}`, or `error` (the server's refusal: `unavailable`, reason `migrating`; `malformed`, reason `token`) | **[D]** move a realm between `github` and `local` (6.20); `dryRun` answers only what is left behind (`store.migration` `loss`), which the tool states before it asks |
| `vault.remove {id, store, keepKeys?, deleteFile?, cutHistory?}` | `vaultRemoved {id, store, location, historyCut, historyError?}`, or `error` `not_found` (no such vault), `malformed` (reason `remove`: no `store`, or a flag that is not a boolean; `store`: the primary; `cutHistory`: without `deleteFile`), `offline` / `token_expired` (the file could not be deleted; nothing changed), `denied` (`wrong_executable`), `locked` | take a further vault off the primary's list (6.4): with `deleteFile` its file (and a shared vault's recipients file) is deleted first, a `github:` vault in one commit; with `cutHistory` the repository's history is then cut to its current state as `compact` with a retention of 0 does, so no commit keeps the file (the other vaults of that repository keep only their current state too; a cut that fails is said in `historyError`, the vault is removed all the same); with `keepKeys` its entry moves to the primary's `.tom-secrets/removed-vaults`, else it is deleted for good; the vault is not served; accepted only from the manager app's executable |
| `vault.add {id, store, location, keys?{password?, keyFile?, outerKey?}, githubToken?, serverIdentity?, sharedKey?}` | `ok {id, store, location, revision}`, or `error` `malformed` (reason `add`: no `store` or `location`, `keys` not an object; the reasons of `vault.create`; `keys`: none given and none kept for the location), `denied` (`bad_password`: the keys do not open the file; `wrong_executable`), `not_found` (reason `file`: no vault file there), `offline` / `token_expired`, `locked` | list an existing vault file as a further vault (6.4), opened with `keys` or the keys kept when it was removed from that location; **[D]** a shared vault on a tsm server with its own key `sharedKey` and `serverIdentity` (from its recipients file), `keys` its key file alone; the kept keys are dropped, the vault is served; accepted only from the manager app's executable |
| `vault.candidates {id}` | `vaultCandidates {id, vaults[{location, name, keysKept}], unreachable[]}`, or `error` `denied` (reason `wrong_executable`), `locked` | the vaults that could be added (6.4): those removed with their keys kept, then the vault files (`*.kdbx`, `*.kdbx.tsmx`) in the repositories and folders of the listed vaults that no listed vault is at, `name` a suggestion; `unreachable` the repositories GitHub did not answer for; accepted only from the manager app's executable |
| `vault.create {id, store, location, bytes, keys{password?, keyFile?, outerKey?}, githubToken?, keysDue?, recipients?, serverIdentity?, sharedKey?}` | `ok {id, store, location, revision}`, or `error` `malformed` (reason `store`: not a store name, or one the primary names already; `location`: not a vault locator, or the primary's or a listed vault's; **[D]** `serverIdentity`: missing for a `tsm:` vault, or given for another; `keys`: an outer-encrypted file without its repository key, or a plain one with one; `bytes`: no base64, or a file that does not open with `keys` or whose metadata cannot be read; `githubToken`: a token for a vault that is not a `github:` vault outside the primary's repository; `create`), `denied` (reason `target_exists`, `wrong_executable`, **[D]** `service_key_changed`: the server presents another key than `serverIdentity`, or than the one pinned for the realm), `offline` / `token_expired` (`stores`) | create a further vault beside the primary: the service writes the new file where it lives and lists it in the primary (6.4); **[D]** a `tsm:` vault (4.1, 6.16) is written as this device, an admin of the server's client (the realm made when it is not there), and listed for a realm key the service makes (or the one the primary keeps for that realm) and for this device, the entry keeping `serverIdentity` (the key the user compared) and the realm key; **[C]** with `recipients` (base64) a shared vault: `keys` without `password`, the recipients file written beside it after it is listed (**[D]** on a `tsm:` locator at `<vault>.beside/`, 6.17, and the vault listed for its own key `sharedKey {device, seeds}` (`tsm-shared-<8 hex>`, carried in the recipients file; `malformed` reason `realmKey` without it), never the realm key of the user's other vaults; a shared vault on a tsm server is shared within the server's client: its members are devices of that client) (a failure there answers `offline` / `token_expired` reason `recipients` with the vault created; the app writes the file with `vault.recipients.set`); accepted only from the manager app's executable |
| **[C]** `vault.recipients {id, store?, location?, githubToken?, serverIdentity?}` | `recipientsData {id, store?, location, revision, bytes}`, or `error` `not_found` (no store of that name; reason `no_recipients`: the vault has no recipients file), `malformed` (reason `recipients`: neither or both of `store` and `location`; `location`), `denied` (reason `wrong_executable`), `offline` / `token_expired` | read a shared vault's recipients file beside it (6.4): of a store the service names, or of the vault at `location` not listed yet (joining it), read with `githubToken` for that repository when given, which the service uses for this read only; **[D]** a `tsm:` location the primary does not list is read as this device, a client admin of the server, which proves `serverIdentity` (the key the user compared; `malformed` reason `serverIdentity` without it); accepted only from the manager app's executable |
| **[C]** `vault.recipients.set {id, store, bytes, baseRevision?}` | `ok {id, revision}`, or `error` `not_found`, `denied` (reason `stale_base`: the file moved since `baseRevision`, or one is there when none was given; `branch_moving`; `wrong_executable`), `offline` / `token_expired` | write a shared vault's recipients file alone (a member added, 6.4); accepted only from the manager app's executable |
| **[C]** `inbox.list {id, store}` | `inbox {id, store, files[{member, name, revision}]}`, or `error` `not_found`, `malformed` (reason `inbox`), `denied` (reason `wrong_executable`), `offline` / `token_expired` | the packages in the inbox folders beside a shared vault (6.4): every file `inbox/<member>/<name>` whose `<member>` is a member id; accepted only from the manager app's executable |
| **[C]** `inbox.read {id, store, member, name}` | `inboxFile {id, store, member, name, revision, bytes}`, or `error` `not_found` (no store; reason `inbox`: the package is gone), `malformed` (reason `inbox`: not a member id or a package name), `denied` (reason `wrong_executable`), `offline` / `token_expired` | one package of an inbox (6.4); accepted only from the manager app's executable |
| **[C]** `inbox.put {id, store, members[], bytes}` | `ok {id, name}`, or `error` `not_found`, `malformed` (reason `inbox`), `denied` (reason `wrong_executable`, `stale_base`: a file of that name is there, `branch_moving`), `offline` / `token_expired` | put one package into the inbox of each member id in `members` under one new name `<date>-<random>.age` (6.4); a `github:` vault one commit per member; accepted only from the manager app's executable |
| **[C]** `inbox.delete {id, store, files[{member, name}]}` | `ok {id}`, or `error` `not_found`, `malformed` (reason `inbox`), `denied` (reason `wrong_executable`, `stale_base`, `branch_moving`), `offline` / `token_expired` | delete packages from the inbox folders (6.4): imported, declined, or past their 30 days; a `github:` vault in one commit, a package gone already skipped; accepted only from the manager app's executable |
| **[C]** `relay.revision {id, store, folder}` | `relayRevision {id, revision}` (null: nothing there), or `error` `not_found`, `malformed` (reason `relay`), `denied` (reason `wrong_executable`, `not_github`), `offline` / `token_expired` | the revision of a folder below `relay/` in the `github:` store's repository (6.4, part-relay): GitHub's, answered by a conditional request while the branch is unchanged; accepted only from the manager app's executable |
| **[C]** `relay.list {id, store, folder}` | `relayFiles {id, files{<path>: <revision>}}`, or `error` as `relay.revision` | the files below a folder below `relay/` (6.4), each path relative to the folder |
| **[C]** `relay.read {id, store, path}` | `relayFile {id, bytes}` (null: not there), or `error` as `relay.revision` | one file below `relay/` (6.4) |
| **[C]** `relay.create {id, store, path, bytes, message?}` | `ok {id}`, or `error` as `relay.revision`, `denied` (reason `exists`: the file is there already), `malformed` (a file over 1 MiB) | create one file below `relay/` in one commit, once (6.4); `message` is the commit message |
| **[C]** `relay.deleteFolder {id, store, folder}` / `relay.deleteFile {id, store, path}` | `ok {id}`, or `error` as `relay.revision` | delete a folder below `relay/` with its files in one commit, or one file; nothing there: nothing done (6.4) |
| `pair.identity {id, relay?}` | `pairIdentity {id, device, approverKey{ed25519, mlDsa65}, linkKey{x25519, mlKem768}, linkAddress?, linkRelay?, linkId?, serviceKey, slotKey?, vaultVersions}` | this device's public keys for a pairing (9.8), and `vaultVersions`, the highest version it has seen of each vault (6.8), for the bundle; with `serviceKey`, the service's public identity key (6.1, base64); **[C]** `slotKey`, its slot public key (6.6, base64); **[C]** with `relay` (a relay server, `tsm:<url>`) they name it as `linkRelay` with a fresh `linkId`: the approval link may go through it; accepted only from the manager app's executable |
| `pair.record {id, device, tokenKey, approver?{approverKey, linkKey?}, host?{linkKey, address?}, record?{platform?, keyIds[], serviceKey?, slotKey?}, link?{relay, linkId}}` | `ok`, or `error` `malformed` (reason `pair`: no approver and no host, a token key not 32 bytes, this device itself, a `link` that is no relay server and link id) | keep what a pairing gave (9.8): `approver` records the peer as an approver of this host (its grants and link handshakes are accepted, its approval-code tokens checked with `tokenKey`), `host` records it as a host this device approves for; every key is dated now; a device paired again replaces what was recorded: **[D]** its device record whole (no earlier version is kept with the old keys), and with a new approver key the grants and approval records it signed with the old one are removed (its revocations kept); the service also leaves one record per device without history in every write of the primary; with `record` the device record goes into the primary (`.tom-secrets/devices`: platform, the time, the device that paired it, the key ids it received, its approver key id and key dates); **[C]** `link` is the relay link both sides agreed on (9.8), kept with the host and the approver, a channel per direction; **[C]** `record.slotKey`, the new device's slot public key (6.6), goes into its record with its approver public key, and every format-2 vault this machine holds is written again with a slot for it (those of one GitHub repository in one commit); accepted only from the manager app's executable |
| **[C]** `relay.token.set {id, relay, token?}` | `ok`, or `error` `malformed` (reason `relay`: no relay server), `unavailable` (reason `no_keychain`, `keychain`) | keep `token` as the instance token of the relay server `relay` (`tsm:<url>`) in the OS keychain, for the approval link through it (9.8); no or an empty token removes it; the links through the relay are opened again; accepted only from the manager app's executable |
| **[C]** `relay.put {id, relay, members[], bytes}` | `relayPut {id, name}`, or `error` `malformed` (reason `relay`), `unavailable` (reason `relay` with `details.relay`, the relay server: it refused the package, e.g. without the instance token or past its limits, the message saying why) | put the share `bytes` (an `age` package) into the mailbox of each of `members` (member ids) on the relay server `relay`, under one new package name (`<date>-<random>.age`) kept 30 days, with the instance token the keychain keeps for the relay (part-relay: a shared vault whose mailbox relay, `tsm.mailbox-relay`, is a relay server); the recipients read, fetch and delete their items themselves with their member key's proof (the relay's API); accepted only from the manager app's executable |
| **[C]** `relay.token.list {id, relays[]}` | `relayTokens {id, relays{<relay>: bool}}` | which of `relays` have an instance token kept; a token is never answered; accepted only from the manager app's executable |
| **[C]** `device.change {id, action, device, outerKey?, password?}` | `deviceChange {id, changeId, state, approvers[]}`, or `error` `denied` (reason `password_needed`: no other trusted device approves it and no `password` came; `bad_password`, `bad_bundle`), `not_found` (no paired device), `malformed` (reason `device_change`: this device itself, a device not revoked forgotten, a slot key that cannot be read) | prepare a device change (9.4): `action` `revoke` (the device approves nothing any more, and every format-2 vault is written again without its slot, those of one GitHub repository in one commit), `slot` (set the device's slot public key `outerKey` by hand) or `forget` (a revoked device's record and pairing removed). With an approver this host recorded at pairing other than `device`, the change waits for one of them (`state` `pending`, `approvers` named; `devicechange_needed` on the link, 9.7) and is carried out once approved; the outcome comes as `device_change`. Without one, `password` (the master password, sealed under the bundle key, 6.4) approves it here (`state` `done`); a `password` where an approver exists is not used. Accepted only from the manager app's executable |
| **[C]** `device.change.cancel {id, changeId}` | `ok`, or `error` `not_found` | drop a device change that waits for an approval; accepted only from the manager app's executable |
| **[C]** `device.changes {id}` | `deviceChanges {id, changes[{id, action, device, outerKey?, preparedBy, created, approvers[]}]}` | the device changes this device prepared that wait for an approval; accepted only from the manager app's executable |
| **[C]** `devicechange.approve {id, approvalId, decision}` | `ok`, or `error` `not_found`, the host's own error, `unavailable` (reason `link`) | answer a device change a paired host asks this device to approve (`devicechange_needed`, its qualified `approvalId`): `decision` `approve` signs it with this device's approver key (`tsm-devicechange-v1`, 9.4) and sends it over the link; `never` refuses it. Accepted only from the manager app's executable |
| **[B]** `github.app {id}` | `githubApp {id, state, clientId?, signedInClientId?, login?, accessExpiresAt?, refreshExpiresAt?, userCode?, verificationUri?}` | the device's GitHub App sign-in (part-key-rotation §3): `state` `not_configured` (the primary names no App and the device is not signed in), `signed_out`, `pending` (a device flow waits for its code; `userCode`, `verificationUri`), `signed_in`, `sign_in_again` (GitHub refused the refresh token: 6 months unused, or the App's authorization revoked); `clientId` the App the primary names; never a token |
| **[B]** `github.app.configure {id, clientId}` | `ok`, or `error` `malformed` (reason `clientId`), `denied` (reason `wrong_executable`), `locked` | write the client id of the user's GitHub App into the primary's metadata (`tsm.github-app-client-id`; `""` removes it); every device learns it with the primary; accepted only from the manager app's executable |
| **[B]** `github.signIn {id, clientId?}` | `deviceCode {id, userCode, verificationUri, expiresIn, interval}`, or `error` `not_found` (reason `no_github_app`: no App named), `unsupported` (reason `no_keychain`), `denied` (reason: GitHub's refusal), `offline` | "Sign in with GitHub": the service starts the device flow with the App the primary names (`clientId` only while the primary is unread) and answers the code the user enters at `verificationUri`; it then polls GitHub and sends the event `github_sign_in`. On success it keeps the access and the refresh token in the device keychain (`tsm.github-app.session`) and uses them for every `github:` vault, the pasted tokens no more. The service is the tokens' single owner: it renews both before the access token's 8 hours run out and once at GitHub's first 401 (at most once a minute), writing them back before using them; a refresh token GitHub refuses leaves `sign_in_again`. A device-flow token needs no client secret, and no App private key exists |
| **[B]** `github.signOut {id}` | `ok` | the device's App tokens leave the keychain (a running device flow ends); the pasted tokens are used again. GitHub keeps the App's authorization: revoking it there signs every device out |
| **[D]** `github.repository.targets {id}` | `githubRepositoryTargets {id, targets[{owner, kind, canCreate, allRepositories, settingsUrl?, appSlug?}]}`, or `error` `not_found` (reason `not_signed_in`), `denied` (reason `wrong_executable`), `locked`, `unavailable` (reason `github`), `offline` | the accounts the GitHub App is installed on for the signed-in user (`GET /user/installations` with the App's user token, which never leaves the service): `kind` `user` or `organization`, `canCreate` whether the installation has Administration: write, `allRepositories` whether it covers every repository of the account, `settingsUrl` the installation's page where a new permission is accepted (6.14); accepted only from the manager app's executable |
| **[D]** `github.repository.create {id, owner?, name}` | `githubRepository {id, repository}`, or `error` `not_found` (reason `not_signed_in`), `denied` (reason `not_installed`: the App is not installed on `owner`; `no_permission`: installed without Administration: write, `details.settingsUrl` its settings page; `target_exists`: a repository of that name; `wrong_executable`), `malformed` (reason `name`), `locked`, `unavailable` (reason `github`), `offline` | create a control repository through the GitHub App sign-in (6.14): `name` for `owner` (default the signed-in user; another account is an organisation) with the App's user token, private, with a first commit, GitHub Actions switched off, and added to the installation when it covers selected repositories only; the answer is its `owner/name`. No token is kept for it: every device signed in with the App reaches it. Accepted only from the manager app's executable |
| `pair.list {id}` | `pairedDevices {id, devices[{device, platform?, paired, pairedBy?, keyIds, approverKeyId?, approverKeySince?, linkKeySince?, revoked?, githubAuth?, githubTokenExpires?, serviceKey?, outerKey?, approverKey?, revocation?, addresses?, addressesSeen?, labels?, serverMode?, heldPrimary?, servedVaults?, securityProfile?, profile}]}` | the device records of the primary (`securityProfile` the signed statement of its security profile and `profile` what it verifies to, `production` without one, 6.12; `serverMode` a server in server mode, 6.11, `heldPrimary` when it was moved into it while it held the primary's keys, until the primary is re-keyed, `servedVaults` the vaults its key file gives it, 6.6; `addresses` the device's own, written by it at every sync, `labels` the user's, `device.label`; **[B]** `githubAuth`: how the device reaches GitHub, `app` signed in with the GitHub App or `token` a pasted token, and `githubTokenExpires` when that token expires, written by the device's own service; `serviceKey`: the public identity key of the device's secrets service, 6.1, base64; **[C]** `outerKey`, its slot public key (6.6), `approverKey`, its approver public key, and `revocation`, the approved device change that revoked it, 9.4); answered to the manager app and to `tsm` |
| `subscribe {id}` | `ok`, then events (6.5) | start the event stream on this connection |
| `approve {id, approvalId, decision, secret, folder?, pin?, clientToken?, sshHost?, withParent?, pick?, unit?, store?, image?, program?}` | `ok` | answer a prompt (7.2); **[B]** `pick` the `entryId` picked at a helper's pick prompt (5.5); **[C]** `store` the vault picked for a new passkey at a `passkeyCreate` prompt without `home` (5.8); `clientToken` is the token the app made for an `always` of a request with `wantClientToken` (7.4); **[B]** `sshHost` limits a lasting ssh-agent grant to the request's destination host, `withParent` names the client with its parent (`exe-from`, 7.3); `unit` `true` pins a lasting grant to the systemd unit the client runs in (`identity.unit`, 7.3), ignored where it names none; **[D]** for a client in a pod `image` (default `true`) pins a lasting grant to its image digest and `program` `true` to the program measured (7.3); a confirmation (`confirmOnly`, 7.6) takes only `once` or `never` (else `malformed`) and writes nothing |
| `approval.redeem {id, token}` | `ok` | `tsm approve <token>`: redeem a one-time approval token (7.5) |
| `approval.issue {id, host, code, decision, secret, pin?}` | `approvalToken {id, token, written?}` | have this device make the token for a code shown on `host` (7.5, 9.6); for a decision other than `once` its app also writes the signed grant; for a server in server mode the service writes it into the server's key file (6.10), `written` saying whether it found the request published with that code |
| `host.keys.get {id, host}` | `hostKeys {id, host, exists, version?, writer?, written?, vaults?[{name, locator}], approvers?[], grants?, server?{control, layout, readOnly, relays[], token?{repositories[], readOnly, expires?}}, available[{name, locator}]}`, or `error` `not_found` (reason `not_server`), `denied` (reason `host_keys`) | a server's key file as this approver reads it (6.10), without a secret; `server` its control location, layout, read-only flag, relays and its token's reach (6.14); `available` the vaults of the primary's list it may be given |
| `host.keys.set {id, host, vaults?[], readOnly?, relays?[], password?}` | `ok {id, version}`, or `error` `not_found` (reason `not_server`, `vault`, `relay_token`: this device keeps no instance token for a relay named), `malformed` (reason `host`; `relay`: not a `tsm:` relay server), `denied` (reason `not_approver`, `host_keys`, `wrong_executable`: `vaults` from `tsm`, `password_needed`, `bad_password`), `unavailable` (reason `no_slot_key`, `control`: its control location cannot be written with this device's token) | the server serves exactly `vaults` of the primary's list from now on, written into its key file with their keys and the shared configuration (6.10), the manager app only; `readOnly` and `relays` (the relay servers it may put into, their instance tokens taken from this device's keychain) change its key file's `server` section (6.14), from the app or from `tsm server read-only` with the master password (`password`, sealed). At least one of the three. A key file written for the first time is read-only unless `readOnly: false` |
| `host.control.move {id, host, control, layout}` | `ok {id, version}`, or `error` `not_found` (reason `not_server`), `denied` (reason `not_approver`, `host_keys`, `wrong_executable`), `malformed` (reason `control`: no `github:` or `file:` folder, or the primary's own folder; reason `layout`), `unavailable` (reason `control`: the new place cannot be written with this device's token) | the manager app, or `tsm server move-control`: write the server's key file at `control` (layout `layout`), its record's `control` and `layout` with it, then the old key file once more with only `moved` (6.14); the old files are deleted once the server reports the new place |
| `host.token.set {id, host, token, allowWrite?, check?, repositories?[], readOnly?, password?}` | `ok {id, version?, repositories[], readOnly, expires?, beyond?[]}`, or `error` `not_found` (reason `not_server`), `denied` (reason `not_approver`, `host_keys`, `password_needed`, `bad_password`, `token_refused`), `malformed` (reason `token` with `details.problem` `token_reaches_primary`, `token_writes`, `token_cannot_write`, `token_missing_repository` and `details.repositories`; reason `control` for a server still beside the primary), `offline` (GitHub not reached) | the manager app, or `tsm server token` with the master password (`password`, sealed): check a server's own GitHub token (6.14: it reaches the repositories of the server's vaults and its control location, not the primary's; for a read-only server it cannot write unless `allowWrite`, for a writable one it must) and write it into its key file's `server.token`, its vault entries then carrying no token of the primary's list; `token` sealed under the bundle key (6.4). With `check` nothing is written and `host` need not be a server yet: `repositories` and `readOnly` say what it must reach (a server being paired). The answer names what it reached, whether it can write, its expiry, and `beyond` the repositories GitHub lists for it beyond these (a warning) |
| `host.serverMode {id, host, vaults[], control?, layout?, readOnly?, password?}` | `ok {id, hostKeys, version}`, or `error` `not_found` (reason `device`, `vault`), `conflict` (reason `server_mode`), `denied` (reason `not_approver`, `password_needed`, `bad_password`, `host_keys`), `unavailable` (reason `no_slot_key`) | a paired device that holds the primary becomes a server in server mode (6.11): its record says so and that it held the primary (`heldPrimary`), its grants, revocations and approval records move from `tsm.grants/<host>` into its key file, written with `vaults`; `hostKeys` the key file's locator; `control` and `layout` its control location (6.14; without them L0, beside the primary), `readOnly` (default true) its key file's flag. The manager app, or `tsm` with `password` sealed under the bundle key (6.4) |
| `host.adminRisk {id, host, adminRisk{acknowledged, by, at, level, vaults[], warning?}}` | `ok {id, changed}`, or `error` `malformed` (reason `adminRisk`: no acknowledgement), `unavailable` (reason `server_mode`) | the admin-breach warning of the server `host` acknowledged on this device (6.11): written into its device record (`adminRisk`) and audited (`admin_risk`); `changed` whether the record changed. The manager app and `tsm server make` send it once the user acknowledged the warning |
| `device.profile {id, device, profile, password?}` | `ok {id, profile}`, or `error` `malformed` (reason `profile`), `not_found` (reason `device`), `denied` (reason `password_needed`, `bad_password`, `cli_approvals_off`), `locked` | sets a device's security profile (6.12), this device's own included: `production`, `dev-server`, `dev-workstation`; a development profile only with `password` sealed under the bundle key (6.4) and checked even on a connection that claimed the service; the manager app, or `tsm` where command-line approvals are on |
| **[C]** `device.compromised {id, device, rotate?, mark?, password}` | `deviceCompromised {id, report, markdown}`, or `error` `denied` (reason `password_needed`, `bad_password`, `cli_approvals_off`), `not_found` (no paired device), `malformed` (reason `device_change`: this device itself, `rotate` or `mark` no boolean), `locked` | "This device was compromised" (6.13): revokes `device` at once with its grants, approval links and waiting requests, reports what it served and what it could reach, and starts the rotations (`rotate`, `mark`, both true by default); `password` (the master password, sealed under the bundle key, 6.4) always, typed again whatever the connection proved; the revocation waits for another trusted device as `device.change` does (`report.state` `pending`, the rest as `device_compromised`); the manager app, or `tsm` where command-line approvals are on |
| `server.switch {id, password?}` | `ok {id, hostKeys}`, then the service stops; or `error` `denied` (reason `server_mode` with `serverMode` `primary_mode`, `not_server`, `bootstrap`, `host_keys`, `identity_store`; reason `password_needed`, `bad_password`) | on a server that unlocked the primary and that an approver made a server: switch to server mode (6.11). The manager app, or `tsm` with `password` sealed under the bundle key (6.4) |
| `grants.list {id, host?, filter?}` | `grantList {id, grants[]}`, or `error` `malformed` (reason `filter`) | the allow list of one host, or of every host, the grants `filter` selects (7.3, Grant maintenance); each grant with `kind` and, for this host's pinned grants used before, `pinHolds` |
| `grants.add {id, grant{host, subject, secret, decision, pin?, unit?, expires?}}` | `ok`, or `error` `malformed` (reason `grant`, `expires`, `pin`, `unit`) | add a grant, for another host a pre-approval; **[D]** a pod's service account as `k8s <cluster>/<namespace>/<serviceAccount>[ image <digest>][ exe <path>[ sha256:<hex>]]` (7.3), the pre-approval a node service needs before it serves the pod; **[D]** a Docker host's Compose service as `docker <host>/<project>/<service>[ image <id>][ exe <path>[ sha256:<hex>]]` (6.34), the pre-approval it needs before the host's service serves its containers; **[D]** a sync exception as `k8s-sync <cluster>/<namespace>` (6.29) or `cloud-sync <store>/<name>` (6.30), one reference (never `all` or a store) and `allow`; **[D]** a gateway function as `gateway <subject>` (6.30); `unit` a systemd unit (`<name>.service`) it holds in (7.3); `expires` when it ends, after now and within a year (default a year); the service fills in `id`, `created` and `approver` and signs it |
| `sync.plan {id, to, cluster?, namespaces?, name?, have?}` | `syncPlan {id, cluster?, name?, secrets, refused}`, or `error` `malformed` (reason `sync`), `locked` | **[D]** K-D (6.29) and L-D (6.30): what a sync controller writes. `to` `kubernetes` with `cluster` and `namespaces`: the Secrets of every served entry whose `tsm.sync.kubernetes` names one there; `to` `aws-secrets-manager`, `aws-ssm`, `gcp-secret-manager` or `azure-key-vault` with `name` (no namespaces): the secrets of every entry whose `tsm.sync.<to>` names one, each with `single` (the Password as the one value, without `tsm.sync.<to>.keys`). An entry outside a development vault only under a sync exception for its reference (`k8s-sync <cluster>/<namespace>`, `cloud-sync <to>/<name>`; else `refused` reason `production`); `have` what the target holds of the controller's (`<namespace>/<name>` or the cloud secret's name, to its version): one at its version comes `unchanged`, without `data`; written ones audited `synced`, a refusal `denied:<reason>` once per controller; answered in server mode too (the controller is a group member) |
| `grants.revoke {id, host, grantId}` | `ok` | revoke a grant of any host |
| `grants.revokeMany {id, grants[{host, grantId}]}` | `grantsRevoked {id, revoked[{host, grantId, delivered}]}` | revoke the grants named in one write of the primary (7.3, Grant maintenance); `delivered` when the host took it at once |
| `grants.update {id, grants[{host, grantId}], decision?, expires?}` | `grantsUpdated {id, updated[{host, grantId, delivered}], refused[{host, grantId, reason}]}`, or `error` `malformed` | sign the grants named again: `decision` `confirm` turns an `allow` grant into one confirmed at each use, `expires` (after now, within 365 days) renews or shortens it; refused: `never` (a never grant with `decision`), `not_approver` (a host this device does not approve for), `not_found` |
| `device.label {id, device, labels[]}` | `ok`, or `error` `not_found` | the labels of a paired device's record (each at most 64 characters, no comma, at most 32), which the grant filters select devices by |
| `approvers.cliSwitch {id, on}` | `ok` | switch command-line approvals on this device on or off; accepted only from the manager app's executable |
| `history.resolve {id, store, take, password?}` | `ok {id, revision, conflicts}`, or `error` `not_found` (no rewritten branch or rolled-back store waits on that store), `denied` reason `rolled_back` (`take: merge` of a rolled-back store this device holds no newer copy of), `offline` / `token_expired` (`stores`), `denied` (reason `history_rewritten` when rewritten again, `branch_moving`, `password_needed`, `bad_password`), `malformed` (reason `history`), `locked` | answer a branch rewritten without a compaction (6.4): `take` `remote` takes the remote file as it is and drops the refused edit; `merge` merges the held copy over the remote file (nothing taken as deleted) and commits it on top of the rewritten head, `conflicts` counting the records it wrote; for a `rolled_back` store (6.8) `take` `remote` takes the older file and makes its version the one known, `merge` writes the copy this device holds over it, unmerged, its version above the one known. The manager app's executable answers as it is; any other admin (`tsm resolve` on a machine without the app) proves the master password as `settings.set` does: `password` sealed under the bundle key (6.4), or the connection claimed the service |
| `keychain.take {id, secrets}` | `ok`, or `error` `denied` (reason `wrong_executable`, `unlocked`), `malformed` (reason `secrets`), `unsupported` (reason `no_keychain`), `unavailable` (reason `keychain`) | keep the secrets a First run made in the service's own keychain (configuration.md, The keychain): `secrets` maps handles to values, only handles a First run makes (`tsm.key-file.`, `tsm.repository-key.`, `tsm.device-settings.`, `tsm.github-token.`, `tsm.github-token-expiry.`, `tsm.slot-key.`); only while the service is locked (the app hands them over between the start and the unlock, `unlocked` otherwise); accepted only from the manager app's executable. The app keeps none of them |
| **[B]** `derive.test {id, store, uuid}` | `ok {kind, expires}`, or `error` `unavailable` (reason `derive`, with `config` when the entry's fields make no source), `not_found` (no such entry), `locked`, `denied` (reason `wrong_executable`), `malformed` (reason `derive`) | test the derivation source `uuid` of `store` (5.2): a credential made now, never taken from or kept in the cache, and its kind (`aws`, `github`) and expiry answered, never the credential; accepted only from the manager app's executable |
| `token.set {id, repository, token}` | `tokenSet {id, repository, where, expiresAt?}`, or `error` `denied` (reason `token_refused` when GitHub answers 401, `token_no_access` when the token does not see the repository, `token_read_only` when it may not write there, `wrong_executable`), `not_found` (no vault in that repository), `offline` (GitHub could not be reached), `unsupported` (reason `no_keychain`: nowhere to keep the token of the primary's own repository), `malformed` (reason `token`) | renew the GitHub token of a vault repository (`owner/name`, part-key-rotation §3); accepted only from the manager app's executable. While the service is locked only the primary's own repository is accepted (else `locked`): the token is checked the same way and kept in the device keychain with its expiry, where the next `unlock` takes it, so an unlock that waits on a refused token (`token_expired`, reason `no_copy`) can be given a new one; nothing is fetched until that unlock. The service first checks the token: it reads the repository and its default branch, creates the branch `tsm-token-check-<12 hex digits>` at the default branch's head and deletes it again (a vault repository's only workflow runs on a schedule or by hand, so the branch starts nothing), and takes the expiry GitHub reports (`GitHub-Authentication-Token-Expiration`). Then it replaces the token where the old one lives — the device keychain (`tsm.github-token.<owner>:<repository>`, its expiry in `tsm.github-token-expiry.<owner>:<repository>`, `where` `keychain`), else the primary's vault entries that keep a token for that repository (never for the primary's own repository; `where` `primary`, the primary written) — and fetches every store again; a repository with no token yet takes the keychain, else the vault list. `expiresAt` is the expiry GitHub reported, absent for a token without one. The token is never logged |
| `settings.get {id}` | `deviceSettings {id, device, cliApprovals, stores[], development?[]}` | the device settings (**[C]** `security` holds the `security.*` switches of 6.12 and the thresholds of the unusual-use alerts, `alerts{firstUse?, volumeLimit?, volumeFactor?, volumeFloor?, developmentFactor?, refusals?}` (7.8), each only stricter than its default; `device`: `serviceLock{mode, idleSeconds, maxUnlockedSeconds?, lockOnSleep}` with `mode` `never` (a), `idle` (b) or **[B]** `osUnlock` (c), `appLock`, `defaultEnvironment?`, `servedStores?` (the stores beside the primary; absent: every store, on a server every store but the development vaults, 7.3), `servePrimary` (absent: true; false: the primary's own entries are not served), `refreshMinutes` (0: no refresh), `offlineCache`, `keyExpiryWarningDays`, `approvalTimeoutSeconds`, `codeTimeoutSeconds`, `approvalLink?`, and the rotation ages and reminder start: `otherKeyWarningDays` (30), `keyPairAgeMonths` (24), `primaryKeyAgeMonths` (24), `vaultKeyAgeMonths` (12), **[C]** `memberKeyAgeMonths` (24), `secretMaxAgeDays?` (the longest a system secret may go unchanged here, 1 to 3650 days: shortens every vault's and entry's `tsm.maxAgeDays`, never lengthens one, 7.3), **[B]** `browserDevelopmentExtension` (off: a development build admits the browser extension's development build, 5.5), `allowedInjectionVariables?` (the injection variables a requesting process may carry for development secrets on a development profile, 7.1, decision 83; absent: none)), whether command-line approvals are on, the stores the primary names (the primary first) and **[C]** `development` the open ones of kind `development` (7.8); `locked` while locked |
| `settings.set {id, device, password?}` | `ok {id, nextUnlock[]}`, or `error` `malformed` (reason `settings`), `not_found` (reason `store`), `denied` (reason `password_needed`, `bad_password`, `bad_bundle`), `locked` | write the whole device settings. The manager app's executable writes them as it is; any other admin (`tsm`) proves the master password: `password` sealed under the bundle key (6.4) and compared with the primary's held keys (a wrong one counts as a failed authentication and waits as `auth` does), or the connection claimed the service (6.2). A served store the primary does not list is refused. The lock policy, the refresh, the timeouts, the cache, the reminder period and `remoteAdmin` (6.9) apply at once, `nextUnlock` names those that apply at the next unlock (`servedStores`, `servePrimary`, `defaultEnvironment`, `approvalLink`: then also told to the approvers, 9.8). The quick unlock's switch is not written (it follows the PIN) |
| `remote.pair {id}` | `remotePairing {id, code, address, expires, identity}`, or `error` `unavailable` (reason `remote_admin_off`: nothing listens) | open a remote admin pairing window (6.9): `code` pairs one device at `address` until `expires`; `identity` the service's words, which the app shows after the pairing; a window open before closes; locked or unlocked |
| `remote.list {id}` | `remoteDevices {id, listen?, address?, devices, paired[{device, pairedAt, lastUsed?}]}` | the devices paired for remote admin (6.9) and where the service listens |
| `remote.revoke {id, device}` | `ok {id}`, or `error` `not_found` (reason `device`), `malformed` (reason `device`) | forget a remote admin device (6.9): it is refused from now on and its sessions end (a device revoking itself gets `ok` first) |
| **[C]** `link.settings.get {id, host}` | `deviceSettings {id, host, device, cliApprovals, stores[]}`, or `error` `unavailable` (reason `link`: no session to `host`), the host's own error | the device settings of a paired host this device approves for, read over its approval link (9.7); the manager app only |
| **[C]** `link.settings.set {id, host, device}` | `ok {id, nextUnlock[]}`, or `error` `unavailable` (reason `link`), the host's own error with `details.host` (e.g. `not_found`, reason `store`) | write a paired host's device settings over its approval link (9.7); the manager app only |
| `audit.query {id, from, to, subject?, ref?}` | `auditRecords {id, records[{time, host, identity, refs, outcome, grantId?, approver?, entries?, ssh?, derived?, purpose?, fingerprint?}]}` | the audit log; `outcome` is `allowed`, `denied:<reason>`, an error kind, or for a lookup `matched` / `proposed`, **[D]** for a generation `generated` / `replaced` (5.10, its purpose in `refs`), for a requested entry `requested` (5.11), for a configuration entry read `config` (5.13), for a listing of the vaults `vaults` (5.14); `entries` the UUIDs of the entries decided; **[B]** `ssh` an ssh-agent signature's `{key, keyType, title?, host?, hostNames?, forwarded, purpose, namespace?}` (7.6); `derived` a derived credential's `{kind, expires, cached}` (5.2); **[D]** `purpose` the purpose a value request named (5.2), `fingerprint` a fingerprint request's `{context, compare?}` (5.12); this device's own records, those it keeps local included (7.7) |
| **[C]** `audit.hosts {id}` | `auditHosts {id, hosts[{host, since, baseSeq, seq, hash, signedSeq, signedTime?, received?, unsignedSince?, brokenSeq?, brokenReason?, alert?{kind, message}, hardening?[], replacedBy?, replaces?}]}` | the audit chains this device holds of the hosts it approves for (7.7): from which entry it holds the chain (`baseSeq`), how far it is verified (`seq`, `hash`), how far a signed head covers it (`signedSeq`, signed at `signedTime`), when anything last came, since when entries wait for a signature, where and why it broke (`gap`, `reordered`, `changed`, `bad_head`) and the alert now (`lag`, `broken`, `unsigned`); `hardening` the warnings a server recorded at its last unlock (6.11); **[D]** `replacedBy` the member that took a gone group member's place and `replaces` the member a new one replaced (6.28) |
| **[C]** `hosts.state {id}` | `hostsState {id, hosts[{host, received, connected, hostKeys?{state, reason?, version?, writer?, fetchedAt?}, control?, stores[{name, state, source, fetchedAt?, notPushed, rewritten?{head}, keyChanged?, reason?, rollback?{known, found}}]}]}` | the state the hosts this device approves for last sent over the approval link (`hostState`, 9.7): a server's key file (6.11: `offline` served from the copy held, read at `fetchedAt`; `refused` or `unavailable` with its `reason`) and every store's state as its `status` reports it; `received` when it came, `connected` whether the link is open now (else the state is as of `received`); a host that sent nothing yet is not listed. The app shows it on the Pairing screen's device line |
| **[C]** `audit.host.query {id, host, from, to, subject?, ref?, outcome?}` | `auditRecords {id, host, records[{seq, time, ...}]}` | a host's records this device holds (7.7), from `from` to `to`, of a client whose identity names `subject`, of the reference `ref`, with an outcome starting with `outcome`; each with its `seq` in the host's chain |
| **[D]** `audit.stores {id}` | `auditStores {id, stores[{audit, address?, server?, client?, serverRealm?, records, received?, problem?, connected, admin}]}` | the tsm server realms whose audit this client admin's device keeps (6.17): each by its audit id `<address>/<client>/<realm>`, how many records it holds (`records`, the last `seq`), when the last came, what a batch that did not check showed (`gap`, `reordered`, `changed`, `bad_head`; nothing after it is taken), whether its subscription is open and as client admin |
| **[D]** `audit.store.query {id, audit, from?, limit?}` | `auditStore {id, audit, records[]}` | the records of the realm's audit `audit` this device keeps after the record `from`, oldest first, at most `limit` (1000, at most 5000) of the newest (6.17) |
| **[C]** `audit.verify {id, host}` | `auditVerified {id, host, ok, baseSeq, seq, signedSeq, signedTime?, brokenSeq?, brokenReason?}` | "Verify the audit of `<host>`": the held chain walked again from `baseSeq` with the heads held; `ok` when it is whole up to the state's `seq` |
| `approvals.list {id}` | `approvalList {id, approvals[]}` | the requests waiting on this host (`tsm approvals`), each as its `approval_needed` event reads without `op`: `approvalId`, `host`, `identity`, `refs`, `resolved`, `approvalCode?`, … (6.5, 7.2), and on a server the `route?` its request took (`link`, `relay`, `control`, `no_route`, 6.14) |
| `approvals.watch {id, host}` | `watchedApprovals {id, host, published?, requests[{approvalId, approvalCode, since, expires, identity, refs, resolved, …}]}`, or `error` `not_found` (`host` is no host this device approves for; reason `no_host_key`: its device record names no approver key), `denied` (reason `no_slot_key`: this device has no slot key; `no_slot`: the file has no slot for it; `unsigned`: not signed by the host's approver key), `malformed` | the requests a paired host published for its approvers while they wait with an approval code (7.5), the ones not yet expired; `published` absent when it published none |
| `approvals.watch.answer {id, host, approvalId, decision, secret?, folder?, pin?, unit?, image?, program?}` | `ok {id}`, or `error` `not_found` (no such request waits), `malformed` (reason `approval`), `not_allowed` (`tsm` without command-line approvals) | answer a published request (7.5): `decision` and `secret` as `approve` (7.2), `pin` `hash` or `off`, `unit`, `image` and `program` as `approve`; a lasting decision is a grant signed into the host's group, and every decision an approval record (9.4) the host takes at its fast refresh |
| `keys {id}` | `keyList {id, keys[{kind, key, vault?, expiresAt, daysLeft, reminding, own?}]}` | every key the service knows a due date of (`tsm keys`), reminding or not: the keys of `statusReport.expiring` (same `kind` and `key`) with `reminding` true for those due a reminder now; `own` true marks this device's own approver and link key pairs, which `keys.rotate` rotates |
| `keys.rotate {id, approver?, link?, identity?}` | `keysRotated {id, approverKeyId?, resigned, delivered[], pending[], identity?{key, fingerprint, words}}`, or `error` `malformed` (reason `keys`: all false), `denied` (reason `wrong_executable`), `unsupported` (reason `system_install`: `identity` on a system-installed service, whose key only an administrator replaces) | rotate this device's own key pairs by hand (part-key-rotation §4; the approver and the link pair by default, as an approver device does); accepted only from the manager app's executable. `identity` (default false): a new identity key for the service (6.1); the old key signs it, the statement is kept with the key and presented in every identity exchange, so an admin that pinned the old key pins the new one at its next connection, and this device's record in the primary names the new key. `approver`: a new hybrid approver pair (Ed25519 + ML-DSA-65); every grant and revocation this device signed is signed again with it, in every host's group of the primary vault, and its key-change statement (9.4, signed by the old and the new pair) is written into the group of every host it approves for, where a host the link does not reach takes it at its next refresh (`resigned` counts the objects signed again). `link`: a new approval-link pair; the previous one stays in use for 14 days for the hosts the new key has not reached (this device connects to them with it) and for the approvers that connect here (this device's link answers them under it). Both are then sent to every recorded host with a link address over a session under the keys that host knows (`keychange`, `linkKey`, 9.7): `delivered` names the hosts that took them, `pending` those not reached; the new link key is sent to them again at each refresh, at most every 15 minutes |
| `compact {id, repository, retentionDays?}` | `compacted {id, repository, compacted, oldHead, newHead, kept}`, or `error` `not_found` (no open vault in it), `offline` / `token_expired` (`stores`), `denied` reason `branch_moving`, `malformed` reason `repository` (not `owner/name`) or `retentionDays`, `locked` | cut the history of a `github:` vault repository (`owner/name`) now (`tsm compact`): the cut the compaction workflow makes, with the repository's own `.tsm/compaction.yaml` retention, or `retentionDays` instead (0 after a key change, 6.4), pushed by this device; `compacted` false when there was nothing to cut |

### 6.4 Editing and key material

The service owns every vault file and every write to GitHub on its device.
To edit, the app asks for `vaultKeys` and, per store, for `vaultFile`: the
copy the service holds, as the store keeps it (`bytes`, base64), with its
`location` and its `revision`. It opens the vaults in its own memory and
hands each saved file back with `save` (`bytes` the whole file,
`baseRevision` the `revision` it edited). Because the app edits the
service's own copy, it needs no access to the store itself (no GitHub token,
no clone) and edits the same copy the service serves, from its offline copy
too. A file whose `vaultFileData` exceeds the answer limit (2.3) travels as
chunked members (2.7); an admin without the feature is refused it
(`unsupported`, reason `too_large`, `details.size` its byte count). A
`save` over the request limit is sent the same way. A store's `keys` object
carries what opens it, each member when the store has one: `password` (its
master
password), `keyFile` (the key file's bytes, base64) and `outerKey` (the
repository's outer key of a `.tsmx` file, base64). They travel only in
`vaultKeySet` over an authenticated admin connection; `location` is where
the store's file is (its locator).

**A vault this machine does not serve**: the primary lists every
further vault with its keys, and the machine serves those its device
settings name. The others are edited through the same path: `vaultKeySet`
names them in `unserved` (store and location, no keys); `vaultKeys` naming
one answers its keys from the primary with `served` false; `vaultFile`
naming one makes the service read the file from its location, with the
listed keys and the repository's GitHub token as for a served store, and
hold the copy for editing until the lock (`served` false in the answer).
`save` writes it as below, a `github:` one as a commit by this device. Such
a vault is never resolved, never served to clients and not refreshed on its
own; `status` does not list it. A vault the primary does not list is
`not_found`: the service has no keys for it.

The service takes a `save` when `bytes` open with the store's keys
(otherwise `malformed`, reason `bytes`):

- the file is still at `baseRevision`, or `save` names none: it is written
  as it is;
- the file has moved, and `baseRevision` is the copy the service holds: the
  app's copy is merged three-way into the file as it is now, the held copy
  as the base (part-stores), and the merge is written;
- any other `baseRevision`: `denied`, reason `stale_base`; the app reads the
  file again and edits that.

The `ok` of a save names the `revision` the file has now, and `merged:
true` when the app's copy was merged with what was there. An app whose file
was written as it sent it (no `merged`, no re-key) keeps the copy it holds
under that revision and reads nothing back: with large attachments the
read-back costs as much as the save. A merged or re-keyed file, and the
answer of a service that names no revision, are read again with
`vaultFile`.

A `github:` store is written as one commit on its branch, by this device
(`<device>@tsm.invalid`), through the vault unit: when the branch moved since
the copy the service holds, the new head is read and the app's copy merged
three-way with it, the held copy as the base, and the commit tried again; the
result goes into the offline cache when the device keeps one. A branch
rewritten without a compaction refuses the save (`denied`, reason
`history_rewritten`), and so does a branch
that moved during every attempt (reason `branch_moving`). After a refused save
on a rewritten branch the store reports the state (`statusReport.stores[]` and
`store_state` carry `rewritten: {head}`), the service holds the refused edit
and stops refreshing the store, and the manager app asks the user (on a
machine without it, `tsm resolve` answers, with the master password):
`history.resolve` with `take: remote` follows the rewritten branch (the edit is
dropped), with `take: merge` the held copy is merged over it and committed on
top. The state ends with the answer or the lock. A store served from
its offline copy, or whose remote cannot be reached or refuses the token
during the save, answers `offline` / `token_expired` with `stores` while the
device keeps an offline cache. Without one (the device setting
`offlineCache` off, the default; and the phone) the save waits in memory
instead, once the file opens with the store's keys: `ok` answers it with
`pending: true`, the store counts it in `notPushed`, `vaultFile` answers it
(its `revision` the one it was made on), and the next refresh that reaches
the remote merges it onto the branch as it is then (the copy it was made on
as the base) and writes it; the lock and a stop drop it
(`statusReport.keepsUnwritten` tells the app). The service's own writes of
the primary (grants, their last use) go the same way; one that cannot be
delivered stays in the held copy and is written by the next refresh.

**A re-keyed file** (part-key-rotation). The app rotates a vault's keys by
writing the new keys into the primary first (the vault's entry; the primary's
own in its metadata and the save's `keys`) and then saving the vault re-keyed:

- a further vault's `bytes` that do not open with the keys the service holds
  but do with the keys the primary lists for it now are taken as re-keyed;
- the primary's re-keyed file carries its new keys in `keys` (`password`,
  `keyFile` base64, `outerKey` the repository key, base64); the service
  holds them from then on and keeps the new key file and repository key in
  the device keychain (`tsm.key-file.<id>`, `tsm.repository-key.<id>`),
  where the next `unlock` takes them;
- a re-keyed file is written as it is and never merged: `baseRevision` must
  be the copy the service holds (or none), and a file that has moved since
  is refused (`denied`, reason `stale_base`; nothing changes, the app reads
  it again and re-keys that);
- until the re-keyed file arrives, a vault whose listed keys do not open it
  while the keys held still do stays served with the keys held (a refresh
  does not take it to `needs_unlock`), and so does the copy of a vault not
  served, as long as its file has not moved. A failed re-keyed save can
  therefore be made again.

After a key change of a `github:` vault the app cuts the repository's
history with `compact` `retentionDays: 0`, so no commit keeps a file under
the old keys.

**A moved store** (`vault.move`, the outer encryption added or removed). The
outer layer is chosen by the file name, so adding it moves `v.kdbx` to
`v.kdbx.tsmx` and removing it moves it back; `location` must be the store's
locator with the suffix added or removed and nothing else. `bytes` is the
file as `location` keeps it and must open with `keys` (`outerKey` exactly
when `location` is a `.tsmx` file). The file at the old locator must still
be the copy the service holds (`stale_base` otherwise) and nothing may be at
the new one (`target_exists`). A `file:` store is written at the new path
and then the old file removed; a `github:` store moves in one commit that
adds the new file and removes the old one, put on the branch without force
(`branch_moving` when the branch moved meanwhile). A refused or failed move
leaves the old file in place. Then:

- a further vault's entry in the primary takes the new locator and keys,
  and the primary is written;
- the primary itself takes the new keys; the bootstrap file's `primary:`
  names the new locator, and the device keychain keeps its key file and,
  for a `.tsmx` primary, its repository key under the new locator's handles
  (the key file's handle names the vault's path). Other devices name the
  primary in their own bootstrap files and are told by hand or by pairing.

The store is served from the new place, and the app cuts the repository's
history (`compact` `retentionDays: 0`), so no commit keeps the file without
the outer layer.

The store is then reopened from what was written and `store_changed` names
the new revision. A store that is not open answers `not_found`,
`needs_unlock` or `unavailable` as a `get` would.

**A new store** (`vault.create`). The app makes the new vault: an empty
KDBX 4.1 file keyed through Argon2id, its metadata entry `.tom-secrets`
naming the store, its kind (`personal`, `system`, `shared`,
`development` with the checks it relaxes, 7.3) and, for a
system vault, the binding it serves in (`env=prod`), and its entries if it
brings any. `bytes` is the file as `location` keeps it and must open with
`keys` (`outerKey` exactly when `location` is a `.tsmx` file). `store` is a
store name the primary does not name yet, `location` a vault locator that is
neither the primary's nor a listed vault's. The service writes the file
first, and nothing may be there yet (`target_exists`): a `file:` vault at
its path (its folder made when missing), a `github:` vault in one commit on
the branch, by this device. Only then does it list the vault in the primary
with `keys`, `githubToken` (the token of a `github:` vault outside the
primary's repository, which the keychain does not hold) and `keysDue` (the
entry's Expires, when its key file and repository key are due for rotation),
and writes the primary; a primary that cannot be reached keeps the entry in
its held copy until the next refresh writes it. A refused or failed write
lists nothing. The new vault is served from then on, unless this machine's
device settings name the stores it serves and not this one; then it is a
vault not served here, editable through `vaultKeys` and `vaultFile`.
`store_changed` names the primary and the new store.

**[D] A vault on a tsm server** (`tsm:https://<host>/<client>/<realm>/<path>`,
6.16; `tsm:tunnel+https://<relay>/<server>/…` through the server's tunnel,
6.22). The service reads and writes it through the store API (6.17) as it
does a `github:` vault: the head's write record must state the version the
file holds (a mismatch is a forged head, `denied` `split_view`), a write is
a fast-forward over the head held, a head another device moved is fetched
and merged three-way first (a remote older than the base is a rollback,
6.8), and the vault is held in memory only unless the offline cache is on.
The refresh asks `store.head` and fetches a blob only when the head moved
(`If-None-Match` with the blob held). Its entry in the primary keeps, beside
its keys:

- `tsm.server-identity`: the server's identity key (base64), the pin. Every
  session first compares the key the server presents with it: another key
  is `denied`, reason `service_key_changed`, and nothing is sent. The device
  that created the vault pinned it from the key whose words the user
  compared; pairing carries it with the primary to every device.
- `tsm.realm-device` and `tsm.realm-key` (base64 of its two 32-byte seeds,
  Ed25519 then ML-DSA-65): the realm key, an approver key listed in the
  vault's device list, which every device of the user authenticates with.
  A server-mode host's key file (6.10) names the vault with the server's
  identity key and no realm key: its approver lists the host by its slot
  key in the vault's device list before it writes the file, and the host
  reads the vault through a slot key's session (6.11, 6.17 step 2) and
  writes nothing there.

`vault.create` of a `tsm:` vault names `serverIdentity`. The service, as
this device (its approver key an admin of the server's client), opens a
session in the realm, making the realm (`store.realm.create`, `local`)
when it is not there, writes the vault (`target_exists` when one is
there), and sets its device list to the realm key and this device, both
approvers with write access; the realm key is the one the primary keeps
for another vault of that realm, else a new one. A device that is no admin
of the client is refused (`token_expired`: the server did not list it):
its approver key (`pair.identity`) goes to the server's owner first.

**[D] A vault moved to another backend** (`vault.relocate`,
`vault.dropCopy`). A further vault moves between `file:`, `github:` and
`tsm:` in either direction, as the outer-encryption move does: the file as
the service holds it, unchanged (its keys and outer encryption), is written
at the new place first (`target_exists` when one is there), then the
primary's entry names the new place (a `github:` target's token; a `tsm:`
target's `serverIdentity` and realm key) and the primary is written, then
the old copy is removed, unless `keepSource` (the default) keeps it until
the user confirms with `vault.dropCopy`, which deletes only such a copy.
A failed write lists nothing and leaves the old copy. The store must be
current; the primary is not moved this way.

**A removed vault and adding it again** (`vault.remove`, `vault.add`,
`vault.candidates`). `vault.remove` takes a further vault off the primary's
list; the primary itself is never removed (`malformed`, reason `store`).
With `deleteFile` the vault's file, and a shared vault's recipients file
beside it, is deleted first (a `github:` vault in one commit); a file that
cannot be deleted answers `offline` / `token_expired` and nothing changes.
With `cutHistory` (only with `deleteFile`) the repository's history is then
cut to its current state, as `compact` with a retention of 0 does, so no
commit keeps the file; the other vaults of that repository keep only their
current state too. A cut that fails is named in `historyError`, and the
vault is removed all the same. With `keepKeys` the vault's entry moves to
the primary's `.tom-secrets/removed-vaults`, else it is deleted. The
primary is written, `store_changed` names it, and the vault is not served.

`vault.candidates` lists what could be listed again: the vaults removed with
their keys kept (`keysKept` true), then the vault files (`*.kdbx`,
`*.kdbx.tsmx`) in the repositories and folders of the listed vaults that no
listed vault is at (`keysKept` false), each with a suggested `name`;
`unreachable` names the repositories GitHub did not answer for.
`vault.add` lists the file at `location` as the further vault `store`, under
the rules of `vault.create` for `store`, `location` and `githubToken`: the
file must be there (`not_found`, reason `file`) and open with `keys`, or
with the keys kept when a vault was removed from that location (`denied`,
reason `bad_password`; `malformed`, reason `keys`, when none are given or
kept). The kept keys are then dropped, the primary is written, and
`store_changed` names the primary and the vault, which is served.

**[C] A shared vault's recipients file** (part-sharing). A shared vault is
opened by a key file alone, and, when outer encrypted, its repository key;
both are kept in `<vault>.keys.age` beside the vault file (`team.kdbx` and
`team.kdbx.tsmx` → `team.keys.age`), an `age` v1 file encrypted to every
member's hybrid recipient (`age1pq1…`, X25519 + ML-KEM-768). Its plaintext
is UTF-8 JSON, so any member can write it again:

```text
{"format": "tsm-shared-vault-keys/1", "vault": <store>,
 "keyFile": <base64>, "repositoryKey"?: <base64>,
 "members": [{"name", "recipient"}]}
```

The service never opens it: the app reads it (`vault.recipients`), decrypts
it with the user's member key, and lists the vault in the primary with those
keys like any further vault; a member's app that finds a listed shared vault
no longer opening reads the file again and lists the new keys. Writing:

- **created:** `vault.create` with `recipients`, written after the vault
  is listed (a second commit for a `github:` vault);
- **a member added:** `vault.recipients.set` writes the file alone over the
  revision read (`stale_base` when another member changed it meanwhile,
  who reads it again);
- **a member removed:** the app lists new keys for the vault in the primary,
  then `save`s the vault re-keyed with `recipients`: the re-keyed file and
  the recipients file in one commit on the branch, without force, refused
  (`stale_base`) when the branch moved since the copy re-keyed (a member
  who re-keyed at the same time; the app re-keys again on top). A `file:`
  vault writes the file, then the recipients file.

**[C] The guided rotation of the own vaults** (part-key-rotation).
The app rotates a vault's key file or repository key in three
steps, each a write of the primary, with the rotation record in
`.tom-secrets/rotations` (the lock, its migration period, who is pending):

- **prepare:** the new keys are written beside the old ones, in the
  vault's entry of the primary (`tsm.next-outer-key`, the attachment
  `next-keyfile`) or, for the primary's own keys, in the entry `primary`
  of `.tom-secrets/next-keys`. Nothing is re-encrypted. Every service takes
  them at its unlock and at each load of the primary: the primary's own
  next keys go into its keychain beside its keys (`<handle>.next`), and the
  ids of the keys it now holds (a key file's hash, a repository key's id,
  as pairing records them) into its device record in
  `.tom-secrets/devices`; it leaves the record's `pending`. The app lists
  the devices whose record lacks the new key id;
- **switch:** the vault is re-keyed under the new keys (a further vault's
  entry naming them first, the primary's own with `save`'s `keys`). A
  repository key rotated alone is written with two slots, the new key's
  first (`keys.previousOuterKey`, the entry's `tsm.previous-outer-key`, the
  `next-keys` entry's): a device holding only the old key still reads the
  file, its store reported with `keyChanged`, and its `save` is refused
  (`needs_unlock`, reason `key_changed`) as long as the file's first slot
  is for a key it does not hold; a device holding both writes both slots.
  A service whose primary no longer opens with its keys opens it with the
  next keys it took (at the refresh and at the unlock) and keeps them as
  its keys; a repository key rotated alone is taken up as soon as the file
  has a slot for the next one. A key file or master password change leaves
  a device without the new key on its copy under the old one, read-only;
- **finish:** after the migration period or at once ("finish now"): the
  old key leaves the entry (or the `next-keys` entry goes), the file is
  written again with the new key's slot only, and the GitHub history is
  compacted. A device that never took the new key is listed; it opens no
  later version. Before the switch a rotation can be cancelled: the next
  keys and the record go.

**[C] The inbox folders** (part-sharing). A shared vault may carry, in its
folder, `inbox/<member>/` folders, `<member>` a member key's fingerprint:
the mailbox of single-entry exports. A package is an `age` file (to the
member's key or under a passphrase) named `<date>-<random>.age`, the date
the day it was put in (UTC, `YYYY-MM-DD`), the random part 16 hex digits.
A package is a signed share (9.4). The service handles the files as
bytes and never opens them: the app
encrypts a package and puts it into the recipients' folders (`inbox.put`),
lists the folders at its sync (`inbox.list`), reads its own packages
(`inbox.read`), and deletes what the user imported or declined, together
with every package of any folder more than 30 days old (`inbox.delete`).
The folder names show who receives packages and when, never what.

**[C] The relay folder** (part-relay: GitHub as the relay). A pairing the
app gives can also wait on a GitHub repository, for a new machine that
reaches the repository already but not this machine over the LAN or the
VPN. Its files live at the repository's root under `relay/pair/<nameplate>/`
(`<nameplate>` the pairing code's number): `offer` (a small JSON with the
time it was opened), the frames of each side numbered in order (`h-0001`,
… for the giving side, `j-0001`, … for the receiving side) and an end
marker per side (`h-end`, `j-end`). The app runs the pairing itself and
reaches the files through the `relay.*` requests of any `github:` store in
that repository; the receiving machine reaches them directly with its own
token. The service only stores and lists the bytes (the frames are the
pairing's own, which reveal nothing about the code and seal the bundle
under the hybrid session key), and it answers `relay.revision` from the
repository's branch snapshot, revalidated by a conditional request, so a
pairing's polls every 2 seconds cost no rate limit while nothing moves.
Each file is one commit; the side that ends second deletes the folder, and
folders older than an hour are deleted by the next pairing opened there.

**[C] A key changed on another device** (part-key-rotation, the migration
period). When the current file of a further vault no longer opens with the
keys this device holds (another device or member re-keyed it), the service
keeps serving the copy it holds, or, after a new unlock, the offline copy
that the held keys still open: read-only, `state` `needs_unlock`, `source`
`cache`, `keyChanged` true. Clients still read it (`get` answers from it);
a `save` is refused (`needs_unlock`, reason `key_changed`), so nothing is
ever written under the old key. Once the primary lists the new keys (the app
takes them up from a shared vault's recipients file, or by pairing), the next
refresh opens the current file and the store is current and writable again.

**[B] The key bundle.** The OS unlock hands key material to the service only
sealed. The bundle is the vault's composite key (the 32 bytes KDBX derives
its key from: SHA-256 of the password's and the key file's hashes) and, for a
vault with the outer encryption, its repository key, never the password
text; its plaintext is the UTF-8 JSON object

```text
{"v": 1, "compositeKey": <base64, 32 bytes>,
 "outerKey"?: <the repository key as kept>}
```

The composite key opens the vault with or without a key file and stays valid
across saves; a re-keyed vault no longer opens with it. The service holds it
in place of the password, and hands it to the app's editing path as
`keys.compositeKey`.

- bundle key = HKDF-SHA256(ikm = adminKey, salt = serviceNonce || adminNonce,
  info = `tsm-bundle-v1`, 32 bytes), new for every admin connection;
- `bundle.ciphertext` is AES-256-GCM of the bundle under that key with the
  12-byte random `bundle.nonce`, the tag appended, and as associated data the
  vault id's UTF-8 bytes followed by `serviceStart` as 8 bytes big-endian;
- a bundle that does not open is refused like a wrong password (`denied`,
  reason `bad_bundle`) and counts as a failed authentication;
- vectors: `vectors/bundles.json` (the bundle key, the associated data, two
  sealed bundles, and four that must be refused: another vault, another
  service start, another connection, a changed tag).

**The quick unlock.** After an unlock with the master password (or the
saved bundle of "Remember the master password", which counts as one) the
manager app may ask the service to keep the primary's keys sealed in its
memory, so a PIN or the platform's biometric undoes a later idle or screen
lock (part-app, Unlocking). `tsm` cannot: every quick-unlock message from an
admin that is not the manager app is `denied`, reason `wrong_executable`.

- **The slots.** The keys the primary is open with (password or composite
  key, key file, repository keys) are sealed with AES-256-GCM: under a key
  from Argon2id (64 MiB, 2 passes, 1 lane) over the PIN with a 32-byte
  random secret as the salt (`quickUnlock.set`), and under a key from
  HKDF-SHA256 over a 32-byte random token with the same secret as the salt
  and `tsm-quick-token-v1` as the info (`quickUnlock.token`, answered
  sealed). The secret is made at the service's start and exists only in
  its memory; nothing is written: the device settings keep only the switch
  `quickUnlockPin`.
- **The sealed fields.** The PIN and the token cross the admin connection
  sealed like a bundle (above), under the connection's bundle key, with
  the associated data `tsm-field:<op>.<field>` (UTF-8) followed by
  `serviceStart` as 8 bytes big-endian: `unlock.pin`, `unlock.quick`,
  `quickUnlock.set.pin` and `quickUnlock.token.token` (the token in the
  answer `quickToken`, labelled by its request). A field that does not open
  is `denied`, reason `bad_bundle`, and counts as a failed authentication.
- **What ends it.** The fifth wrong PIN in a row (`pin_wiped`; a right one
  resets the count), `lock {completely}`, the end of the process, a primary
  re-keyed while the service ran (checked at each lock: the keys held are
  no longer the keys sealed) and the age limit, 7 days after the last
  unlock with the master password (`quick_expired`); each wipes both slots.
  A plain `lock` and the idle and screen locks keep them.
- **The status.** `statusReport.quickUnlock` is `{pin, pinArmed, token,
  attemptsLeft, until?}`: `pin` the switch (readable while unlocked),
  `pinArmed` / `token` whether a PIN / the token opens the keys now,
  `until` when the age limit ends them. After a restart `pin` is true once
  unlocked and `pinArmed` false: the app asks for the PIN once more.

### 6.5 Events

After `subscribe` the service pushes events on that connection (no `id`):

| Event | Members | When |
| --- | --- | --- |
| `unlock_needed` | `identity?`, `realm?` | a client waits for an unlock; **[D]** `realm` names the realm it waits for (6.15) |
| `approval_needed` | `approvalId, host, identity, refs[], resolved[{store, path, kind}], hostHint?, approvalCode?, wantClientToken?, ssh?, confirmOnly?, pick?, url?, browser?, passkey?, passkeyCreate?, generate?, development?, profile, purpose?, fingerprint?` | a request needs an approval (7.2); **[D]** `purpose` the purpose the request named (5.2), shown with it; `fingerprint` `{context, compare?}` for a fingerprint request, which answers no value (5.12); `development` the checks relaxed for a request of development secrets only (7.3); `profile` the asking device's security profile (6.12); `wantClientToken` when the client asked for a client token (7.4); **[B]** `ssh` and `confirmOnly` for an ssh-agent signature (7.6); `pick` and `url` for a helper's pick prompt (5.5); `browser` and `url` for a browser prompt (5.5); **[C]** `passkey` for a browser prompt of passkeys, `passkeyCreate` `{rpId, userName, url, vaults, home?}` (with `confirmOnly`, no entries) for a new passkey (5.8); **[D]** `generate` `{ref, store, path, kind, purpose, replace, dimensions?}` (with `confirmOnly`, `refs` and `resolved` naming the entry to be made) for a generated entry (5.10) |
| `approval_closed` | `approvalId, outcome` (`approved`, `denied`, `timeout`, `abandoned`, `no_approver`, `unreachable`: a paired host's prompt whose link ended, 7.2) | a prompt was answered or ended elsewhere |
| `locked`, `unlocked` | — | the service locked or unlocked |
| `store_changed` | `store, revision?` | a store was reopened with new content |
| `store_state` | `store, state, source, fetchedAt?, notPushed, rewritten?{head}, keyChanged?, rollback?{known, found}` | a store's state or source changed (at a refresh, a `reload`, an unlock of the store), or its branch was found rewritten without a compaction (`rewritten`, 6.4) or the rewrite answered; **[C]** `keyChanged` as in `statusReport` |
| `key_expiry` | `key, expiresAt, daysLeft` | a key the product rotates or keeps expires soon (the GitHub tokens, the vaults' key files and repository keys, the approver and approval-link key pairs, **[C]** the certificates and PGP keys of the vaults; the keys of `statusReport.expiring`): sent when it reaches a reminder step (the first day of its warning period, 7 days and 1 day before, and once a day once expired); an admin that subscribes gets the reminders due at that moment |
| `security_profile` | `device, profile` | a device's security profile changed (6.12): this device's (set here or read anew from its record or key file), or another device's as this device sees it in the primary or sets it |
| **[C]** `host_state` | `host` | a host this device approves for sent a new key file or store state over the approval link (9.7); `hosts.state` reads it |
| **[C]** `audit_alert` | `host, kind, message?` | the audit of a host this device approves for is behind, broken or unsigned (7.7, `kind` `lag`, `broken`, `unsigned`), told once per kind; `kind` null when it cleared |
| `rate_limited` | `identity, until` | an identity is held back |
| **[B]** `proposal` | `url?, fileKey?, title?, userName?, password, toModify?` | a login the browser host or a helper proposed (`url` with `userName`); **[D]** a file's password (`fileKey` with `title`, 5.5) |
| **[C]** `devicechange_needed` | `approvalId, host, change{id, action, device, outerKey?, preparedBy, created}` | a paired host asks this device to approve a device change (9.4, 9.7); the id qualified as `<host>/<id>` |
| **[C]** `devicechange_closed` | `approvalId, host, outcome` (`approved`, `refused`, `cancelled`) | such a change was answered or ended |
| **[C]** `device_change` | `changeId, action, device, state` (`pending`, `done`, `refused`, `failed`), `approvers?`, `approver?`, `rewritten?[]`, `reason?` | a device change this device prepared waits, was carried out (`approver`; `rewritten` the stores written again), refused or failed |
| **[C]** `device_compromised` | `device, report, markdown` | a compromise declared here (6.13) was carried out once its revocation was approved: the whole report |
| **[B]** `github_sign_in` | `outcome, login?` | a device flow ended (`signed_in` with the user's `login`, `denied`, `expired`, `device_flow_disabled`, `bad_client_id`, `failed`), or the device signed out (`signed_out`) |

### 6.6 The outer file

A vault in a repository may be stored as `<vault>.kdbx.tsmx`: its KDBX
bytes encrypted once under a fresh random 32-byte file key, the file key
wrapped in key slots. Integers are big-endian; the cipher is XChaCha20-
Poly1305 (id 2, 24-byte nonces, the default) or AES-256-GCM (id 1, 12-byte
nonces), for the slots and the content alike, and a rewrite keeps it.

| Bytes | Format 1 | **[C]** Format 2 |
| --- | --- | --- |
| 4 | magic `TSMX` | magic `TSMX` |
| 1 | version 1 | version 2 |
| 1 | cipher id | cipher id |
| 1 | slot count (1–255) | slot count (1–255, the recovery slot among them) |
| 1,216 | — | the recovery public key |
| per slot | key id (8), nonce, wrapped file key (32), tag (16) | key id (8), KEM ciphertext (1,120), nonce, wrapped file key (32), tag (16) |
| then | the content's nonce, the ciphertext, its 16-byte tag | the same |

- **Format 1**: one slot per repository key (32 bytes every device holds);
  the key id is the first 8 bytes of SHA-256 over the key, the slot's key is
  the repository key itself.
- **[C] Format 2** (per-device slots): one slot per device that is not
  revoked and one for the vault's recovery key. Each is an MLKEM768-X25519
  key pair (a 32-byte secret, a 1,216-byte public key): a device's secret
  is in its keychain (`tsm.slot-key.<device>`) and its trust material, its
  public key in its device record; a recovery key's secret is only on the
  emergency sheet, its public key in the header. The key id is the first 8
  bytes of SHA-256 over the public key; the slot's key is the KEM's shared
  secret for its ciphertext. A writer needs only public keys: every device
  that opens the file writes it again with the same recovery key and a
  slot for each device of the moment (from the primary's device records,
  a revoked device left out only when its revocation is accepted, 9.4). A
  server in server mode (6.11) gets a slot only in the vaults its key file
  gives it: its device record lists them (`servedVaults`, the vault
  identities, `tsm.served-vaults`), and a write names its vault, so the
  server's slot is in that vault's file and in no other. The recovery
  secret given where a repository key is asked for opens it.
- Authenticated data: a slot's is the bytes before the first slot, its key
  id and the path; the content's the whole header and the path. The path
  is the file's path in its repository as `lp` of its UTF-8 (9.1).

The outer key a vault's keys carry (`keys.outerKey`, the primary's entry)
is a text of comma-separated items: repository keys (base64, the newest
first) and **[C]** `rec:<recovery public key>`, which makes a write go to
format 2; `fmt:1` makes a write go to format 1 with the repository keys.
A reader opens both formats.

### 6.7 The in-app service

The manager app runs a service of its own by default (the **in-app
service**): the service executable from its distribution, started as its
child process. It opens no endpoint and no port, neither the admin nor the
client endpoint, the ssh-agent, the App Group socket nor an approval-link
listener. Its admin channel is its standard input and output, which only the
app that started it holds:

1. The app starts the service with its standard input, output and error as
   pipes, and writes the handover line with `inApp: true` (the bootstrap,
   the admin key, the starter's PID).
2. The service answers its status line on its standard output, as a
   detached start does (`{"status": "ready", "identity"}`, or
   `{"status": "error", code, message}` and its exit).
3. From the first byte after that line, the standard output carries the
   service's admin frames and the standard input the app's, exactly as on
   the admin endpoint (2, 6.1–6.5): challenge, `identify`, `auth` with the
   handover's admin key, then requests. The app checks that the identity
   the service presents is the one its status line named
   (`service_key_changed` otherwise) and the `mac2` of the admin key, so a
   process that is not the child the app started gets nothing. Nothing else
   writes to the standard output; the operational log goes to its file.
4. The service ends when its standard input ends: the app closed it, or the
   app ended. An app that stops it closes the channel and ends the process
   after a grace period.

The in-app service holds the lock `in-app.lock` of the runtime directory
(3.1) while it runs, and not `service.lock`: a standalone service of the
same user (a `tsm install` service, a `tsm start`) may run beside it and
serves the programs, alone, at the endpoints. Both are the same device:
they use one data directory, one identity key and one device record, and
write the files they share (the device settings, the logs, the offline
cache) under a lock, each reading the other's changes. The approval link to
the paired hosts is kept by the standalone service when one runs. A
Windows system install's service is another account's and so another
device (3.3).

`tsm` finds the in-app lock held and no endpoint, and says that the service
runs inside the manager app: its admin commands manage standalone services
only.

### 6.8 A vault's version

Every vault carries a **version**: the meta custom-data item `tsm.version`
of its KDBX file, a decimal number, 0 when absent. Every write raises it by
one (the service, the app, the phone; a write after a merge to one above
the higher of the two sides), so it lies inside the encrypted file: only a
holder of the vault's keys can raise it, and a writer of its repository
without them can put back an older file, never a higher version.

Each device keeps the highest version it has seen of each vault, by
locator: the service in its device settings container (group
`vault-versions`, `{locator: version}`), the phone in its preferences. A
pairing hands the giver's versions of the vaults it sends to the new device
(`vaultVersions` in the bundle, 9.8), so a new device takes no older file
either.

A file found below the version known is never taken as current:

- The store's state is **`rolled_back`** (`statusReport.stores[]`,
  `store_state`, with `rollback: {known, found}`). The copy the device holds
  is served read-only; a store opened first in that state (no newer copy
  held, e.g. after a restart) serves the older file, flagged. A `save`, and
  the service's own writes of the primary, are refused (`denied`, reason
  `rolled_back`) until the user answers `history.resolve` (in the manager
  app, or with `tsm resolve` and the master password): `take: remote`
  takes the older file (its version becomes the one known), `take: merge`
  writes the copy held back over it, unmerged.
- The GitHub cycle merges nothing older than its base: a three-way merge
  whose remote side is older than the base is refused.

**Compaction.** The trailer `Tsm-Compacted-From` is a commit message anyone
who writes the repository can write. A device follows a compaction as such
only when the trailer names the head it knew, or when the file under the
new root is not older than its base; otherwise the history counts as
rewritten (the user decides, 6.4). The version guards the content either
way: a compaction cannot bring an older file in.

**Grants and revocations.** A grant ends at its `expires` (7.3). Each device
keeps the ids of the revocations it has seen (its device settings
container, group `revocations`) and applies them whatever the vault holds,
so a vault put back to before a revocation does not revoke it again.

### 6.9 Remote admin

A standalone service can be administered by the manager app on another
machine (a headless server): **remote admin**. The service listens on the
device setting `remoteAdmin` (`address:port`; an IPv6 address in brackets)
and nowhere without it: every interface (`0.0.0.0`, `[::]`) only when the
setting names it. The in-app service (6.7) never listens. The listener runs
locked or unlocked: unlocking a server from the app is what it is for. The
firewall is the user's.

**What the service keeps.** Its admin link key (X25519 and ML-KEM-768),
the devices paired (name, public admin link key, `pairedAt`, `lastUsed`)
and the address are in `remote-admin.json` in the data directory,
encrypted and authenticated with XChaCha20-Poly1305 under a key derived
from the service's identity key (HKDF-SHA-256, label
`tsm-remote-admin-file-v1`). It opens before any unlock, behind the
identity key's boundary (6.1), and a program that writes the data
directory cannot add a device. `remoteAdmin` is also a device setting
(`settings.set` writes it, the file follows); a rotated identity key seals
the file again.

**One port.** A connection's first frame (4-byte length, then the bytes,
as the approval link's, 9.7) names what follows: `tsm-remote-pair-v1` the
code pairing, `tsm-remote-admin-v1` the admin link. Anything else is
refused.

**Pairing.** `remote.pair` (from `tsm remote pair`, or any admin) opens a
window of 5 minutes with a pairing code (9.8). The app device connects with
`tsm-remote-pair-v1` and runs pairing's SPAKE2 and ML-KEM-768 exchange
(9.8) with the purpose `remote-admin` in both `hello`s (a device pairing
and a remote-admin pairing refuse each other). Under the session key the
app sends `{op: "device", linkKey}`, its admin link key, and the service
answers `{op: "service", identityKey, linkKey}`: its identity key, which
the app pins (6.1), and its admin link key. The window takes one attempt: a
wrong code closes it, as does a pairing. The same pairing serves a
standalone service on the same machine over the loopback.

**The admin link.** The app connects with `tsm-remote-admin-v1` and runs
the approval link's Noise KK hybrid handshake (9.7) under the protocol name
`tsm-admin-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`: message 1
carries `{protocol: 1, device}`, message 2 `{protocol: 1, service}`. The
service tries each paired device's key; only a paired device completes it,
under the name it was paired with, and only the service the app paired with
answers it. The app's first transport frame is `ready`; the service sends
nothing before it. Each transport frame's plaintext starts with a type
byte: 0 admin bytes, 1 `rekey` (the sender's direction rekeys, as 9.7), 2
`ready`; admin bytes travel in pieces of at most 64 KiB.

Inside, the admin protocol runs unchanged (6.1 to 6.5): challenge,
`identify` (the app checks the identity key it pinned), `auth`, requests.
The session's admin key is `HKDF-SHA-256(handshake hash,
"tsm-admin-remote-key-v1")`, 32 bytes, which both sides derive: `auth`
proves it and the bundle key (6.4) comes from it, so sealed requests
(`unlock` with a bundle, `settings.set`'s password) work as on the
endpoint. A remote device administers as the manager app does: everything
a local admin may do. A `claim` is refused (`denied`, reason `remote`): the
device is proved by its pairing, and a claim would replace the local admin
key. The client endpoint stays local: no secret is served to a program over
the network. The master password crosses the network only inside the
link's encryption.

**Limits** per source address: 10 connections a minute and 60 an hour;
5 failed handshakes (no paired key, a broken frame, a failed pairing)
within 10 minutes block the address for an hour, doubling with each
further block up to a week. Refusals are logged, and audited while the
service is unlocked (outcome `remote:refused:<reason>`; also
`remote:paired`, `remote:admin`, `remote:revoked`, `remote:window`), never
with a key.

**Revocation.** `remote.revoke` forgets a device and ends its sessions;
`tsm remote revoke`, and the app's Forget, which revokes this device on the
service when it can still reach it.

### 6.10 A server's key file

A server can be given exactly what it serves in a file of its own, so it
need not hold the primary vault's keys: its **key file**
`hosts/<host>.tsmx` in its control location (6.14; beside the primary
vault for a server on layout L0), `<host>` the server's name
as its grants and device record name it (one path segment, as for
`waiting/<host>.tsmx`, 7.5). Its approvers write it; the server only
reads it.

**The file.** A format-2 outer file (6.6) whose recovery slot is the
server's own slot key and whose other slots are its approvers' slot keys,
the path `hosts/<host>.tsmx` bound in. Inside is one signed object
`tsm-hostkeys-v1` (9.4), signed by the approver that wrote it, whose
members are JSON texts:

- `host`, `version` (a decimal number), `writer` (the writing device),
  `written` (ISO 8601, UTC);
- `vaults`: per served vault `{name, version, locator, password?,
  keyFile?, outerKey?, githubToken?, githubTokenExpires?, expires?,
  nextPassword?, nextKeyFile?, nextOuterKey?, previousOuterKey?,
  serverIdentity?, mirror?}` (the keys as the primary's
  `.tom-secrets/vaults` keeps them, a key file in base64), or `{name,
  version, removed: true}` for a vault taken off the server; `version` is
  the file's version it was last written at. **[D]** A `tsm:` vault (6.16)
  carries its server's identity key and no realm key: before it writes the
  file, the approver lists the server in that vault's device list by its
  slot key (`{device: <host>, role: server, access: read, slotKey,
  slotKeyId}`, 6.17), signed as the client's admin, and the server reads
  the vault through its slot key's session (6.11). A vault whose list the
  approver cannot write keeps its realm key until a later write lists the
  server; a file written before keeps its realm keys until it is written
  again;
- `grants`: the server's grants, revocations and approval records as the
  signed objects of `tsm.grants/<host>` (9.4), each still checked on its
  own;
- `approvers`: per approver `{device, approverKey, slotKey}`, its public
  approver key and slot key (whose slots the file is sealed to);
- `config`: the shared configuration the server needs (`tsm.config`
  YAML), or the empty string;
- `server`: its control location, layout, read-only flag, relays, its own
  token and the audit acknowledgements (6.14), absent in a file written
  before;
- `moved`: only in a key file left at its old place, `{locator}` of the key
  file the server reads from now on (6.14).

**Limits.** At most 256 vaults, 4,096 signed objects, 64 approvers, 64 KiB
of configuration and 4 MiB of signed JSON; a writer refuses more
(`too_large`), and so does a reader.

**Reading.** A reader takes the file only when:

1. one of its slot secrets opens it (else `no_slot`; a file sealed for
   another host's path does not open either);
2. it names the reader's host (`wrong_host`);
3. an approver key the reader recorded itself signed it with both
   algorithms (`unsigned`): the server takes its approvers' keys from its
   pairing, never from the file's own list;
4. its `version` is not below the one the reader has seen for it
   (`rolled_back`, 6.8);
5. it reads and is within the limits (`malformed`, `too_large`).

**Writing.** Every write raises `version` by one, so a writer starts from
the newest file it has opened. Two approvers that wrote without seeing
each other are merged before the next write: per vault the entry or
removal of the higher version (a removal stays, so a merge does not bring
the vault back); the grants, revocations and approval records together, a
revoked grant left out and a grant written twice kept with its later
expiry; the approvers together; the configuration of the newer file. The
merged file takes the higher version, and its next write stands above
both.

**Who writes it.** The primary's device record of a server in server mode
says so (`serverMode`, `tsm.server-mode`). Its approvers (the devices that
recorded it as a host they approve for) write its key file in its control
location (6.14), sealed to the server's slot key from that record and to the
approvers' own, and every grant path writes the server's signed objects
into it instead of the primary's `tsm.grants/<host>`:

- `grants.add`, `grants.update`, `grants.revoke` and `grants.revokeMany`;
- an answer over the approval link (`approve` with a lasting decision and
  its `grant`, 9.7), still delivered over the link at once;
- `approvals.watch.answer` (its grants and its approval record, 7.5);
- `approval.issue` with a decision other than `once`: the request the
  server published with that code answered as the watch answers it
  (`approvalToken.written` says whether it was; a request not published
  is answered by the token alone);
- the server's own lasting answers and its renewals, which it sends over
  the approval link (`held`, `renew`, 9.7).

An approver opens the file with its slot key, taking it only when a
device of the primary's records other than the server signed it and it is
not older than the version that device saw; a file it cannot open refuses
the write (`denied`, reason `host_keys` with the refusal). `grants.list`
reads a server's grants from its file. `host.keys.get {host}` reports a
key file without a secret, and `host.keys.set {host, vaults}` (the
manager app only) gives the server exactly the named vaults of the
primary's list with their keys, and the shared configuration. The
approver then lists those vaults in the server's device record
(`servedVaults`) and writes again every per-device vault it holds whose
slot for the server is not what that list says (6.6): a vault given gets
the server's slot, a vault taken off loses it. It fits the files the same
way at its unlock and after a refresh that reopened a vault, so a file
written before (with a slot for every device) or by another device is
fitted too.

**Keeping it current.** Each approver compares the primary's vault list
(and its shared configuration) with what it last wrote into the servers'
files, at its unlock, after a save of the primary, after a refresh that
reopened it, after `token.set` and after the vault requests: a vault entry
that changed (new keys by hand, a guided rotation's next or switched keys,
a token kept in the list, a shared vault re-keyed, a new location) is
written into every server file that lists the vault, one the primary no
longer lists is taken off. It then records what the server holds: the
vaults' key ids in its device record, and the server leaves the `pending`
of each running rotation whose new key its file now holds or which it has
no part in (6.4). An approver that rotates its approver key
(`keys.rotate`) signs its grants and revocations in each server file
again and writes its key-change statement there, the file signed with
the new key; a server that cannot verify a file takes the key-change
statements in it whose old key it recorded (each signed by the old and
the new key, 9.4) and opens the file again. A revoked server's key file is
deleted with the revocation (`device.change`).

### 6.11 Server mode

A service whose `bootstrap.yaml` names its key file (`host_keys:
<locator of hosts/<host>.tsmx>`) in place of `primary:` runs in **server
mode**: it never fetches, opens or holds the primary vault.

**Unlocking.** `unlock {id}` takes no master password (one sent is
dropped unread):

1. The device settings container opens under a key derived from the
   service's identity key (HKDF-SHA-256, label `tsm-server-container-v1`),
   so it lies behind the identity key's boundary (6.1): the macOS keychain
   item that trusts the service alone, DPAPI or the TPM on Windows, the
   Linux system install's directory, or **[D]** on Linux a service running
   as root (a Kubernetes node service, 6.29), whose 0600 file only root
   reads. On the `production` profile (6.12), an identity key that only
   the user's account protects is refused once the profile is read:
   `unavailable`, reason `identity_store`, `fix` naming the install that
   protects it — a plain file (Linux without the system install: `sudo tsm
   install --system`) and Windows DPAPI in the user's scope (any program of
   the user unseals it: `tsm install --system --user <name>`, elevated). A
   development profile runs with the warning `identity_store` in
   `status.hardeningWarnings`. A macOS service that is ad-hoc signed runs,
   with the warning `identity_signature`: an update asks for its keychain
   item again, and a user who answers Allow hands the key to the asking
   program, until the team-signed service is installed.
2. The trust material and the slot key are the container's; the slot key
   is not copied into the keychain.
3. The key file is fetched and opened (6.10) with the slot key, against the
   approver keys recorded at pairing and the version seen before (kept in
   the container).
4. The vaults it lists are opened with their keys and served, resolved
   under its configuration; its grants, revocations and approval records
   are the allow list (7.3), each checked against the approvers' keys. A
   `tsm:` vault (6.16) listed with the server's identity key and no realm
   key is read through a session from the host's slot key (6.17 step 2,
   under its host name): read-only, so a save of it is refused (`denied`,
   reason `read_only`) before anything is sent; the refresh, the head log
   check (6.21) and a new session after `session` are as for a realm key's,
   and a host the vault's list no longer names loses it at its next
   request (`not_listed`). Its approvers take it off the list when the
   vault leaves its key file and when it is revoked or found compromised;
   a group's members are listed while active and taken off when removed
   (6.28). A key file written before that still names a `tsm:` vault's
   realm key is read with it until an approver writes the file again;
   `status.control` names such vaults (`realmKeyVaults`, the warning
   `realm_key`).

A bootstrap whose key file is not this host's `hosts/<host>.tsmx` is
refused (`unavailable`, reason `host_keys`). A key file that is missing,
cannot be fetched or is refused does not stop the unlock: the service is
unlocked and serves what it took last (nothing at first) until a refresh
takes one.

**Process hardening.** A server is the machine the secrets programs use
live on, so on the `production` profile (6.12; read from its key file at
the unlock) it requires two protections the service applies at start
(`statusReport.hardening`): core dumps off (`noCoreDumps`), and no other
process of the user able to attach (Linux: not dumpable, or a Yama
`ptrace_scope` of 2 or more; macOS: `PT_DENY_ATTACH`; Windows: the process
DACL). Without one, the unlock is answered `unavailable`, reason
`hardening`, its message naming the fix (`LimitCORE=0`,
`kernel.yama.ptrace_scope=2`, ...), and the service stops; a server its
approver makes production later serves nothing from then on. Two more are
warnings (`statusReport.hardeningWarnings`): its memory is locked
(`mlockall` of the current and future pages as they are touched; the Dart
heap moves objects, so no single page holds a key) only where the
memory-lock limit is unlimited (`LimitMEMLOCK=infinity`), since a finite
one would make a later allocation fail, else `memory_lock`; and swap not
known to be encrypted (Linux: neither zram nor on dm-crypt, a swap file by
its file system's device; Windows: `NtfsEncryptPagingFile`) is `swap`. On
the development profiles the first two are warnings too (`core_dumps`,
`attach`). At every unlock the server records the warnings' kinds in its
audit (`outcome` `hardening`, `refs`), which reaches its approvers (7.7):
`audit.hosts` names them (`hardening`) and the app's device list shows
them. An in-process service, which no binary hardened, is held to none of
it (decision 82).

**Refreshing.** The refresh fetches the key file first and takes a newer
one: vaults added are opened, re-keyed ones opened again with their new
keys, removed ones dropped, the grants read again. While a request waits
with an approval code, the key file is fetched every 20 seconds (7.5), and
the waiting requests go by the routes of 6.14: over the approval link, into
the approvers' relay mailboxes, or for a writable server into its control
location as `waiting/<host>.tsmx` (the folder above `hosts/`), sealed to the
slot keys the key file lists for the approvers recorded at pairing.

**Status.** `status` names `mode` (`primary` or `server`) and, in server
mode, `hostKeys {locator, state?, reason?, version?, writer?, fetchedAt?}`:
`state` `current`, `offline` (the remote cannot be reached, reason
`offline` or `token_expired`, and the key file held is served: taken
earlier, or from the offline cache, then read from the remote at
`fetchedAt`), `unavailable` (no key file held; reason `missing`,
`offline`, `token_expired`) or `refused` (the reason of 6.10's
refusal: `no_slot`, `unsigned`, `wrong_host`, `rolled_back`, `malformed`,
`too_large`), with the version taken; while locked only `locator`.

**Offline.** With the device setting `offlineCache` on (set by an approver
over the approval link, `link.settings.set`), the server keeps the key file
it took in the offline cache beside its vaults' copies, checked again in
full when it is read back. An unlock that cannot reach the remote takes the
cached key file and serves the vaults' cached copies read-only, as a
desktop serves its primary's; the next refresh that reaches the remote reads
the key file again. With the setting off (the default) such an unlock serves
nothing until the remote is reached.

**What it refuses.** Every admin request that needs the primary or the
master password answers `unavailable`, reason `server_mode`: editing
(`vaultKeys`, `vaultFile`, `save`, `vault.*`, `history.resolve`,
`compact`), pairing and device changes (`pair.*`, `device.change`),
rotation (`keys.rotate`, `token.set`), the grants written by an approver
(`grants.*`, `approval.issue`, `approvals.watch*`), the quick unlock and
the other unlocks, the shares and relays (`inbox.*`, `relay.*` but the
relay tokens), the GitHub App sign-in (`github.app.configure`,
`github.signIn`), `keys`, `keychain.take` and `link.settings.*`. A
`settings.set` from an admin other than the manager app is refused too:
there is no master password to prove (a paired desktop changes the
settings over the approval link, 6.3). A claim (6.2) is refused with the
same reason: `tsm start` starts the service and keeps its admin key. A
lasting answer given on the server itself is held in memory as a grant
signed by the server and sent to its approvers over the approval link
(`held`, 9.7) until the key file brings it; a grant it used that ends
within 30 days is sent for renewal (`renew`) at each last-use flush. The
service writes nothing of its own.

**Moving into server mode.** A server paired before server mode unlocks
the primary. It is moved in two steps:

1. An approver sends `host.serverMode {host, vaults}`: the device's record
   gets `serverMode` and `heldPrimary` (now), its signed grants,
   revocations and approval records are copied from the primary's
   `tsm.grants/<host>` into its key file, which is written with the vaults
   named, and then removed from the primary. Refused for a revoked device,
   one in server mode already, one without a slot key and a host this
   device does not approve for; nothing is changed then.
2. The server sends itself `server.switch`, with the master password from
   `tsm`. Its record must say `serverMode` and its key file must open with
   its slot key against the approvers it recorded; the bootstrap file must
   exist. It then writes its device settings container again under the
   derived key of step 1 of the unlock, into a new file that replaces it;
   writes `bootstrap.yaml` with `host_keys:` in place of `primary:` and
   without `device_key:`; deletes the container's old key (its keychain
   item, the key file beside the container, the primary's entry
   `@host:<host>/.tom-secrets/device`), the primary's key file and
   repository key and their next keys and the slot key's copy in the
   keychain; locks completely, answers and stops. Started again it unlocks
   in server mode.

A re-keyed save of the primary (6.4) clears every `heldPrimary` set
before it: the approver's app offers the rotation of the primary's keys
until then.

**What root or an administrator reads.** The grants are enforced by the
service; the keys protect the secrets. A rebuilt service run by another
program of the user gets nothing where the identity key lies behind a
boundary only the installed service passes; root or an administrator of
the machine reads every vault the server serves all the same.

- `status.identity.protection` names the identity key's protection,
  weakest first: `file` (a plain file), `user` (Windows DPAPI in the
  user's scope), `signature` (the macOS keychain item that trusts the
  service's code signature), `tpm` (sealed to the TPM by the Windows system
  install), `system` (the Linux or Windows system install's boundary, or a
  root service's file), `confidential` (a server on a confidential VM,
  its identity key at `system` or `tpm`, whose slot key an approver
  released only to its attested launch measurement: root inside the VM
  still reads its memory), `measured` (a Nitro enclave's identity key, out
  of the sealed state KMS released only to the measured image; `kept`
  `measured`). `user` and `file` are only the user's account.
- **The admin-breach warning.** Every server setup shows it before it goes
  on (`tsm pair --server`, `tsm server make`, `tsm server switch`, `tsm
  install --system`; the manager app's "This is a server", "Make it a
  server…", "Security profile…" and the vaults' "Change…"): anyone who
  gains root or administrator rights on the machine reads every secret in
  the vaults it serves, named; the primary vault, other servers' vaults and
  the approver keys stay safe; per-server vaults, short-lived derived
  credentials, the lag and unusual-use alerts, "This device was
  compromised" and rotation limit the damage; a measured key release
  reduces it where the platform offers one. For a server at `measured` it
  names the values its grants give the programs there, as they receive
  them, not the vaults whole: the vaults and their keys stay in the
  enclave, and are safe with the primary vault, other servers' vaults and
  the approver keys. For a server at `confidential` it names every vault
  it serves as read by root inside the VM, and says that the cloud's
  hypervisor and its operators and a copy of its disk get no key. It is
  stronger when
  the setup weakens it further: the identity key behind the user's account
  only, an ad-hoc signed macOS service, core dumps, attaching or unencrypted
  swap. It is acknowledged with a checkbox in the app, `--accept-admin-risk`
  or a typed `yes` in `tsm`, never by default.
- **The acknowledgement** is `{acknowledged, by, at, level, vaults[],
  warning?}`. An approver's (the app, `tsm server make`) goes into the
  server's device record (`adminRisk`) with `host.adminRisk` and into its
  audit (`admin_risk`). One given on the server machine (`tsm pair
  --server`, `tsm server switch`, `tsm server acknowledge-risk`) is kept in
  its data directory (`admin-risk.json`); the server reports it in
  `status.adminRisk` and audits it at every unlock (`admin_risk`), with its
  protection level (`identity`), and its approvers write both into its
  device record (`adminRisk`, `identityProtection`). Every desktop service
  writes its own `identityProtection` into its record at its unlock.
- **Raised again** when the served vaults grow beyond those it names or
  the protection drops below its `level` (an acknowledgement at `measured`
  once the keys are protected less): `status.adminRisk.needed` with
  `reason` `vaults` or `level` (`tsm status`, `tsm doctor`), and the app
  asks again before it gives a server more vaults.

**Measured key release (design).** Binding a server's keys to
measurements of its platform and its service, so that a replaced binary or
a changed boot gets no key, was analysed per form (security.md, Measured
key release). Root keeps every value a grant gives a program in every
form, since it controls who seems to ask (7.1); a release decides only
whether it also gets the keys.

- **The TPM alone (built):** a system install seals the identity key's
  secret to the machine's TPM (`kept` `tpm`, level `tpm`; Windows and
  Linux). It stops a copy of the key file used elsewhere; root on the
  machine unseals as the service does.
- **The TPM bound to boot and binary measurements (not built):** the boot
  PCRs hold on a running server; Linux IMA's PCR 10 is a log no seal can
  name, a PCR the service extends root extends too, and Windows' TPM
  cannot check Authenticode; it protects only on a locked-down boot, never
  against the running service's memory.
- **A confidential VM (recommended; built):** SEV-SNP or TDX, directly
  (`sev-snp`, `tdx`) or under Azure's paravisor (`azure-snp`,
  `azure-tdx`), a single server in server mode; an approver over the approval link checks the
  attestation report against the expected launch measurement and service
  version its approvers wrote into the key file, then sends the slot key
  sealed to the report's key. It stops the cloud's hypervisor and its
  operators and a copy of the VM's disk started elsewhere, not root inside
  the VM: the level `confidential`, between `system` and `measured`. When
  no approver answers, the tsm server of the server's realm may release
  it too, with the same check (below).
- **A confidential VM's evidence** is checked as its vendor defines it:
  - SEV-SNP: the attestation report (version 2 or later, 1,184 bytes)
    signed with ECDSA P-384 (`r` and `s` little-endian, 72 bytes each, over
    its first 0x2A0 bytes) by the VCEK of its chip, or the VLEK its cloud
    holds; the VCEK's or VLEK's certificate signed by the ASK or ASVK, that
    by the ARK, both with RSASSA-PSS (SHA-384, salt 48); the ARK pinned per
    product by its SHA-256 (Milan `69d063b4…540bcd`, Genoa
    `4c6598d1…3db2f1`, Turin `1f084161…dd3f6a`); a VCEK names the report's
    chip (`hwID`) and its reported TCB. A VCEK or chain the guest did not
    hand over (the
    certificate table of its extended report, configfs-tsm's `auxblob`) is
    fetched from AMD's key distribution service. A report whose policy
    allows debugging is refused;
  - TDX: a quote of version 4 or 5 with an ECDSA P-256 attestation key: the
    quote's header and TD report signed by the attestation key; the
    Quoting Enclave's report signed by the PCK key and binding the
    attestation key (its report data SHA-256(attestation key || QE
    authentication data), zero-padded); the PCK chain up to the Intel SGX
    Root CA (SHA-256 `44a0196b…b674d3`). A TD whose attributes allow
    debugging is refused;
- **The platform against its collateral**, after the evidence held,
  fetched by the approver and kept for an hour:
  - SEV-SNP: AMD's revocation list of the product (KDS
    `/vcek/v1/<product>/crl`, for a report the cloud's VLEK signed
    `/vlek/v1/<product>/crl`; signed by the ARK) must revoke neither the
    ASK (ASVK) nor the VCEK (VLEK) (`revoked`); the reported TCB must reach the minimum
    the expectation sets per component (`bl`, `tee`, `snp`, `ucode`, on
    Turin `fmc`; `tcb`);
  - TDX: Intel's PCS collateral: the PCK CA's revocation list
    (`/sgx/certification/v4/pckcrl?ca=<platform|processor>&encoding=der`,
    signed by the PCK certificate's CA) and the root CA's
    (`IntelSGXRootCA.der`, signed by the root) must revoke neither the PCK
    certificate, its CA nor the TCB signing key (`revoked`); the TCB info
    of the PCK certificate's FMSPC (`/tdx/certification/v4/tcb?fmspc=`)
    and the TD Quoting Enclave's identity
    (`/tdx/certification/v4/qe/identity`), each signed with ECDSA P-256
    over its member's JSON text by the TCB signing key of their issuer
    chain header up to the Intel SGX Root CA, current (`issueDate`,
    `nextUpdate`), give the status as Intel's quote verification computes
    it: the first TCB level the PCK certificate's SGX components and
    PCESVN and the TD report's TEE_TCB_SVN reach (from index 2 when the
    TDX module's major version is not 0), the TDX module's identity
    (`TDX_<major>`, its signer and attributes; its level by its SVN), and
    the QE's identity (its signer, product id, attributes and
    MISCSELECT; its level by its ISVSVN). The status is the worst of the
    three (`UpToDate`, `SWHardeningNeeded`, `ConfigurationNeeded`,
    `ConfigurationAndSWHardeningNeeded`, `OutOfDate`,
    `OutOfDateConfigurationNeeded`, `Revoked`): `Revoked` is refused
    (`revoked`), a status the expectation does not accept, a platform or
    module no level covers, a module or QE not Intel's are refused
    (`tcb`).
  - Collateral that could not be had or does not hold (not signed, not
    current, another platform's) is left unchecked and named; it refuses
    the release (`collateral`) only when the expectation requires
    collateral.
- **Under Azure's paravisor** (`azure-snp`, `azure-tdx`; Azure's
  DCasv5/ECasv5 and DCesv5/ECesv5 VMs) the guest reaches no hardware
  report. Its evidence is the vTPM's HCL report (NV index 0x01400001): a
  header (`HCLA`), the hardware report (SEV-SNP's attestation report, or
  TDX's TD report), and the runtime data, a JSON document naming the
  vTPM's attestation key (`keys`, `kid` `HCLAkPub`, RSA). With it,
  `release_needed`'s `azure` carries a vTPM quote (TPMS_ATTEST, PCRs 0 to
  23 of the SHA-256 bank) signed by that key (handle 0x81000003,
  RSASSA-PKCS1-v1_5 with SHA-256), the PCR values, and on TDX the quote
  Azure's instance metadata service made of the TD report
  (`/acc/tdquote`). The approver checks the hardware report as above (on
  SEV-SNP the HCL's own report with the certificates given, or AMD's; on
  TDX the quote, whose report data must be the TD report's), that its
  report data begins with the runtime data's hash (SHA-256, -384 or -512
  as the HCL names) followed by zeros (`binding`), that the quote is
  signed by the attestation key the runtime data names and covers the PCR
  values (`signature`), and the collateral as for the hardware.
- **The state** of a launch measurement: SEV-SNP `measurement:<96 hex>`;
  TDX `mrtd:<96 hex>` with any of `rtmr0` to `rtmr2` (RTMR3 is extended at
  run time); under Azure's paravisor the vTPM's PCRs, `pcr<n>:<64 hex>`
  (0 to 23), after the paravisor's `measurement` or `mrtd` or alone (the
  guest's own image is in the PCRs: what its boot measured). An expected
  state matches when every measurement it names is the report's.
- **The binding:** the guest's report data is SHA-512(lps(`tsm-cvm-release-v1`)
  || lps(the approval link session's handshake hash) || lps(its one-time
  hybrid `age` recipient) || lps(its service version)), lps a 4-byte
  big-endian length. Under Azure's paravisor the vTPM quote's qualifying
  data is SHA-256 of these 64 bytes. A report of another session, key or
  version does not match (`binding`).
- **The escrow and the expectation** are in the server's key file, its
  `server` section's member `confidential` `{platform, current?,
  currentVersion?, next?, nextVersion?, hostData?, tcb?{minimum?,
  accepted?, required?}, slotSecret?, by, at}`,
  which only the server's and its approvers' slots open. An approver writes
  it with `host.confidential.set {host, platform?, release?, finish?,
  cancelNext?, hostData?, minimumTcb?, acceptedTcbStatuses?,
  requireCollateral?, escrow?, remove?, releaseServer?}` (the master
  password typed
  again from tsm): `platform` (`sev-snp`, `tdx`, `azure-snp`, `azure-tdx`)
  starts it; `release`, a
  confidential release statement (6.31, platform `sev-snp`, `tdx`,
  `azure-snp` or `azure-tdx`, its
  `hash` a state, its `version` the service version the image runs) of one
  of the host's release keys, gives the next image (the current one when
  there is none); `finish` and `cancelNext` as for an enclave; `hostData`
  (hex; empty: not checked) the host data its launcher sets (SEV-SNP
  `host_data`, TDX `mrconfigid`), which a release then requires;
  `minimumTcb` (SEV-SNP, component → least SPL; `{}` none),
  `acceptedTcbStatuses` (TDX; `[]` every status but `Revoked`; `Revoked`
  cannot be accepted) and `requireCollateral` set what its approvers
  accept of the platform (`tcb`); `escrow`
  asks the server over its approval link for its slot key
  (`confidential.escrow`, 9.7), which it hands over once its machine gives
  evidence of that platform; `remove` gives it back first
  (`confidential.restore`) and ends it; `releaseServer` `{address,
  client, realm, serverIdentity}` names a tsm server that may release it
  too (its words compared; `false` takes it off), and the approver writes
  the expectation with the escrowed slot key there (`confidential.set`)
  before it writes the key file, and removes it from a tsm server it
  replaces (`confidential.remove`). `host.confidential.get {host}` and
  both answer `confidential {confidential?}`, never the slot key, only
  `escrowed`. Refused: `malformed` (reason `confidential`: no single server
  in server mode, no platform named, another platform than set, a TCB
  component or status that is none),
  `denied` (reason `release_<reason>`, also `release_platform`),
  `unavailable` (reason `link`: the server not linked).
- **At rest:** once its key file escrows its slot key, the server keeps it
  in memory only (its trust material is written without it, `confidential`
  naming the platform). At each start, before it opens its key file, it
  listens on its approval link (its address, and the relay channels its
  pairings agreed on) and, per approver session, sends `release_needed`
  with evidence binding that session; `release_key` carries the slot key
  sealed to its one-time key, `release_refused` the reason. Without a
  release within its time (10 minutes) the start stops (`unavailable`,
  reason `confidential`, naming the last refusal). The approver audits
  each release (`confidential_release`, the state matched, the version, the
  chip, the TCB status, the collateral left unchecked) and refusal
  (`confidential_refused:<reason>`). `status.identity`
  names `protection` `confidential` and `confidential {platform,
  releasedBy, releasedAt}`.
- **Release by the tsm server:** a server whose expectation names a
  release server learns it from its key file and keeps it in its data
  directory (`confidential-server.json`: `address`, `client`, `realm`),
  so it is known before the key file opens. When no approver has released
  the slot key 30 seconds into its start, and
  every 30 seconds after, it asks that tsm server: a challenge, then a
  release request whose evidence binds, in place of an approval link's
  handshake hash, SHA-256(lps("tsm-cvm-server-release-v1") || lps(the tsm
  server's identity fingerprint) || lps(the challenge's nonce)). The tsm
  server runs the approvers' check (`tom_secrets_attestation`'s, with its
  `store.confidential` services and roots) against the expectation a client
  admin wrote into that realm, and answers the slot key sealed to the
  guest's one-time key. It keeps the escrow in its sealed secret store
  (`confidential/<client>`) and never answers it back. Every escrow written
  or removed (`confidential_set`, `confidential_removed`), release
  (`confidential_release`, the state, version, chip, address and collateral
  left unchecked) and refusal (`confidential_refused:<reason>`) goes into
  the realm's audit (6.17). The challenge and release paths are public
  (the evidence is the proof) and limited to 20 requests a minute per
  address; a challenge holds 2 minutes and is used once. The server's
  `status.identity.confidential.releasedBy` then names `tsm
  server` and the tsm server's address. The trade-off: whoever controls the tsm server (its owner,
  root on its host, its secret store's key) can release the slot key to a
  VM of the expected image, as an approver device can (security.md).

  | Request | Answer | What |
  | --- | --- | --- |
  | `confidential.challenge` (`POST /v1/confidential/challenge`) | `confidential.challenged {server, nonce, expires}` | a single-use nonce (base64url, 32 bytes) and the tsm server's identity fingerprint |
  | `confidential.release {client, realm, host, nonce, platform, evidence, certificates?, azure?, recipient, version}` (`POST /v1/confidential/release`) | `confidential.released {sealed, state}` | the evidence as in `release_needed`; `sealed` the slot key as an `age` file to `recipient`; refused `denied` with the reason of `release_refused`, or `challenge` (no open challenge) |
  | `confidential.set {client, realm, host, expectation}` | `confidential.done {realm, host, confidential}` | a client admin (6.18): the expectation with its escrowed slot key (32 bytes); the answer never holds the key, only `escrowed` |
  | `confidential.get {client, realm, host}` | `confidential.done {realm, host, confidential?}` | a client admin: what is expected |
  | `confidential.remove {client, realm, host}` | `confidential.done {realm, host, removed}` | a client admin: the escrow deleted |
  | `confidential.list {client}` | `confidential.listed {servers}` | a client admin: every escrow of the client's realms, `{realm, host, confidential}` |

- **A copy of the disk in another confidential VM** launched with the
  same image has the expected measurement: what tells them apart is the
  host data its launcher sets, which an expectation may require where the
  cloud lets the launcher set it.
- **An enclave (recommended; built):** AWS
  Nitro Enclaves; the keys and the vaults live in the enclave, KMS releases
  the key only to its attested image (PCR0 to PCR8), the parent reaches it
  over vsock, and every value served is recorded in the enclave's signed
  audit. Only this form gives the level `measured`; the admin-breach
  warning then names the values grants give, not the vaults.
- **An enclave's attestation document** is checked as KMS checks it:
  - a COSE_Sign1 (CBOR, algorithm ES384, `-35` in the protected header)
    over a map naming `module_id`, `digest` `SHA384`, `timestamp`
    (milliseconds), `pcrs`, `certificate`, `cabundle`, and optionally
    `public_key`, `user_data` and `nonce`;
  - `cabundle` starts with the AWS Nitro Enclaves root (G1, SHA-256
    fingerprint `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b`),
    each certificate down to `certificate` valid at the check's time and
    signed by the one before;
  - the signature, over `["Signature1", protected, h'', payload]`, holds
    under `certificate`'s key;
  - a release refuses a debug-mode enclave (PCR0 to PCR2 all zero), a
    document older than its window, another nonce, and any PCR the key
    policy names that differs.
- **The release** is KMS's `Decrypt` with a `Recipient` (the document,
  whose `public_key` is the enclave's RSA key): its answer
  `CiphertextForRecipient` is a CMS EnvelopedData, the content key wrapped
  with RSAES-OAEP (SHA-256) to that key, the content AES-256-CBC. The key
  policy allows it under `StringEqualsIgnoreCase` on
  `kms:RecipientAttestation:PCR<n>` (and `ImageSha384` for PCR0), lower-case
  hex.
- **The enclave's channel:** one connection between the enclave and its
  parent instance (vsock; a Unix socket as its stand-in) carrying framed
  streams. A frame is the stream id (u32, big-endian), the type (u8) and
  the payload's length (u32, at most 1 MiB), then the payload; the types
  are `open` (1, `{kind, header}`; the parent opens odd ids, the enclave
  even ones), `data` (2), `close` (3), `control` (4, one JSON message
  beside the bytes) and `refuse` (5, `{message}`); a frame that breaks
  these rules ends the channel. The kinds:
  - the enclave opens `start` (the parent answers the sealed state, the
    data directory it was sealed from, the KMS key's region and endpoint,
    its programs' paths), `aws-credentials` (the instance's credentials),
    `tcp` (`{host, port}`: the parent connects and answers
    `{connected: true}`, then the connection's bytes, TLS ending in the
    enclave) and `state` (`{store}`: the sealed state's bytes and
    `{end: true}`, answered `{written: n}`);
  - the parent opens `client` (`{identity}`: the client as it measured it,
    the protocol's identity object with `pid`; then the client protocol's
    bytes; before each request the enclave asks `{check: n}` and the
    parent answers `{checked: n, problem}` from the connection's binding,
    7.1), `inbound` (`{port}`: a connection for the enclave's own port)
    and `status` (answered with the enclave's status for its parent, below).
- **The enclave's status:** the enclave has no admin endpoint. Its parent
  listens on `enclave-status.sock` in its runtime directory (mode 0600,
  the user's alone; checked as a client checks the client endpoint, 3.3)
  and answers each connection with one JSON line `{parent {version, pid,
  started, connected, since?, expectedPcrs?}, enclave?, error?}`: `enclave`
  the answer of a `status` stream, `statusReport`'s `locked`, `host`,
  `lockMode`, `protocol`, `service`, `versions`, `mode`, `notReady`,
  `securityProfile`, `sealedState`, `hardeningWarnings`, `identity`,
  `hostKeys` without its `locator`, and `adminRisk` with `vaultCount` in
  place of the vaults' names; no store, control location, slot key or link.
  `error` is `no_enclave` while none is connected, else why the enclave
  did not answer. The parent relays it and could alter it: it is for the
  operator (`tsm status`, `tsm doctor`), and nothing is decided by it.
- **Updates:** a new service version's expected measurements come with its
  release statement (6.31), signed by the release key: an enclave release,
  platform `nitro`, whose `hash` is the image's PCR state
  (`pcr0:<96 hex> pcr1:<96 hex> pcr2:<96 hex> pcr8:<96 hex>`, the index
  ascending). The build writes the measurements beside the release
  (`enclave.pcrs.json`, `{version, arch, eif, eifSha256, pcrs {"0":
  <hex>, ...}}`).
- **The expected images:** a group's key file names what its approvers
  expect the enclave to be, one entry of its `pins` marked `enclave`
  (`{enclave {kmsKey, region, principal, current, currentVersion?, next?,
  nextVersion?}, by, at}`, the newest after a merge). An approver writes it
  with `group.enclave.set {group, kmsKey?, region?, principal?, release?,
  finish?, cancelNext?, remove?}` (answered `ok {version, enclave?}`; the
  master password typed again from tsm): `release`, an enclave release
  statement of one of the group's release keys (refused `denied` with
  reason `release_<reason>` as `group.release.publish`), gives the next
  image (the current one when there is none), `finish` makes the next one
  current, `cancelNext` drops it; `group.enclave.get {group}` answers
  `enclave {enclave?}`.
- **The key policy** releases the key to the expected images only: one
  statement per image, `Sid` `TomSecretsEnclaveRelease` (current) and
  `TomSecretsEnclaveReleaseNext` (during an update), each `Allow`
  `kms:Decrypt` for `principal` with every PCR as a
  `kms:RecipientAttestation:PCR<n>` condition (PCR0 also as
  `ImageSha384`); every other statement is kept, and one that lets the role
  decrypt without an attestation (for it, for `*`, or for its account's
  root, which hands the decision to IAM policies) is warned of. `tsm server
  enclave-policy` reads the policy (`GetKeyPolicy`), shows the change and
  writes it (`PutKeyPolicy`) with the approver's AWS identity once the user
  confirmed. An update: the next image added, the members replaced, then
  `finish` and the policy written again without the old image.
- **An unknown image** gets no key: KMS refuses the release, and the
  enclave stops naming the PCRs its attestation carries and, when its
  parent names them (`expectedPcrs` of the start), the PCRs expected. A
  running enclave reports both in `status.identity.enclave {pcrs, current?,
  currentVersion?, next?, nextVersion?, expected}` (`expected`: its PCRs
  are the current or the next image's).

### 6.12 Security profiles

Every device runs one security profile: `production` (the default, and
what a missing, unverified or unknown value means), `dev-server` or
`dev-workstation`. The profile decides which kinds of vault the device's
service serves and which checks may be relaxed for the secrets of
`development` vaults (7.1, 7.3):

| Profile | Vaults served | Relaxations allowed |
| --- | --- | --- |
| `production` | every kind | none |
| `dev-server` | `development` only | every one but `security.auditShipDevelopment` |
| `dev-workstation` | `development`, `personal`, `shared` | every one |

A relaxation reaches only a request whose secrets all lie in
`development` vaults; the relaxations in effect are those the vaults
relax (`tsm.development`), the profile allows and the device's settings do
not turn off. Each relaxation has a device setting `security.<feature>`
(`injectionVariables`, `folderPin`, `pins`, `tsmRunCommand`, `prompts`,
`folderDecision` for a development vault's checks; `serveDerivationSource`,
`quieterAlerts`, `ageReminders`, `auditShipDevelopment` for the features
that read the profile): a value can turn one off, and a value that would
relax what the profile does not allow is ignored and named in
`status.securityProfile.ignored`. The relaxed ones are on by default on a
profile that allows them, but for `auditShipDevelopment`, which needs
`false` written. The device setting `allowedInjectionVariables` (7.1)
reaches development secrets on a development profile only, like the
relaxation it narrows; on `production` it is named there too (decision
83).

**The statement.** A profile is the signed object `tsm-profile-v1`
(9.4) `{device, profile, approver, set}`, signed by the approver key of the
device `approver` that set it (`device.profile`). It is kept in the
device's record in the primary (`tsm.security-profile`) and, for a server
in server mode, in its key file's grants list (6.10), covered by the
file's signature and version; one statement per device, the later `set`
kept by a merge. **[D]** A server group's key file (6.28) holds one for
the group, its `device` the group's host `group:<group>`
(`group.profile`), beside a member's own; every member takes the group's
profile unless a statement of its own verifies. A device reads its own
profile from its record (in server mode from its key file: its own
statement, a group member's else the group's), at the unlock and after
every refresh that reopened the primary or took a key file, and checks the
signature against the approver's key in that approver's own record, not
revoked (in server mode against the approvers it recorded at pairing);
without one that verifies it is `production`.

**What a device does with it.** A vault of a kind the profile does not
serve stays open for the app's editing path but no client reaches it, at
once when the profile changes. An approver writing a server's key file
refuses a vault its profile may not serve (`denied`, reason `profile`;
a vault whose kind it cannot read is refused for a development profile),
and `device.profile` for a server takes those vaults off its key file in
the same write; **[D]** the same holds for a group's key file and the
group's profile (`group.vaults.set` refused, `group.profile` taking them
off). A server whose key file names one anyway refuses the whole
file and serves nothing (`hostKeys.state` `refused`, reason `profile`). A
`dev-server` refuses a `servedStores` naming a vault of another kind
(`denied`, reason `profile`).

**Setting it.** `device.profile {device, profile}` signs the statement
with this device's approver key, writes it into the record (and a
server's key file), audits it (outcome `security_profile`, the reference
`profile:<device>=<profile>`) and sends `security_profile`. A development
profile needs the master password sealed under the bundle key, typed again
whatever the connection proved; `production` needs none. Other devices
see the change at their next refresh of the primary and send
`security_profile` too.

### 6.13 A compromised device

`device.compromised {device}` is the answer to a device that was stolen,
broken into or otherwise lost to an attacker: a desktop, a phone or a
server. It needs the master password typed again, and where another
trusted device approves for this host (6.3, `device.change`) that device's
approval of the revocation too. Its steps:

1. **At once.** The device's approval-link keys leave this device's
   trust (its link closes and its waiting prompts end), and its published
   waiting requests (`waiting/<device>.tsmx`, 7.5) are removed. Then the
   revocation (9.4, as `device.change` `revoke`): its record revoked and
   marked compromised (`tsm.compromised`, the time), every one of its
   grants revoked in the same write of the primary (a server's live in its
   key file, which is deleted), and every format-2 vault written again
   without its slot, those of one GitHub repository in one commit. Every
   other device drops the device's approval-link keys once it reads the
   accepted revocation in the primary.
2. **The report** (`report`, `TomSecretsCompromiseReport`):
   - `served` (certain): the secrets the device's audit (7.7), as this
     device holds it as its approver, shows it handed out (outcomes
     `allowed`, `allowed:source`; not ssh-agent signatures), per reference
     with its entry, the count, the last time and the programs;
   - `derived`: the derived credentials (5.2) it handed out that are still
     within their lifetime;
   - `reachable` (worst case): every vault it held keys for: a server in
     server mode the vaults of its key file, any other device the primary
     and every vault the primary lists;
   - `incomplete`: why the served list may be incomplete (this device holds
     no audit of it, or its audit's alert: behind, broken, unsigned);
   - its GitHub access (`githubAuth`, `githubTokenExpires`, the
     repositories it reached), to revoke on GitHub as for a revoked device;
   - `profile`, `grantsRevoked`, `state` (`pending` while the approval
     waits, with `approvers`; else `done`).
3. **The rotation**, once revoked:
   - with `rotate`, a guided rotation (`tsm.rotations`) of every reachable
     vault, prepared in one write of the primary: a new key file each, a
     new repository key for an outer-encrypted vault under a shared key
     (one per repository and old key); a per-device vault lost the
     device's slot in step 1. A shared vault (re-keyed by its members) and
     a vault whose rotation runs already are named in `rotationsSkipped`.
     The rotations are finished as any guided rotation, "Finish now"
     included;
   - with `mark`, every served entry this device's vaults hold is tagged
     `rotate` and expires today (`marked`, else `markedSkipped`); the
     derivation sources among the served and derived are named in
     `sources`, to be rotated at their provider.

The service audits it (outcome `device_compromised`, the references the
device and the served secrets) and sends `device_compromised` with the
whole report; both carry it as Markdown too (`markdown`), which the app
and `tsm` save where the user chooses.

### 6.14 A server's control location, layouts and read-only servers

A server (a service in server mode, 6.11) needs no access to the primary
vault's repository. Its files go to a **control location** of its own, laid
out as its owner chooses, and it may run with a token that only reads.

The service implements the control location, the layouts, the move off
L0, `status.control`, `unavailable` reason `control`, read-only servers
with the routes `link`, `relay`, `control` and `no_route`, and
`server.auditAcks`, and the server's own token (`server.token`,
`host.token.set`).

**The control location** is a folder, `github:<owner>/<repository>[/<path>]`
or `file:<folder>`, that holds a server's control files:

- `hosts/<host>.tsmx`, its key file (6.10);
- `waiting/<host>.tsmx`, its waiting requests (7.5), for a writable server;
- `hosts/<host>.audit/`, its audit batches (7.7), for a writable server.

It is named in the server's device record (`control`, with `layout`) and in
its `bootstrap.yaml`: `host_keys:` takes the locator of the key file in any
control location. A control location is never in the primary vault's
repository (nor, for `file:`, its folder): `host.serverMode` and
`host.control.move` refuse it with `malformed`, reason `control`. The key file binds its own path as before (6.10), so a
file copied to another place or another host's name does not open. Several
servers may share one control location: each server's files stay sealed to
its own slot key and its approvers' slot keys, so a server reads no other
server's file. A server without a control location in its record keeps
its control files beside the primary (layout L0).

**The layouts.** Every layout is supported; the app and the guides offer
them in this order, the safest first:

| Layout | `layout` | Vaults | Control files |
| --- | --- | --- | --- |
| L1 | `per_server` | one repository per server | in that repository |
| L2 | `per_type` | one repository per server type (every instance of one application server) | the control files of all its instances in that repository (later the group key file of a server group) |
| L3 | `separate_control` | repositories per server or per type | one control repository shared by all servers, or one per type |
| L4 | `all_servers` | one repository for every server's vaults | in that repository, never the primary's |
| L0 | `beside_primary` | as listed | beside the primary vault |

L0 is read and written, so a server set up on it keeps working, but it
is not offered for a new server, and `tsm doctor` flags it
(`control_beside_primary`). A server leaves L0 in three steps: its approver
writes the key file at the new place first; it writes the old key file once
more with only `moved {locator}` (and the version raised), which a server
that reads it takes as a pointer: it checks the new file opens with its slot
key under the approvers it recorded, writes `bootstrap.yaml` with the new
`host_keys:` and reads from there, and records the new place in its audit
(`outcome` `control_followed`, the control location as its reference);
once the server reported the new place (`hostState.control` over the
approval link, 9.7) the approver deletes the
old files: the pointer and the waiting requests, and the audit batches
there once it took them. Until then its device record names the old key
file (`controlMovedFrom`) and its audit intake reads both places. The key
file at the new place is written one version above the pointer, so a server
that took the pointer takes it. The primary's history keeps the old files
until its next compaction.

**The approvers' tokens.** An approver reaches a control repository with
its own token, kept as a vault repository's is: in its keychain, else in
the primary vault, for a repository that holds no vault in
`.tom-secrets/control-repositories` (`token.set` with `control: true`, so
every approver writes the key files there). A device signed in with the
GitHub App (6.3) reaches it through the App and keeps no token for it.

**A control repository created.** The app creates a new control
repository on GitHub, private, with a first commit and GitHub Actions
switched off, in one of two ways:

- through the GitHub App sign-in (`github.repository.create`): only for an
  account the App is installed on with Administration: write
  (`github.repository.targets` names them, `canCreate`); the service uses
  the App's user token, adds the repository to an installation of
  selected repositories, and keeps no token. Where the installation lacks
  the permission, the app says how to give it (the App's settings, then
  the installation's page, `settingsUrl`); where the App is not installed,
  how to install it;
- with a pasted token with Administration and Contents write (the app
  creates it directly), kept as the approvers' token above.

**The key file's server section.** The key file (6.10) gains the member
`server` (a JSON text), written by its approvers:

- `readOnly` (`true` for a server paired or made a server from now on);
- `layout` and `control` (the locator of its control location);
- `relays`: per relay server `{relay, token}`, the `tsm:` relays whose
  mailboxes the server may put into and the instance token for each;
- `token`: the server's own GitHub token (`{token, expires?, readOnly}`),
  one fine-grained token per server machine that reaches its vault
  repositories and its control location; the vaults' entries in the key file
  carry no `githubToken` of their own then (an approver's token is never
  given to a server);
- `auditAcks`: per approver device `{device, seq}`, how far it holds the
  server's audit chain (an acknowledgement for a server that cannot be told
  over the approval link).

A file without `server` is read as a writable server on L0 with the vaults'
own tokens, as before.

**Read-only servers.** A server whose key file says `readOnly` writes
nothing to any repository. A key file written for the first time (a
server paired or made from now on) says so unless its approver writes
`readOnly: false` (`host.serverMode`, `host.keys.set`); a file written
before the section is read as writable. An approver changes it with
`host.keys.set {readOnly, relays}` (the app's Pairing screen, `tsm server
read-only <host> on|off`). A read-only server:

- a `save` (and every edit that writes a served vault) is refused:
  `denied`, reason `read_only`; the refresh only reads;
- its waiting requests and its audit take the routes below, never the
  control location;
- the answers come back as on a writable server: grants, revocations and
  approval records in its key file, which it reads (every 20 seconds while a request waits,
  7.5).

A writable server (`readOnly` false) writes its waiting requests and audit
batches into its control location, as before.

**The routes for what a server sends.** A waiting request (7.5) and the
audit (7.7) go by the first route that works, in this order:

1. **`link`**: the approval link to a connected approver (9.7), as the
   prompts and the audit go now, within seconds.
2. **`relay`**: the relay mailbox of each approver device, on each relay
   server the key file's `server.relays` names. The mailbox is named by the
   approver's slot key as an `age` recipient (6.6: the same hybrid X-Wing
   type as a member key), so the approver proves it with its slot secret as
   a member proves its member key (9.8), and the package is an `age` file to
   that recipient alone, put with the relay's instance token. Its plaintext
   is a `serverMail` (`common.json`): `{version: 1, host, kind, sent, ...}`
   with `kind`
   - `waiting`: `waiting`, the `tsm-waiting-v1` object of 7.5 (base64),
     signed with the server's approver key as before;
   - `withdrawn`: `approvalIds`, the requests answered or expired since
     (one package once a request ends);
   - `audit`: `entries` and `heads`, the batch of 7.7.

   An item is named `<date>-<random>.age` and kept 30 days; a waiting
   package at most one per request (the whole list, signed, when a new one
   waits), an audit batch at most one per five minutes (the entries after
   the last one acknowledged or sent, at most 1,000). The approver reads its mailboxes at each sync, while the
   approval watch is on and while it knows a waiting request, takes what it
   holds (a waiting list into `approvals.watch`, an audit batch into its
   audit intake) and deletes the item.
3. **`control`**: a writable server writes `waiting/<host>.tsmx` and
   `hosts/<host>.audit/…` into its control location (7.5, 7.7).
4. **`no_route`**: neither link nor relay, nothing written. The request
   waits with its approval code shown (an approval token typed on the
   server answers it, 7.5) and its route `no_route` in `approvals.list`; the
   audit stays on the server, every day file kept, until an approver takes
   it over the link or the mailbox.

An approver acknowledges the audit over the link (`auditHave`, 7.7), by
deleting a batch file, and for a read-only server in the key file
(`server.auditAcks`: once it took a batch from its mailbox it writes how
far it holds the chain), which the server reads and counts as
acknowledged. A request with no route is written into the server's audit
(`outcome` `no_route`, the approval id as its reference).

**Tokens.**

- A server's token reaches its vault repositories and its control location
  and nothing else; it never reaches the primary's repository.
- For a read-only server it may only read (Contents: read, Metadata: read).
- It is typed on an approving device and travels sealed in the key file
  (`server.token`), never typed on the server.
- The approvers keep their own tokens for a control repository in the
  primary, as for a vault repository: they write the key files, read the
  waiting requests and audit batches of writable servers and delete them.

An approver checks a server's token before it writes it (`host.token.set`,
6.3), as `token.set` checks a token, and refuses it with `malformed`, reason
`token`, `details.problem`:

- `token_reaches_primary`: it reads the primary's repository;
- `token_writes`: the server is read-only and a short-lived branch could be
  created with it (taken only with `allowWrite`, which turns the check into
  a warning in `status.control` and `tsm doctor`);
- `token_missing_repository`: a repository of the server's vaults or its
  control location is not reached, `details.repositories` naming them;
- `token_cannot_write`: the server is writable and the token cannot
  write (no branch could be created with it).

A token GitHub lists beyond these repositories (`/user/repos` lists a
fine-grained token's own) is named in the answer's `beyond`, a warning.
A server still beside the primary (L0) gets no token of its own (`malformed`,
reason `control`): its key file there would need the primary's repository.
A server's token is one fine-grained token per server machine
("Only select repositories"), named `tsm-<host>` on GitHub, so one machine
is revoked alone; the compromise report (6.13) and the key-expiry reminders
(`server_token`, key `server-token:<host>`) name it.

**Errors and state.**

- `denied` reason `read_only`: a save on a read-only server.
- `malformed` reason `token` with `details.problem` as above.
- `unavailable` reason `control`: the control location cannot be read (the
  server stays unlocked and serves what it took last, as for a missing key
  file, 6.11).
- `approvals.list` names each request's `route`: `link`, `relay`, `control`
  or `no_route`.
- `status.control {location, layout, readOnly, routes[], token?{repositories[],
  readOnly, expires?}, warnings?[]}` on a server (6.3): where its control
  files are, its layout, whether it is read-only, the routes it has now
  (`link` while an approver is connected, `relay` per relay server it
  reached last, `control` for a writable server) and its token's reach,
  never the token. `warnings` names `control_beside_primary`,
  `token_writes` (taken anyway) and `token_reaches_primary` (a token given
  before these checks).

`tsm doctor`, on an approver and on a server, flags a server on L0
(`control_beside_primary`), a server token that reaches the primary's
repository (`token_reaches_primary`), a read-only server whose token writes
(`token_writes`), and a control location shared with a writable server
(`control_shared_with_writable`, whose token can then delete the other
servers' files). It exits 1 with findings, 0 without; `--json` lists them.

### 6.15 Realms on a device **[D]**

Sections 6.15 to 6.33 are phase D. They are built (the tsm server
`tom_secrets_relay`, `tom_secrets_age`, `tom_secrets_core`, the service,
`tsm`, the client libraries, the desktop app and the phone), except the
parts a section marks as specified and not built. The design note
`design_store_and_realms.tom_secrets_manager.md` of the quest gives the
reasons behind them; the vectors and schemas of section 12 carry it all.

**A realm** is one primary vault with the vaults it lists, the master
password that opens it and everything kept per primary. A device holds one
or more realms, each from anywhere: a `github:` or `file:` primary
(a **direct-access realm**), or a realm of a client on a tsm server
(6.16, `tsm:` locators). A device may be in several realms of several
clients on several servers and in direct-access realms at the same time.

- **Local names.** Every realm on a device has a **local name**, a `name`
  of 4.1 of at most 64 bytes, unique on the device and chosen by its user
  (the app proposes the realm's own name and asks again where it is taken).
  References (4.8), `tsm`'s `--realm`, the app and every admin request name
  realms by their local name; a server's realm id is never shown in a
  reference.
- **The default realm.** One realm is the device's default, the one an
  unqualified reference and an admin request without `realm` mean. A
  device with one primary has the realm `default`, its default, with no
  realm uid (below): every file, grant and signature written before realms
  is this realm's, unchanged.
- **The realm uid.** Every realm made from now on has a uid: 16 random
  bytes, base32 without padding in lower case (26 characters), written when
  its primary is created into the primary's metadata (`tsm.realm`, a custom
  data item of the KDBX meta): by the First run, an invitation's new
  primary and `realm.create`. A merge never changes or drops it. A primary
  without `tsm.realm` is a **legacy realm**; it keeps no uid (a uid is
  never added later, as it would change the signed bytes of everything
  signed before). A device records its realm's uid once in its trust
  material: from the primary at its first unlock, or from the pairing
  (`giverKeys.realm`, 9.8) or enrollment bundle (`realmUid`, 6.27) that set
  it up; the recorded uid is authoritative from then on (a primary naming
  another is logged and changes nothing), so a server, which never opens
  the primary, binds its key file and grants to the same uid. Every device
  of a realm with a uid runs `tom_secrets_service` 0.104.0 or later.
- **Keys per realm.** In every realm the device has its own approver key
  (9.2), slot key (6.6) and approval-link key pair (9.7), made when it
  joins the realm and kept in its keychain under the realm: the default
  realm keeps the names without a realm part, with or without a uid; a further realm's
  handles are `tsm.realm.<uid>.<handle>` (`tsm.realm.<name>.<handle>` by
  its local name until its uid is known; every item kept under the name
  is moved to the uid's name as soon as the uid is known, so a rename
  keeps the keys). In a server realm (6.16) every device has an
  approver key, a phone too: the device list says what it may do. The
  service identity key (6.1) stays one per device.
- **Unlocking.** Each realm has its own master password and is unlocked on
  its own: `unlock {realm, password, ...}` (6.3). The lock modes, the idle
  timer and the quick unlock (6.4) hold for the device: a lock locks every
  realm, and the quick unlock opens the realms whose keys it sealed. A
  request for a value of a locked realm waits for that realm's unlock
  (`unlock_needed` names it), the others are served meanwhile.

**Everything per primary is per realm.** A realm's own:

- device records, grants, revocations and approval records (`tsm.grants/
  <host>`), held in its primary; a request is decided only by the grants of
  the realm its reference names, and a key reference (`tsm.key`) is looked
  up only in that realm's stores;
- approvals and approval codes: a prompt names the realm; an approval code
  (9.5) covers the request digest, which covers the canonical references,
  realm prefix included;
- approval links: one link per realm and pair of devices, under that
  realm's link keys; in a realm with a uid the handshake hashes
  `lps("tsm-realm:" + uid)` after the static keys (9.7, step 1; nothing for
  a legacy realm), so a link of one realm never completes in another;
- the shared configuration `tsm.config` (dimensions, defaults) of its
  primary;
- server key files (6.10, 6.14), waiting requests and their control
  locations, written by the approvers of the realm the server serves;
- audit shipping (7.7): an entry carries the realm of the request; each
  realm's entries form their own chain, shipped to that realm's approvers;
- security profiles (6.12): a device has one profile per realm, set by
  that realm's approvers;
- the device settings that name stores (`servedStores`, `servePrimary`)
  name them per realm: `{<realm>: [...]}`; a settings value that is no map
  is the default realm's;
- the offline cache, the vault versions seen (6.8) and the key reminders.

**Signed objects carry the realm.** In a realm with a uid every
realm-bound object of 9.4 is signed over `lps(L) || lps("tsm-realm:" +
uid) || members`, and the ML-DSA-65 context is `L` as before; a receiver
computes the bytes with the uid of the realm it reads the object in. An
object of one realm therefore never verifies in another, nor in a legacy
realm, even where one device signed both. In a legacy realm the bytes are
those of 9.4 unchanged. The realm-bound objects are those a realm's
approver keys sign for it: grants, revocations, approval records,
key-change statements, device changes, waiting requests, server key
files, security profiles, audit heads, group key files and enrollment
policies. The exceptions are signed without the prefix: the store's
objects (`tsm-store-*`, 6.17: a tsm server verifies them and never learns
a realm's uid, so they name their server, client and realm as members
instead), shares (signed by a person's member key, read across realms),
enrollment requests (signed by a machine before it is in the realm), group
member statements (checked by functions outside any realm against the
approver keys they pin, 6.30) and release statements (signed by a
pipeline's release key, accepted only from the group key file that lists
the key, which is realm-bound).

**Admin requests.** Every admin request that reads or writes a per-realm
object takes an optional `realm` (the local name; default the default
realm); the schemas carry it on every admin request. The realm requests:

| Request | Answer | What |
| --- | --- | --- |
| `realm.list {id}` | `realms {id, realms[{name, uid?, kind, locator, server?, client?, realmId?, default, locked, primary}]}` | the device's realms (`kind` `github`, `file`, `tsm`) |
| `realm.add {id, name, primary, password, keyFile?, repositoryKey?, token?}` | `ok {realm}` | add an existing direct-access primary as a realm: its locator, sealed password and keys (as the First run opens a primary) |
| `realm.create {id, name, primary, password, kind?, token?}` | `ok {realm, uid}` | create a new empty primary (a plain KDBX file; `kind` `tsmx` is refused `unsupported`: the outer encryption is added later, `vault.move`) at a `github:` (with the repository's `token`) or `file:` locator, refused `exists` where a file is, with a new realm uid, and make it a realm of this device |
| `realm.create {id, name, server {address, client, serverIdentity?}, realm, storage?, repository?, token?, password}` | `ok {realm, uid}` | **[D]** a further realm whose primary is the new realm `realm` of the client on that tsm server (6.18): as the client's admin (this device's approver key, or the realm key of a realm of that client it holds, as a realm joined by invitation), the server realm made within the client's policy (`local`, or `github` in `repository` with the sealed `token`, which the server checks), an empty primary written with a signed write and its first device list (a new realm key and the admin, approvers that write), the realm added with its record; a refusal of the policy is `denied` reason `policy` with the server's message; `serverIdentity` defaults to that of a realm of the client this device holds |
| `realm.remove {id, realm, password}` | `ok` | forget a further realm on this device after its own master password: its engine stopped, its keychain items, data directory and offline cache deleted, its entry taken out of `bootstrap.yaml`; the primary itself stays where it is. The default realm is refused (`default_realm`) |
| `realm.pair {id, code, name?, address?, port?, relay?, relayToken?, relayApi?, password?, approvalLink?, server?}` | `ok {realm, giver, vaults, uid?, serverMode?, serverRealm?}` | receive a pairing into a further realm of this device (9.8): fresh trust material for the realm, that realm's bundle only, set up in `realms/<name>/` as a First run sets a device up; `name` defaults to the giver's name for the realm; a server's bundle (`server`) makes a realm in server mode, left locked until the giver wrote its key file; the device's other realms untouched |
| `realm.leave {id, realm, password}` | `ok` | leave a further realm after its master password: this device's revocation written into the realm's primary (approved by itself only, so it waits for an approver of the realm, who revokes the record), on a server realm the device taken off the device lists where it may, then the realm forgotten here as `realm.remove` does |
| `realm.rename {id, realm, to}` | `ok` | change a further realm's local name: its folders renamed, its keys keep their names, it is started again locked; references naming the old name no longer resolve (the app says so) |
| `realm.default {id, realm}` | `ok {restart, backup?}` | make a further realm the device's default (below); `restart` true: the service stops, to be started again |
| `invite.server {id, link, address?}` | `ok {server, words}` | the server an invitation link names (6.19), its identity key checked against the link's fingerprint, and its words, which the user compares with the owner's before typing the code; nothing is redeemed (a server the link does not name is `service_untrusted` reason `impostor`) |
| `invite.redeem {id, link, code, name, password, create?{storage, repository?, realm?}, token?, address?}` | `ok {realm, client, server, words}` | redeem a server's invitation (6.19): the service runs the redemption, pins the server, joins the client's realm or creates its first one, under the local name `name`; a wrong code is `denied` reason `code` with `left`. `address`: where the server is reached when not at its public URL (a VPN, 6.22 R2; `https`, or `http` on loopback), kept for the realm |
| `invite.admission {id, invitation, code, name, create?, token?}` | `admissionFile {id, file, name, invitation, words?}` | write the admission request of the invitation file `invitation` (its text: link, server key statement and identity key, 6.23) for a server this device cannot reach; `file` the request's text, `name` its file name; the realm's local name `name` is kept for the import |
| `invite.import {id, file, code, password, invitation?, name?, address?}` | `ok {realm, client, server, words}` | import the admission answer file (its text) with the code typed again, write the realm's primary and add the realm under the name its request kept (6.23); `invitation` where several requests wait |
| `splitView.resolve {id, store, keep?, password?}` | `ok {store, revision}` | end the split view of `store` (6.21; for the whole realm, any of its stores) by keeping the head with blob `keep`, one of its heads, or without `keep` this device's copy (the last version it verified), after the user chose it: written over every other as a new version, writes go on; not from the app with the master password (sealed) |

`link`, `invitation`, `code`, `password`, `token`, `relayToken`, `keyFile`
and `repositoryKey` are sealed under the bundle key (6.4) like a master
password; a connection that claimed the service, which has no bundle key,
sends them in the clear as `unlock` takes a password. The events:

| Event | Members | When |
| --- | --- | --- |
| **[D]** `realms_changed` | `realms[]` | a realm was added, created, removed or renamed (`realm.list`'s rows) |
| **[D]** `split_view` | `realm, server, client, serverRealm, vault, store?, held?, stores?[], reason, heads[], raised, resolved` | the heads a tsm server showed do not agree (6.21): `vault` the vault's path with its `store` and `held` the blob of the copy this device verified last, or `*` the whole realm (its tree heads) with its `stores`; `reason` `fork`, `inconsistent`, `missing` or `rolled_back`; `heads` the conflicting signed heads, write records or tree heads; `resolved` true when it ended |
| **[D]** `store_alert` | `realm, kind, vault?, store?, message?, server?, address?, client?, serverRealm?, blob?, seen?, problem?, seq?, at?` | a tsm server's realm reports an `outside_write` in server-only mode (pushed to every client admin's device, 6.17, 6.20), a `suspended` client or a `migrating` realm (6.18); this device was taken off the realm's lists (`revoked`) or the realm's audit it receives does not check (`audit_broken`, `problem` and the record `seq`, 6.17); `realm` the service's realm, `server` / `address` / `client` / `serverRealm` the server's realm, `store` this device's store of `vault` |

**How the service holds them.** The default realm is the service itself:
its state is the data directory's own, as before realms. Every further
realm runs as an engine of its own inside the service, with its own data
directory `<data>/realms/<name>/` (device settings, trust material, audit
chain, offline cache, state versions, log), its own keychain names
(`tsm.realm.<uid>.<handle>`, above), and the device's one identity key; it binds
no endpoint and is reached through the default realm's. So everything per
primary above is per realm by construction: the device settings too
(`servedStores` and `servePrimary` are each realm's own), and a grant,
approval record or key file of one realm is read only against that
realm's approvers. A client request goes to the realm its references
name: one realm's request is answered by that realm's engine, its frames
passed on as they are; a `getMany` naming several realms is decided per
realm and answered as one (its values then pass through the default
realm's session decoded). An admin request naming a further realm goes
to its engine, authenticated as the admin is; `subscribe`, `lock`, `stop`,
`realm.list` and `remote.*` are the device's whatever realm they name, and
`serverRealm.create`, `serverRealm.adopt` and `serverRealm.migrate`, whose
`realm` is the server's realm id (6.20), go to the realm their
`deviceRealm` names (default the default realm's).
The default realm's lock timer locks every realm. A further realm's events
reach the default realm's subscribers with `realm` added; `unlock_needed`
always names its realm.

**Managing realms.** The realm requests above are the device's: the
default realm's service answers them whatever `realm` they name, and
edits `bootstrap.yaml` line by line, every other line and comment kept
(for a bootstrap given without a file it writes one).

- `realm.add` starts the realm's engine, keeps its `token` (and an
  invited realm's access record) in the realm's keychain, unlocks it with
  the master password and writes the realm into `realms:`; nothing stays
  when the unlock fails. `realm.create` writes the new primary first, then
  adds it so. `invite.*` end the same way, in a realm on the server.
- Each realm's keychain view keeps an index of the handles it holds
  (`tsm.realm-index` under its prefix), so `realm.remove` deletes all of
  them. Once a further realm's uid is known, every item still under its
  local name moves to the uid's name at once, so a rename leaves none
  behind; before that, a rename keeps the old name's prefix, written into
  the realm's folder (`keychain-names`).
- `realm.default` (all or nothing, every realm locked first): the realm
  states of the data directory (its device settings container and key
  file, trust material, audit chain and inbox, store heads, state
  versions, sealed state, enrollment, log, uid, keychain names, server
  reach) and of the realm's folder, and their offline caches, are copied
  to `<data>/realm-default-backup/<time>/` and swapped: the new default's
  state becomes the data directory's, the former default's goes to
  `realms/<its name>/`. The device's own files (`bootstrap.yaml`, the
  identity key, the install records, the remote admin, the invitations)
  stay; an entry the service knows as neither stops the move
  (`unknown_state`, naming it). Each realm keeps its keychain names with
  its state (`keychain-names`), so no item moves. `bootstrap.yaml` lists
  every realm under `realms:` with the new default marked
  `default: true`. A device settings container outside the data directory
  (`device_container`) is refused. The service then stops; started again,
  it serves the new default as itself.
- `realm.pair` and `realm.leave`: pairing into a realm and leaving one
  (9.8, above). A realm's approvers reach only that realm's engine: their
  approval links are bound to the realm's uid and its trust material, so
  they cannot read or change another realm's device settings, grants or
  vaults on a shared device; the settings that are not per realm (the
  identity key, the remote admin, the bootstrap) are changed only through
  the device's own admin connection.
- A redeemed realm reached at an `address` other than its server's public
  URL keeps it in its folder (`server-reach.json`, each public URL with
  the address it is reached at): it connects there and still checks the
  challenge for the public URL (6.17).

**Compatibility.** A device without realms is one legacy realm `default`.
`bootstrap.yaml` keeps `primary:` (or in server mode `host_keys:`) for it
and gains `realms:` (a list of `{name, primary | host_keys, default?}`),
`primaries:` (a list of `{name, locator}`) and in server mode `host_keys:`
as such a list, with `default_realm:` naming the default. The realm of
`primary:` is `default` and stays the default while it is named (its state
is the data directory's); without `primary:`, the realm marked `default`,
named by `default_realm`, or else the first is the default. A realm name
is 4.8's. A service offers the client feature `realms` (4.8, section 8)
once it serves realms; an older library sends no realm prefix and is
served the default realm.

### 6.16 A tsm server: owner, clients and realms **[D]**

A **tsm server** keeps vaults for others: a store backend beside GitHub and
local files. It is the relay server (`tom_secrets_relay`) grown into one
`tom_core_server` application with the relay, the mailbox, the store and
its administration (the design note says why). Its parties:

- **The owner** runs the server. The server makes an **owner key** at its
  first start: a composite ML-DSA-65 with Ed25519 key (RFC 10073) as the
  service identity key is (6.1), kept in the server's storage directory
  (`owner-key.json`, readable by the server's account only), its public
  key's fingerprint and words printed at every start. Only requests signed
  with the owner key (6.18) administer clients, policies and invitations.
  The owner never holds a realm's keys or master password.
- **The server identity key**, made beside it at the first start (same kind,
  `server-identity.json`, answered at `GET /v1/identity` with its
  fingerprint and words), is what devices pin (as a service's key, 6.1):
  from an invitation (6.19), from a pairing that names the server, or by
  the words. It signs challenges (6.17) and the head log's tree heads
  (6.21). The two keys are separate so the owner key can be kept off the
  server later without changing what devices pin.
- **A client** is a tenant: a person, a family, a team or a company. Its id
  `client-id` is `[a-z0-9][a-z0-9-]{2,31}`, chosen by the owner, unique on
  the server. A client has:
  - **client admins**: the devices admitted for it (the first by an
    invitation, 6.19), listed with the approver key each signs with in the
    client's **admin list** (`tsm-store-admins-v1`, 9.4), which only a
    client admin changes;
  - a **policy** the owner sets: `maxRealms` (how many realms it may have,
    at least 1), `storageKinds` (the kinds its admins may choose:
    `local`, `github`, `object`), `quotaBytes` (all its realms' stored
    bytes, the kept versions included), `maxVaults` (per realm, default
    256), `maxBlobBytes` and `keepVersions` (each at most the server's:
    `store.maxBlobBytes`, 64 MiB by default, and `store.keepVersions`,
    20);
  - a state, `active` or `suspended` (every request of a suspended client
    is refused `denied`, reason `suspended`; nothing is deleted), and
    `removed` or `purged` once the owner removed it (6.18, 6.24).
- **A realm** on a server is a primary with its vaults (6.15), owned by
  exactly one client. Its id `realm-id` has the client id's form and is
  unique within the client. It has **its own storage**:
  - `local`: a directory on the server,
    `<storage>/clients/<client-id>/realms/<realm-id>/`, made by the server
    when the realm is created and never named by or shared with a client;
    two clients' realms never overlap;
  - `github`: a GitHub repository the server reaches with a fine-grained
    token kept in the server's secret store (6.20);
  - `object`: an S3-compatible bucket the owner configured (6.24);
  - `path`: a directory the owner maps to a realm (`owner.realm.map`), for
    a setup the owner prepares by hand; never chosen by a client.

  The server keeps its realm table and secret store in its database
  (6.24), the secret store sealed under a key derived from its identity
  key (HKDF-SHA-256 over the identity key's secret seed, info
  `tsm-server-store-v1`), so a copy of the database alone gives no GitHub
  token.
- **Devices** of a client's realm are listed per vault (the device lists,
  6.17); a device reaches no realm it is not listed in.

**The locator** of a vault on a server is

```text
tsm:https://<host>[:<port>]/<client-id>/<realm-id>/<vault-path>
```

`<vault-path>` is the vault's file name with optional folders (`primary.kdbx`,
`team/web.kdbx.tsmx`): segments of `[A-Za-z0-9._-]`, none `.` or `..`, at
most 255 bytes in all. A `tsm:` id without a path names a relay server, as
before (9.8); one with exactly the three parts above names a vault; any
other path is `malformed`, reason `locator`. A server reached through a
tunnel or a third-party tunnel has the forms `tsm:tunnel+https://…` and
`tsm:e2e+https://…` (6.22). The server's origin
(`https://<host>[:<port>]`, lower case, the default port left out) is the
server's **address**; the identity key, not the address, is what a device
trusts.

### 6.17 The store API **[D]**

The store is HTTPS on the server's address (TLS 1.3 with a certificate the
device's TLS stack accepts; the pinned identity key is checked on top of
it). JSON bodies are the messages below (`op` names each, as on the
endpoints), at most 1 MiB; blobs travel as raw bytes. An answer is the
message its row names, or `error` (section 10) with the HTTP status listed
at the end of this section.

**The challenge and the session.** A device proves the server and itself
once per session:

1. `GET /v1/store/challenge?clientNonce=<base64url>` answers
   `store.challenged {address, nonce, clientNonce, time, identity,
   signature}`: the address the server signs for, 32 random bytes, the
   device's nonce echoed, the server time, the server's public identity
   key and its composite signature with the context
   `tsm-store-challenge-v1`
   over `clientNonce || nonce || lps(time) || lps(address)`. `address` is
   the one the device reached the server by: through its outbound tunnel
   (R3, 6.22) its tunnel address `tunnel+https://<relay>/<server>`, through
   a third-party tunnel (R4) `e2e+` and its public URL
   (`e2e+https://<host>`), else its public URL (`relay.publicUrl`) when it
   has one, else the address the request came to; the device refuses an
   `address` that is not the one it knows the server by. The device
   checks the signature and the key against its pin (as an admin does,
   6.1: no pin is `service_untrusted` reason `unpinned`, another key
   `service_key_changed`); it sends nothing else before.
2. `POST /v1/store/session` with `store.auth {client, realm, device, keyId,
   nonce, clientNonce, time, signatures}`: the device's approver key in
   that realm signs the object `tsm-store-auth-v1` (9.4), so the server
   checks it against the device lists of that realm. A client admin (its
   key in the client's admin list) may open a session in a realm of its
   client whatever the lists say: it reads every vault, and writes the
   vaults that have no device list yet, so the device that created a realm
   writes its primary and first lists (6.19 step 8). A device listed with
   a slot key only (a server-mode host's reading access) sends `slotKeyId`
   in place of `keyId` and `signatures`: the server looks the device up by
   that id in the realm's device lists and takes only an entry whose
   `slotKey` has it as its id (6.6); else `denied`, reason `not_listed`.
   Nothing is signed; what proves the device is that only it opens the
   sealed token (step 3). Such a session reads the vaults whose lists name
   it and writes none, whatever their `access` says.
3. The answer is `store.session {token, expires, access}`: a bearer token
   (opaque to the device: the session's fields under the server's HMAC,
   6.24), valid 15 minutes or until the device's listing changes, bound to
   the device, its key and the realm; `access`
   the vaults it may read and write. For a slot key the token comes as
   `sealedToken` instead: an `age` file (6.6) to the slot key's hybrid
   recipient, which only that device opens. A device that asked with its
   slot key takes only a `sealedToken`: an answer with a plain `token` is
   refused (`malformed`, reason `sealed_token`), since a server that hands
   such a session out in the clear has not checked who asks.

A nonce is single-use and lives 60 seconds (`store.challengeSeconds`).
Requests then carry
`Authorization: Tsm <token>`; an expired or revoked token is `denied`,
reason `session`, and the device authenticates again.

**The operations** (`POST /v1/store/ops`, the session's realm; `client` and
`realm` in a body must be the session's):

| Request | Answer | What |
| --- | --- | --- |
| `store.head {client, realm, vaults?[]}` | `store.heads {heads[{vault, version?, blob, size, written, writer?, outside?, alert?, migrated?, signatures?}], sth?, mode?, parallel?}` | the current head of each vault (all the session may read when `vaults` is absent) with its write record (an outside write, 6.20, has no version and no record; `alert` `outside_write` while the realm is server-only), the realm's latest signed tree head (6.21), its `mode` and `parallel` while devices may write its repository directly |
| `store.write {client, realm, vault, version, previousBlob, blob, size, writer, written, signatures}` | `store.written {vault, version, blob, sth?}` | make the uploaded blob `blob` the vault's head: a write record signed by the writer's approver key (`tsm-store-write-v1`, 9.4) |
| `store.delete {client, realm, vault, version, previousBlob, deleter, deleted, signatures}` | `store.deleted {vault, sth?}` | remove a vault; signed (`tsm-store-delete-v1`) by an approver of that vault (`role` `approver`, `access` `write` in its device list) |
| `store.history {client, realm, vault}` | `store.versions {vault, versions[{version, blob, size, written, writer?, outside?}]}` | the kept versions, newest first; each blob may be fetched while it is kept |
| `store.devices {client, realm, vault?}` | `store.deviceLists {admins, lists[]}` | the client's admin list and the realm's device lists (one vault's, or all) |
| `store.devices.set {client, realm, list}` | `store.deviceLists {admins, lists[]}` | set a vault's device list: a `tsm-store-devices-v1` object (9.4) signed by a client admin |
| `store.admins.set {client, admins}` | `store.deviceLists {admins, lists[]}` | set the client's admin list (`tsm-store-admins-v1`), signed by a current client admin |
| `store.log.proof {client, realm, from?, to?, leaves?[]}` | `store.log {sth, consistency[], inclusion[{leaf, index, path[]}]}` | the head log's proofs (6.21) |
| `store.heads.put {client, realm, heads[]}` | `store.log {sth, consistency[], inclusion[]}` | hand the server signed heads seen elsewhere (gossip, 6.21); answered with their inclusion where it logged them |
| `store.audit {client, realm, from?}` | `store.auditRecords {records[], auditHead}` | a client admin's session: the realm's audit after the record `from`, at most 500 records, and its signed head (below) |
| `store.audit.ack {client, realm, upTo}` | `store.audit.acked {upTo}` | a client admin's device holds the realm's audit up to the record `upTo` |
| `store.enrollments {client, realm}` | `store.enrollmentList {requests[]}` | **[D]** a client admin's session: the enrollment requests machines posted for the client and that wait (6.27), each `{id, realm, request, received}` |
| `store.enroll.answer {client, realm, id, decision, groupKeys?}` | `store.enroll.answered {id, state}` | **[D]** a client admin approves a request (with the group key file's locator) or refuses it |

**Blobs.** A blob is a vault file's bytes as the device writes them (the
KDBX file or its outer `.tsmx` file, 6.6), named by its SHA-256 in lower-case
hex. `PUT /v1/store/blobs/<client>/<realm>/<blob>` uploads one (the
session's realm, `access` `write`; the server checks the hash and the size
limits, answers `store.uploaded {blob}`, and keeps an unreferenced upload
one hour); `GET /v1/store/blobs/<client>/<realm>/<blob>` fetches one
(`access` `read`), with `If-None-Match: "<blob>"` answered 304. A device never trusts a blob's name: it hashes what it
fetched.

**The write.** The device uploads the blob, then sends `store.write`. Its
signed object `tsm-store-write-v1` covers the server's identity
fingerprint, the client, the realm, the vault, the version, the previous
blob (empty for a new vault), the blob, its size, the writer and the time.
The server takes it, atomically per vault, only when

- the writer is listed for the vault with `access` `write` and the
  signatures verify under the key the list names;
- `previousBlob` is the current head's blob (a fast-forward), else
  `denied`, reason `stale_base` (the device fetches, merges as 6.4 says,
  and writes again);
- `version` is greater than the head's (or the head is an outside write,
  6.20), else `denied`, reason `rolled_back`;
- the blob was uploaded and fits the client's policy, else `unsupported`
  reason `too_large` or `denied` reason `quota`.

The version is the vault's `tsm.version` (6.8), which the server cannot
read: a device that fetches a head checks that the file's `tsm.version` is
the version its write record states, and treats a mismatch as a forged
head (the `split_view` alert, 6.21). The server keeps the write record with
the blob, answers it with every head, and logs the head (6.21).

**History.** A `local` or `path` realm keeps the last 20 versions of each
vault (`store.keepVersions` in the server's configuration, per client in
its policy as `keepVersions`); older blobs are deleted with their records.
A `github` realm keeps the repository's history, compacted as 6.4 says
(`.tsm/compaction.yaml`); `store.history` lists the commits still there.

**The device lists.** Each vault of a realm has a device list, the signed
object `tsm-store-devices-v1` (9.4): `{server, client, realm, vault,
version, devices, admin, issued, signatures}`, `devices` the JSON array of
`{device, role, access, approverKey?, approverKeyId?, slotKey?, slotKeyId?}`
(`role` `approver`, `device` or `server`: a server-mode host its approvers
list by its slot key only, with access `read`, 6.10; `access` `read` or
`write`; the public keys in base64, the ids of 9.2 and 6.6). It is signed by a client
admin, raised by one per change and taken only above the version the
server holds. The server enforces it on every request; a device verifies
it at every head it takes: signed by an admin of the client's admin list,
not older than the list it saw last, naming the writer of the head it
takes. Revoking a device is a new list without it; its sessions end at
once. The admin list `tsm-store-admins-v1` `{server, client, version,
admins, writer, issued, signatures}` (`admins` the JSON array of `{device,
approverKey, approverKeyId}`) is changed the same way by a current admin;
it never becomes empty. A device joins a server realm by pairing (9.8): a
client admin writes its own keys into the lists (into the admin list too
when the admin chooses so) and the device authenticates with them;
revoking it takes them out.

**Files beside a vault.** A path `<vault>.beside/<name>` (its first
segment ending in `.beside`; `<name>` relative to the vault's folder) is a
file beside the vault `<vault>`: a shared vault's recipients file
(`team.kdbx.beside/team.keys.age`) and its inbox packages
(`team.kdbx.beside/inbox/<member>/<file>.age`). It is written, read and
removed with the same requests as a vault (`store.write`, `store.head`,
`store.delete`, blobs; its own head and versions), under the vault's device
list: who reads or writes the vault reads or writes its files. It has no
device list of its own (a `store.devices.set` naming one is `malformed`,
reason `vault`) and does not count as a vault of the client's quota.

**Refusals.** The server refuses, and logs:

- a device not in the vault's list, or revoked: `denied`, reason
  `not_listed`;
- a write that is no fast-forward or not newer: `stale_base`,
  `rolled_back` (above);
- an unsigned or wrongly signed write, list or request: `denied`, reason
  `bad_signature`;
- a request naming another client's realm, or a realm that does not exist:
  `not_found`, reason `realm`, the same body for both, naming nothing the
  request did not name;
- a request of a suspended client: `denied`, reason `suspended`;
- over the limits: `unsupported` `too_large`, `denied` `quota`,
  `rate_limited` (section 11).

**Subscriptions.** `GET /v1/store/subscribe` opens a WebSocket, the
session's token in its `Authorization` header (a refused token is answered
before the upgrade, as any request). The server first sends
`store.subscribed {server, client, realm, mode, pingSeconds, expires,
audit?{seq, acknowledged}}` (`audit` for a client admin's session), then,
as they happen, `store.push {kind, client, realm, ...}`:

- `head {head}`: a vault the session may read (or a file beside it) has a
  new head, written through the server or, in a `github` realm, a commit
  the server did not make (an outside write, 6.20; while the realm is
  server-only marked `alert` `outside_write`);
- `deleted {vault}`: a vault the session may read was removed;
- `devices {vault}`, `admins`: a device list or the client's admin list
  changed. A device the lists no longer name gets `revoked` and its
  connection is closed with code 4401: a revocation takes effect at once
  on every device that is online;
- `session_ended`: the session's 15 minutes are over; the connection is
  closed with 4401 and the device subscribes again with a new session (a
  server that stops closes every subscription with 1000, and the devices
  subscribe again once it answers);
- `alert {alert, vault, blob, seen}` (client admins only): `outside_write`,
  a commit to the realm's repository the server did not make while the
  realm is server-only (6.20). The device's service tells its apps
  (`store_alert`) and lists it (`status.storeAlerts`, `tsm status`);
- `audit {records[], auditHead}` (client admins only): new records of the
  realm's audit (below).

Every `pingSeconds` (the relay's `link.pingSeconds`, 30 by default) the
server sends the text `ping`, which devices ignore, so a reverse proxy's
idle timeout does not close a quiet subscription. A device subscribes to
each realm it serves while unlocked, as the client admin where it is one,
and fetches at once on a push; it keeps its normal refresh regardless, so
a lost subscription costs only time, and it subscribes again after 1, 2,
4 ... 60 seconds. A `github` realm with subscribers is watched for its
repository's head (`store.watchSeconds`, 60 by default, a conditional
request that costs no quota when nothing moved). Instances of one server
hand each change to the others over `tom_core_server`'s cluster
invalidation bus (a short note: kind, realm, vault; the receiving instance
reads the head from the storage they share), so a device subscribed to
one instance hears of a write through another. Through an outbound tunnel (R3) or a third-party tunnel
(R4) a device may not reach the WebSocket; it then refreshes as before.

**The realm's audit.** The server records every head read, blob fetch,
write, removal, device-list and admin-list change and refusal of a realm:
`{seq, prev, at, event, device?, keyId?, vault?, version?, vaults?[],
size?, address?, op?, reason?, added?[], removed?[], hash}`, `event`
`head`, `fetched`, `written`, `deleted`, `devices_set`, `admins_set`,
`refused` or `outside_write`, `address` the source address; never a blob
or its name. The records form a hash chain: `prev` is the hash of the
record before (64 zeros before the first), `hash` the SHA-256 of the
record's canonical JSON without `hash` (members sorted, no spaces). Its
head `{server, client, realm, seq, hash, time, signature}` is signed with
the server's identity key under the context `tsm-store-audithead-v1` over
`lps(server) || lps(client) || lps(realm) || lps(seq) || lps(hash) ||
lps(time)`. A client admin's device receives the records on its
subscription (and with `store.audit`), checks them against what it held
— no gap (a gap it fills with `store.audit`), nothing reordered or
changed, the head signed by the pinned identity key and matching the last
record — keeps them and acknowledges them (`store.audit.ack`, on the
subscription or as a request); a batch that does not check is not
acknowledged and raises `audit_broken`. The server keeps the records until
every client admin acknowledged them, then 30 days more. A realm has one
chain whichever instance of the server (6.24) records: the instances
append to it in order through the server's database, and each passes its
records to the others, so a client admin's device subscribed to any
instance receives every record; records of other instances may arrive out
of order, and the device sorts them and reads a gap with `store.audit`. The
client admin's apps compute the alerts of 7.8 from it: a device that was
listed and is refused as not listed (`revokedDevice`), a device fetching a
vault it never fetched before (`newVault`), more distinct vaults fetched
in 10 minutes than the limit (`volume`) and 5 refusals in 10 minutes
(`refusals`). The owner reads the same records in the store's audit trail
(`owner.audit`, 6.18; target `realm`, a fetch's target `blob`).

**The mirror on GitHub.** A server of one's own is a single point of
failure that GitHub is not. A vault on a server may therefore have a
mirror: its entry in the primary names a `github:` locator
(`tsm.mirror`, set with `vault.mirror`), and the device that writes a
version to the server pushes the same bytes to the mirror, as one commit
without a parent force-moved onto the branch, so the mirror repository
keeps one version of each file and needs no compaction workflow. A push
GitHub refuses never fails the server write: it waits (`state` `pending`
in the store's `mirror`) and is pushed at the next refresh that reaches
the server. While the server cannot be reached, a device whose mirror
holds a newer version than the head it verified last serves that version
read-only (`source` `mirror`, `state` `serving`): a save is refused
(`unavailable`, reason `mirror_read_only`) and nothing is kept to write;
a mirror older than the version the device has seen (6.8) is refused
(`state` `refused`, reason `rolled_back`) and the copy held is served.
Once the server answers, the device returns to it. "Restore the server
from the mirror" (`vault.restoreFromMirror`) writes the mirror's newest
version to a new or emptied server as a new version; the device's book of
the realm's head log (6.21) begins again from it, since the old log's tree
heads would read as a log that shrank. Without more, the restore writes to
the server the vault's entry names, at its address and under its pinned
identity key: a new machine takes the server's keys from their backup
(the relay's operator guide, Backups). When the server and its keys are
lost for good, `vault.restoreFromMirror {location, serverIdentity}`
restores onto a realm of another server: the user compares the new
server's words as for a new server vault; the mirror's newest file (never
older than the device has seen, 6.8) is written there as the client's
admin (the realm made when the client has none of that name); the entry's
locator, server key and realm key are replaced, its mirror kept, in the
same save of the primary; the device's book of the old realm is dropped.
Every other device of the user takes the new entry at its next sync of
the primary. A shared vault is not restored this way: its members' key
travels in its recipients file, which the mirror does not hold. The mirror exposes on GitHub what a
`github:` vault does: the encrypted file, its size and the times it
changed.

**HTTP statuses.** `malformed` 400; `denied` 403, except `session` and
`bad_signature` of the challenge 401 and `stale_base` and `rolled_back` 409;
`not_found` 404; `unsupported` 413 for `too_large`, else 400;
`rate_limited` 429 with `Retry-After`; `unavailable` 503; `internal` 500.

### 6.18 Server administration and tenancy **[D]**

**Owner requests** go to `POST /v1/owner` as the envelope
`owner.request {body, nonce, time, signature}`: `body` the JSON text of one request below,
signed with the owner key (the composite signature, context
`tsm-owner-request-v1`; with several owner keys `signatures`, 6.26) over `lps(fingerprint of the server identity key)
|| lps(body) || lps(nonce) || lps(time)`. The server takes it when the
signature verifies under its owner key (with several owner keys, a read
needs one signature and a change the threshold, 6.26), `time` is within 5 minutes of its
clock and `nonce` (16 random bytes, base64) was not used in the last 10
minutes. The owner's tool is the server executable's `owner` command
(`tom_secrets_relay owner client create acme --realms 3 ...`), which reads
the owner key and signs; the server also takes the requests on its
loopback address only when `owner.loopbackOnly` is set (default false); a
request that came in through a tunnel's or `/v1/e2e`'s stream (6.22) is
not from the loopback address.

| Request | Answer | What |
| --- | --- | --- |
| `owner.client.create {client, name, policy, admin?}` | `owner.clientInfo {client, name, policy, state, realms[], usage}` | add a client with its policy; `admin {device, approverKey}` names its first admin device (the server writes admin list version 1, as at an invitation, 6.19) for a setup without invitations |
| `owner.client.update {client, name?, policy?}` | `owner.clientInfo {client, name, policy, state, realms[], usage}` | change its name or policy; a lower `realms` or `quotaBytes` than it uses refuses new realms and writes, deletes nothing |
| `owner.client.suspend {client, suspended}` | `owner.clientInfo {client, name, policy, state, realms[], usage}` | suspend a client (every request of it refused) or end the suspension |
| `owner.client.remove {client, purge?}` | `ok` | remove a client: its sessions end, its invitations burn; with `purge` its `local` realms' directories are deleted, else kept under `<storage>/removed/` for 30 days |
| `owner.clients {}` | `owner.clientList {clients[]}` | every client with its policy, state and usage (`usage {bytes, realms, devices}`: the bytes stored, the realms, the distinct devices its device lists name; never content) |
| `owner.realms {client?}` | `owner.realmList {realms[{client, realm, storage, vaults, bytes, lastWrite, mode}]}` | the realms and their usage, per client, without content: vault count, bytes, last write, `mode` (`direct`, `serverOnly`, `migrating`) |
| `owner.realm.map {client, realm, path}` | `ok` | make a directory the owner prepared the storage of a new `path` realm |
| `owner.invite.create {client, expiresDays?, code?, via?, relay?, firstRealm?, note?, again?}` | `owner.invitation {invitation, link, code, expires, fingerprint, words, identity, serverKey, via, relay?}` | an invitation for the client (6.19); `code` `digits` (default) or `words`; `via` `direct` (default), `tunnel` with its `relay`, or `e2e` (6.22); `firstRealm` the storage kind of the client's first realm (`local`, `github`); `note` the owner's; `again` invites although the client has an admitted device or an open invitation (else `denied`, reason `exists`); `relay` (with `via` `tunnel`) the relay, default the server's `tunnel.relay`; the code is answered only here; `identity` and `serverKey` for an invitation file (6.23) |
| `owner.admission.import {file}` | `owner.admission {invitation, client, device, file}` | import an admission request file and answer the answer file (6.23) |
| `owner.backup.run {targets?, sealed?, recipients?}` | `owner.backupInfo {file, size, created, sealed, targets}` | write a backup now (6.25): to `targets`, sealed to `recipients` (else `store.backupRecipients`) when `sealed` |
| `owner.backups {}` | `owner.backupList {backups[]}` | the backups written |
| `owner.audit {target?, key?, client?, since?, limit?}` | `owner.auditList {records[{writer, index, hash, at, actor, target, key, tenant, outcome, event, ...}]}` | the audit trail's records, newest first, across every instance's hash chain (at most `limit`, 100 by default, 1000 at most): `target` `invitation` (made, used, a wrong code with its address, burnt, revoked, expired), `owner` (every change the owner made or tried, `actor` and `signers` the owner keys that signed), `head_log` (every leaf the head log appended, with the vault and the tree head `sth` the log then signs, 6.21) or `blob` (every blob fetched, with the device, the vault and the size); never a secret |
| `owner.keys.set {keys, threshold}` | `ok` | set the owner keys and the threshold, dropping the waiting proposals (6.26) |
| `owner.proposals {}` | `owner.proposalList {proposals[]}` | the owner requests waiting for signatures (6.26) |
| `owner.cosign {id, signature}` | `owner.proposal {id, body, signers, needed, expires}`, or the answer of the request it applies | add one owner key's signature to a proposal; the one that reaches the threshold applies it (6.26) |
| `owner.invites {client?}` | `owner.invitationList {invitations[{invitation, client, created, expires, state, failures, code, firstRealm, note, redeemed, ended, endReason}]}` | the invitations, `state` `open`, `used`, `burnt`, `expired` or `revoked`; `redeemed {device, platform, keyId, address, at, realm}` once used; `endReason` `used`, `wrong_code`, `expired`, `revoked` or `client_removed` |
| `owner.invite.revoke {invitation}` | `ok` | revoke an open invitation |

The owner sees ids, names, policies, sizes and times; never a vault's
content, a device list's keys beyond their ids, or a realm's keys.

**Client-admin requests** go to `POST /v1/store/ops` inside the envelope
`store.signed {client, device, keyId, body, nonce, time, signatures}`:
`body` the JSON text of one request below, the object `tsm-store-request-v1`
(9.4) signed by the approver key the client's admin list names for
`device`. A session is not enough: each request is signed, so a stolen
token administers nothing. `nonce` and `time` as for the owner.

| Request | Answer | What |
| --- | --- | --- |
| `store.realms {client}` | `store.realmList {realms[{realm, storage, mode, vaults, bytes, repository?, parallel?, adopted?, outsideWrites?}], policy}` | the client's realms and its policy (a device shows its limits, `1 of 3 realms used`, before it asks); `parallel` while devices may write a `github` realm's repository directly, `outsideWrites` the outside writes seen while server-only (6.20) |
| `store.realm.create {client, realm, storage, repository?, token?, devices}` | `store.realmList {realms[]}` | create a realm within the policy: `local`, or `github` with the repository and a fine-grained token for it (6.20); `devices` the primary's first device list |
| `store.realm.remove {client, realm, purge?}` | `store.realmList {realms[]}` | remove a realm: a `local` realm's directory deleted (`purge`) or kept 30 days; a `github` realm's repository is left as it is and its token forgotten |
| `store.realm.adopt {client, realm, repository, token, devices}` | `store.realmList {realms[], heads[]}` | register an existing direct-access realm's repository as a `github` realm (6.20): `devices` the device lists of its vaults, `heads` the heads found; nothing is copied |
| `store.realm.serverOnly {client, realm, on}` | `store.realmList {realms[]}` | end (or allow again) parallel access to a `github` realm (6.20) |
| `store.realm.migrate {client, realm, storage, repository?, token?, dryRun?}` | `store.migration {realm, from, to, vaults, loss, realms?}` | move a realm between `github` and `local` (6.20); with `dryRun` only what is left behind (`loss`: a repository's `commits`, a directory's older `versions`) |

**Isolation.** Every request names its client, and the server checks the
signer, the session or the invitation belongs to that client before it
reads anything: a client admin's key is looked up in that client's admin
list only, a session is bound to one realm, a blob path names its client
and realm. The server touches only the storage of the realm the request
names; no request lists, counts or names another client (an unknown and a
foreign client or realm are the same `not_found`). Storage paths are made
by the server from ids it checked, never from a client's text.

### 6.19 Invitations **[D]**

An invitation admits a client's first device (or a further admin, when
the owner chooses) without the owner ever handling its keys.

**Creating.** `owner.invite.create` makes:

- the **link** `tsm-invite:https://<host>[:<port>]/<invitation>?k=
  <fingerprint>#<secret>`: `<invitation>` 10 random bytes in lower-case
  base32 (16 characters), `<fingerprint>` the server identity key's
  fingerprint (6.1, 64 lower-case hex digits), `<secret>` the link secret,
  16 random bytes in base64url without padding (22 characters);
- the **verification code**, shown to the owner once and meant for another
  channel (a call, a text message, in person): 8 digits `1234-5678`, or 4
  words of the identity words' list (6.1) `word-word-word-word`;
- validity: 7 days by default (`expiresDays`, at most 30), single use.

The link's address is the server's public URL (`relay.publicUrl`, an
`https` URL): without one no invitation is made (`unsupported`, reason
`publicUrl`). One invitation admits a client's first device; another for
the same client only with `again` (a lost first device before a second
joined), else `denied`, reason `exists`. `firstRealm` fixes the storage
kind of the first realm the device may create.

The server keeps the invitation id, the client, the expiry, the state, the
failures, the owner's note and, once used, who used it, in its tenancy
records; the SPAKE2 password scalar `w` (below) is kept sealed in its
secret store (under a key derived from its identity key) until the
invitation ends, then deleted. It keeps neither the link secret nor the
code, which the owner's tool shows once. Every invitation made, used,
burnt, revoked or expired, and every wrong code with the address it came
from, goes into the store's audit log.

**The link parsed.** Scheme `tsm-invite:`, then an `https` URL whose path
is exactly one segment (the invitation), whose query is exactly `k=` and a
fingerprint, and whose fragment is the secret; a link that does not fit is
`malformed`, reason `invitation`. The code is read with spaces, hyphens and
case ignored: 8 digits, or 4 words of the list. `vectors/invitations.json`
pins valid and invalid links and codes.

**Redemption.** The device first fetches `GET /v1/identity` and checks
the identity key's fingerprint against the link's; a server that is not
the link's is refused (`service_impostor`) before anything else is sent.
It then opens the WebSocket `wss://<host>[:<port>]/v1/invite/<invitation>`
(at another address of the same server when told, e.g. on the VPN). The
messages are the approval link's frames (9.8), one frame (its 4-byte
length, then the frame) per binary WebSocket message, text messages
ignored: JSON, the plain ones first, then sealed. The server serves one
redemption of an invitation at a time and at most
`store.invitationOpensPerHour` (10) connections per address an hour,
refused or not. An invitation that is not open is answered after the
device's `hello` with `{"op":"error","reason"}`, `reason` `burnt`,
`used`, `revoked`, `expired` or `unknown`.

1. The app shows the server's words from the link's fingerprint and asks
   the user to compare them with the words the owner gave (or the words
   the server printed); it takes the code typed.
2. Plain: the device (SPAKE2's A) sends `{"op":"hello","version":1}`; the
   server (B) answers `{"op":"hello","version":1,"message":pB}`; the device
   sends `{"op":"message","message":pA}`. SPAKE2 is 9.8's
   (P256-SHA256-HKDF-HMAC, RFC 9382's M and N, an uncompressed point
   checked to be on the curve) with the identities A =
   `tsm-invite-device` and B = `tsm-invite-server\n<invitation>`, the AAD
   `tsm-invite-v1`, and `w` = HKDF-SHA-256(link secret || code, salt
   `tsm-invite-code-v1`, info empty, 40 bytes) mod the group order, the
   link secret its 16 raw bytes and the code in its normal form (the 8
   digits without the hyphen, or the 4 words joined by `-`, in lower case).
3. Plain: A sends `{"op":"confirm","mac":cA}`; B checks it and answers
   `{"op":"confirm","mac":cB}`, or `{"op":"error","reason":"wrong_code",
   "left"}` and closes. Every wrong confirmation counts one failure; the
   fifth burns the invitation (`reason` `burnt` from then on).
4. Under the SPAKE2 key (HKDF-SHA-256(Ke, info `tsm-invite-channel-v1`)),
   the ML-KEM-768 exchange of 9.8 step 3: A sends `{"op":"kem",
   "encapsulationKey"}`, B answers `{"op":"kem","ciphertext"}`; the session
   key is HKDF-SHA-256 over Ke || the ML-KEM shared secret, salt SHA-256(TT
   || encapsulation key || ciphertext), info `tsm-invite-session-v1`;
   A sends `{"op":"confirm","mac"}` = HMAC(session key,
   `tsm-invite-confirm-A` || that hash), B answers with
   `tsm-invite-confirm-B`.
5. Sealed: B sends `{"op":"server","identity","signature"}`: its public
   identity key and its composite signature, context
   `tsm-invite-server-v1`, over that hash. A checks the key's fingerprint
   is the link's and the signature, else it closes (`service_impostor`).
6. Sealed: A sends `{"op":"enrol","device","platform","approverKey",
   "slotKey","linkKey"?,"create"?}`: its device name, its platform, its new
   approver key (`{ed25519, mlDsa65}`, base64) and slot key (the X-Wing
   public key) for the client's realm, and `create {realm?, storage,
   repository?, token?}` when it creates the client's first realm.
7. Sealed: B records the device as a client admin (its approver key in the
   client's admin list, version 1, or the next version beside the admins
   there for an invitation made `again`, written by the server as the one
   exception to admin-signed lists, and logged), creates the realm when
   asked and allowed (`realm` default `main`; or takes the realm the owner
   created when `create` is absent), and answers
   `{"op":"enrolled","client","clientName","realm","storage","admins"}`
   (`admins` the admin list), or `{"op":"refused","reason","message"}`
   (`policy`, `storage`, `token`, `exists`, `malformed`), after which
   nothing is kept and the invitation stays open. The invitation is used.
8. The device writes the realm's empty primary (a new uid, its master
   password typed on the device) with a signed write and the first device
   lists, signed by its new approver key, and records the realm under the
   local name the user chose. The device's approver and slot key for the
   realm are kept inside that primary (the entry `realm-device` under
   `.tom-secrets`), nowhere else; the server's identity key is pinned in
   the server pin file (`servers` beside the services' pin file, source
   `invitation`). `tsm invite` runs the redemption through the service
   executable's invitation mode and records the realm in the data
   directory's `invited-realms.json` (no secret); a device that has a
   primary already is refused until it holds realms (6.15).

The frames after step 3 are XChaCha20-Poly1305 boxes as in 9.8, with the
roles `A` and `B` and a counter per role as associated data.

**What each part gives alone.** The link without the code: the SPAKE2
confirmation fails; five guesses at a 26-bit code and the invitation is
burnt. The code without the link: the link secret's 128 bits are missing,
and the invitation id alone opens nothing. A server that is not the one in
the link: it cannot sign step 5 under the fingerprint. A copied link and
code used first by someone else: the invitation is used, the owner sees
which device it admitted (name, platform, time, address) and revokes it.

**The client's further devices** join a realm by the realm pairing with a
device of the realm (the design note's realm pairing todo), which writes
them into the device lists; the server links each to the client through
the lists. A device redeems as many invitations, of as many clients and
servers, as it is given, each a realm of its own.

### 6.20 GitHub realms on a server, adoption and parallel access **[D]**

**Creating.** A client admin creates a `github` realm with
`store.realm.create {storage: "github", repository, token}`: a repository
and a fine-grained token for it (Contents read and write, Metadata read).
The server checks the token as `token.set` does (6.3: it sees the
repository, and a short-lived branch is made and deleted), refuses it with
`malformed`, reason `token` (`token_refused`, `token_no_access`,
`token_read_only` in `details.problem`), and keeps it in its secret store.
The server writes every vault of the realm into the folder its
`repository` names (`owner/name/<folder>`; `tsm` when it names none), one
commit per write with the vault file and its write records, at
`.tsm/store/<vault-path>.json` in that folder.

**Adopting a direct-access realm.** An existing `github:` realm becomes a
server realm without copying anything:

1. a client admin registers the repository (`store.realm.adopt
   {repository, token, devices}`): the token is checked as at a creation,
   the current heads are read (the files' hashes, never their content) and
   answered (`heads`), and `devices` are the device lists of the realm's
   vaults, each signed by a client admin. The device does it with
   `serverRealm.adopt` (`tsm realms adopt`): the lists of the primary and
   of every further vault in the primary's repository name a new realm key
   and the device itself, both approvers, and the realm's record (server,
   client, realm, the server's identity key, the realm key) goes into the
   primary's `.tom-secrets/server-realms`, so every device of the user
   reads it there;
2. the devices switch one by one, when each is ready
   (`serverRealm.useServer`, `tsm realms use-server`): the device keeps the
   record in its keychain and from then on reaches every vault of the
   repository, the primary included, through the server:
   `github:<owner>/<repo>/<path>` is served as
   `tsm:https://<server>/<client>/<realm>/<path>`, the locators in the
   primary's list stay as they are;
3. nothing is copied: the repository's head is the realm's head, its
   history stays, and the server keeps its vaults where the devices put
   them (at the repository's root, not in the folder `tsm`). A write
   through the server there is two commits, the vault file (GitHub refuses
   it when the file is not the one it replaces) and its write records under
   `.tsm/store/`; a vault at the root is not removed through the server
   (`unsupported`, reason `adopted`).

**Parallel access.** Until the realm is server-only, a device that still
reads and writes the repository directly keeps working. Both paths keep the
vault's version (6.8) and the non-fast-forward rule: a write through the
server goes on the file that is its previous blob, so one that finds the
file moved, before or while it commits, is `stale_base`, and the devices
merge (6.4). A commit the server did not make is an **outside write**:
its head is answered with `outside: true` and no version or write record,
and the next write through the server takes it as the previous blob.
`store.heads` names the realm's `mode` and `parallel: true` while devices
may write the repository directly; the service's `status` marks such
stores `parallelAccess`, and `tsm status` says "parallel access". The
server watches a watched realm's repository by asking its branch head
conditionally (`If-None-Match`, a `304` costs no quota) every 60 seconds
while at least one watcher is registered, and tells the watchers of a head
it did not make; the devices' subscriptions (`subscribe`, 6.17) register
there, and the push of a new head to them comes with the subscription.
The server's guarantees hold only on its own path: per-device access, the
device lists, the audit of fetches, signed writes and the head log. A
device writing directly needs a token that reaches the repository and is
checked by nothing the server does. The app and the docs say this where
parallel access is on.

**Server only.** `store.realm.serverOnly {on: true}` ends parallel access.
The device does it with `serverRealm.serverOnly` (`tsm realms server-only`)
once it uses the server itself: the primary's record says `serverOnly`, so
every device reaches the repository's vaults through the server whether it
switched or not, the repository's tokens are removed from the primary's
list (the client admin's save) and from this device's keychain, and the
answer names the devices whose own GitHub access the user revokes on
GitHub (the server cannot revoke another's fine-grained token); the
server's token is the only one left. The heads devices had written
directly when it was switched on are where server-only starts from; an
outside write after that is the alert `outside_write`: the head is served
marked (`alert`) until a signed write follows, and the realm keeps the
outside writes it saw (`outsideWrites` in `store.realmList`, at most 50).
The event `store_alert` on every client admin's device comes with the
subscription (6.17): a subscribed `github` realm's repository is watched,
and the outside write reaches the client admins' devices as an `alert`
push within `store.watchSeconds`.

**Migration between storage kinds.** `store.realm.migrate {storage, ...}`
moves a realm between `github` and `local`. With `dryRun` it answers only
what would be left behind (`store.migration` `loss`: a repository's
`commits`, counted up to 1,000, or a directory's kept `versions` older than
each head), which the tool states before it asks ("the GitHub history of
N commits stays in the repository but is no longer used"). Otherwise the
server marks the realm `migrating` (writes refused `unavailable`, reason
`migrating`; reads go on from the old storage), copies each vault's head
blob with its write record (an outside write is copied flagged as it was;
`migrated` names where it came from), switches the realm to the new
storage and ends the mark. History older than the head is not copied: a
`local` realm starts its kept versions there, a `github` realm its commits.
The old storage is left as it is: the repository untouched (the server
forgets its token), a directory set aside under `removed/` until the owner
purges it. The devices' `tsm:` locators do not change.

### 6.21 Split-view protection **[D]**

A server could show two devices different heads of one vault (a fork) to
hide one device's writes from the other. It cannot forge or roll back a
write (the write records are signed and versioned), but a fork is
detected, not prevented:

- **Signed heads.** Every device signs each head it takes or writes:
  `tsm-store-head-v1` (9.4) `{server, client, realm, vault, version, blob,
  device, time}`, signed with the key it opened the realm with, and hands
  it to the server with `store.heads.put` (`denied` `bad_signature` for a
  signer the vault does not list, `malformed` `heads` for another realm's
  head). A write record (`tsm-store-write-v1`) counts as its writer's
  signed head of the version it wrote.
- **The head log.** The server appends every head it accepts (a write
  record, a device's signed head from `store.heads.put`) to the realm's
  append-only **head log**, a Merkle tree as RFC 6962 builds it (leaf hash
  SHA-256(0x00 || the object's signed bytes, 9.4), node hash
  SHA-256(0x01 || left || right), the empty tree's root SHA-256 of
  nothing; the proofs are RFC 6962's audit and consistency paths,
  verified as RFC 9162 2.1.3.2 and 2.1.4.2, `leaves` named by their leaf
  hashes in hex). A head already in the log is not appended again. The
  log is kept across restarts in the server's database (6.24), one log per
  realm that every instance appends to: an index another instance took
  first is chosen again, a leaf is in the log once, and every instance
  signs the same size and root.
  The server signs a **tree head** `{server, client, realm, size, root,
  time, signature}` with its identity key after every append and at least
  every minute: the composite signature, context `tsm-store-sth-v1`, over
  `lps(server) || lps(client) || lps(realm) || lps(size) || lps(root) ||
  lps(time)` (`size` in decimal, `root` in hex). It answers it with every
  head (`store.heads` `sth`) and every proof.
- **Checking.** A device keeps, per realm (`server/client/realm`), the
  last tree head it verified, the heads it saw and handed over, and the
  split views found (`store-heads.json` in its data directory, no secret).
  At every head it takes: the tree head must be signed by the pinned
  identity key (else `missing`), never smaller than the one verified
  (`rolled_back`), and of the same size only with the same root
  (`inconsistent`); it asks `store.log.proof {from: the size verified,
  to: the new size, leaves}` naming the leaves not yet proven (the served
  write record, the heads it handed over) and checks the consistency proof
  (`inconsistent`) and each inclusion (`missing`). A tree head that passes
  is kept. A head whose file's `tsm.version` differs from its write record
  is refused as a forged head (`denied` `split_view`, 6.4).
- **Gossip.** Devices of a realm exchange their latest verified tree head
  and the signed heads of each vault's newest version they saw over the
  approval link (`storeHeads {realm, sth, heads[]}`, 9.7; at each link
  session's start and when a head changes, once a tree head is verified),
  and hand the server the heads they hear of (`store.heads.put`), so a
  fork shown to two devices meets in one log or one link. A phone has no
  approval link: its heads meet the others' in the server's log only. A received tree
  head of the same size with another root, or one the server proves no
  consistency with, is a split view of the realm (`*`).
- **A conflict** is two signed heads of one vault and version with
  different blobs (`fork`), or a failed check above. It raises the event
  `split_view` in the app (and in the app of every linked device, whose
  service finds the same conflict from the gossip), the audit records it
  (`split_view`), and `status.splitViews` lists it. The device stops
  writing that vault, every vault of the realm for `*` (a `save` is
  refused `denied`, reason `split_view`); reads go on from the last
  version verified (the copy held). The user compares the heads in the
  app and keeps one (`splitView.resolve {store, keep}`), or this device's
  copy (`keep` absent; the only choice for a split view of the realm): it
  is fetched, the split view resolved on this device (the heads of that vault
  forgotten; for `*` the tree head is verified afresh from the next head),
  and the kept file written over every other as a new version.

### 6.22 Deployment setups and how devices reach a server **[D]**

A tsm server runs where its owner chooses, and devices reach it by the way
that setup allows. The choice changes who sees what and who can stop the
service (security.md compares them); it never changes the trust: every
device pins the server's identity key and is admitted by an invitation's
link and code (6.19), on every path.

**The setups:**

| Setup | Where the server runs | Run by |
| --- | --- | --- |
| S1 | an internet-facing host (bigbeast, a VM) | the operator |
| S2 | a public cloud account of the operator | the operator |
| S3 | the client's own cloud account | the client |
| S4 | the client's premises, not reachable from outside | the client |
| S5 | the client's network, the operator's server managed remotely | the operator, at the client |

The **operator** is whoever runs the server; the **owner** (6.16) is
whoever holds the owner key (6.26). In S3 and S4 they are the client.

**The server link key.** Besides its identity key (a signing key) a
server has a **link key**: an X-Wing key pair (ML-KEM-768 with X25519, as
`age` uses it, 6.6), made at its first start (`server-link-key.json`) and
signed by the identity key in the statement `serverKey {server, key,
created, signature}`: the composite signature, context
`tsm-server-key-v1`, over `lps(server) || lp(key) || lps(created)`
(`server` the identity key's fingerprint, `key` the 1,216 public bytes).
`GET /v1/server-key` answers `store.serverKey {identity, serverKey}`. A
device takes a link key only in a statement that verifies under the
identity key it pinned. The link key's ML-KEM-768 and X25519 halves are
the static keys of the end-to-end handshake below; the whole key is the
`age` recipient that admission requests are sealed to (6.23).

**The reach modes.** A `tsm:` locator (6.16) and an invitation link
(6.19) name how a device connects:

| Mode | Path | Locator | Invitation link |
| --- | --- | --- | --- |
| R1 | direct HTTPS to the server's address | `tsm:https://<host>/<client>/<realm>/<vault>` | `tsm-invite:https://<host>/<invitation>?k=…#…` |
| R2 | HTTPS on a VPN or LAN address only; invitations redeemed there | as R1, with the VPN or LAN host | as R1 |
| R3 | an outbound tunnel the server keeps to a relay; devices connect to the relay, end to end encrypted to the server | `tsm:tunnel+https://<relay>/<server>/<client>/<realm>/<vault>` | `tsm-invite:tunnel+https://<relay>/<invitation>?k=…#…` |
| R4 | a third-party tunnel (Cloudflare Tunnel, Tailscale Funnel) in front of the server, end to end encrypted to the server | `tsm:e2e+https://<host>/<client>/<realm>/<vault>` | `tsm-invite:e2e+https://<host>/<invitation>?k=…#…` |
| R5 | no connection at admission: files carried by a person (6.23); later requests by R1 to R4 | as the mode used later | the invitation file of 6.23 |

`<server>` in an R3 locator is the identity key's fingerprint, which is
also the link's `k`: the relay routes by it. A server may serve several
modes at once (R2 for the office, R3 for phones); the locators of one
vault differ only in their prefix, and a device keeps the ones it was
given, trying them in order. Further devices of a client join its realms
by the realm pairing with the client's own devices (9.8 over the LAN, a
relay or a magic-wormhole server), never through the server; they reach
the server afterwards by the modes their locators name.

**The end-to-end stream (R3, R4).** Where something other than the server
terminates the connection (a relay, a tunnel provider's TLS), the device
opens a byte stream to the server and runs a hybrid Noise handshake to the
server link key, under the protocol name

`tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`

with 9.7's symmetric state, nonces and frames (4-byte length, at most
1 MiB). The device is the initiator `i`, the server the responder `r`:

1. Both start with `MixHash` of the server link key's X25519 public key,
   then its ML-KEM-768 public key.
2. **Message 1**, device to server: `e` (32) || `ek` (1,184) || `c0`
   (1,088) || the encrypted payload: `MixHash(e)`, `MixHash(ek)`,
   `MixKey(DH(e, rs))`; `c0` an encapsulation to the server's ML-KEM key,
   `MixHash(c0)`, `MixKey` of its secret; the payload `{"protocol":1}` by
   `EncryptAndHash`.
3. **Message 2**, server to device: `e` (32) || `c1` (1,088) || the
   encrypted payload: `MixHash(e)`, `MixKey(DH(re, ie))`; `c1` an
   encapsulation to the device's `ek`, `MixHash(c1)`, `MixKey` of its
   secret; the payload `{"protocol":1,"server":<fingerprint>}`.
4. **Split** as 9.7: `k1` device to server, `k2` server to device.

The device is anonymous in the handshake: it authenticates inside, by the
store's challenge and session (6.17), exactly as on R1, and checks the
`server` in message 2 against its pin. The transport messages then carry
the HTTP/1.1 exchange of the store API unchanged (requests, answers,
blobs, the `/v1/store/subscribe` upgrade), as a byte stream cut into messages of
at most 64 KiB of plaintext. One stream holds one HTTP connection.

**R3: the outbound tunnel.** A server with `tunnel.relay: tsm:https://<relay>`
and the relay's instance token in its configuration keeps a WebSocket open
to `wss://<relay>/v1/tunnel/<server>/serve` (the token in the
`Authorization` header; pings as the relay's channels, 9.8; reconnect after
1, 2, 4 … at most 60 s). Its first message is the text
`tunnel.register {server, identity, serverKey, time, signature}`: the
composite signature, context `tsm-tunnel-register-v1`, over `lps(server)
|| lps(relay address) || lps(time)`. The relay checks that `server` is the
fingerprint of `identity`, the signature and the statement in `serverKey`,
and that `time` is within 5 minutes; a newer registration of one server
replaces the older. In token mode the relay takes a registration only
with one of its instance tokens (else 401 before the upgrade); devices
need none. It opens at most `relay.tunnels.streamsPerServer` (64) streams
per server at once (close 4429 beyond) and counts every tunnel connection
of an address against `relay.tunnels.opensPerHour` (600). The server
signs for the relay's address as it reaches it, `scheme://host[:port]`
without the default port, which the relay compares with its own
(`relay.publicUrl`, else the address the request came to). A device opens `wss://<relay>/v1/tunnel/<server>`
(no token); the relay answers first with the text
`tunnel.server {server, identity, serverKey}`, which the device checks against its pin
before it sends anything, then joins it to the server's registration as a
**stream**. On the server's WebSocket every binary message is `type`
(1 byte) || `stream` (4 bytes big-endian) || bytes: `1` open (no bytes),
`2` data, `3` close; on a device's WebSocket every binary message is data
of its one stream. The relay carries bytes only: it learns which server,
when and how much, never a client, a realm or content. A server not
registered answers the device's connection with a close (code 4404); the
device reports `unavailable`, reason `tunnel`.

**The server's side of a stream.** The server answers each stream with
the responder's side of the handshake and carries the plaintext to its
own listener on the loopback address, so the store API, invitations
(6.19, the link `tsm-invite:tunnel+https://<relay>/…`) and every later
upgrade (`/v1/store/subscribe`) run through it unchanged; a device opens one
stream per HTTP connection. A request that arrives through a stream is
never one from the loopback address (`owner.loopbackOnly`, 6.18, refuses
it), and the server knows which reach mode it came in by, for the
address it signs its challenge for (6.17).

**R4: a third-party tunnel.** A tunnel provider that terminates TLS sees
what passes through it as plaintext, so the device never sends the store
API to it directly: it opens `wss://<host>/v1/e2e` (a WebSocket the server
answers on its address too) and runs the end-to-end stream above, one
stream per WebSocket, every binary message data. It takes the server link
key from `GET /v1/server-key` through the provider and uses it only when
the identity key there has the fingerprint it expects (the link's `k`, or
its pin) and the statement verifies under it (a forged statement is
refused, `service_impostor`, before anything else is sent). The provider
learns the server's address, when and how much.

The server's `<host>` is its public URL (`relay.publicUrl`, the tunnel's
hostname): a server without one answers `/v1/e2e` with the close code
4404 and makes no `e2e` invitation (`unsupported`, reason `publicUrl`).
It runs at most `relay.tunnels.streamsPerServer` (64) end-to-end streams
at once (close 4429 beyond) and counts every `/v1/e2e` connection of an
address against `relay.tunnels.opensPerHour` (600); behind a provider
every device has the provider's address unless it is a trusted proxy
(`relay.trustedProxies`) whose `X-Forwarded-For` names the device. An
invitation for R4 (`owner.invite.create` `via` `e2e`) has the link
`tsm-invite:e2e+https://<host>/<invitation>?k=…#…`; the first realm's
locator is `tsm:e2e+https://<host>/<client>/<realm>/primary.kdbx`, and an
offline admission answer (6.23) names `reach {via: e2e, address}`.

### 6.23 Offline admission by files (R5) **[D]**

Where a device cannot reach the server when it is admitted (S4 before a
VPN is set up, S5 behind the client's firewall), the redemption of 6.19
runs as two files carried by a person. The trust is the same: the link
secret and the code prove the invitation, the server proves its identity
key, the device makes its keys itself.

1. **The invitation file.** `owner.invite.create` answers the server's
   public identity key (`identity`) and the server link key statement
   (`serverKey`) too; the owner's tool writes
   `<invitation>.tsm-invite` (`tom_secrets_relay invitations create …
   --file`): `{format: "tsm-invite", version: 1, link, serverKey,
   identity}`, handed to the person with the code sent another way. The
   device checks that `identity` has the link's fingerprint and that the
   statement verifies under it: without a connection the fingerprint alone
   could not prove the link key.
2. **The request.** The device (`invite.admission`, 6.15; `tsm invite
   --offline <invitation>.tsm-invite`) checks the file as above, makes its
   approver and slot keys for the realm (kept until the answer in a
   pending file of its data directory, sealed with AES-256-GCM under
   HKDF(K, info `tsm-admission-pending-v1`), so the code is typed again at
   the import), and writes
   `<invitation>.tsm-admission`: an `age` file (6.6, armoured) to the
   server link key's recipient, whose plaintext is the JSON
   `{format: "tsm-admission-request", version: 1, invitation, server,
   device, platform, approverKey {ed25519, mlDsa65}, slotKey, create?,
   created, nonce, signatures, mac}`:
   - the signed bytes are `lps(L)`, `L` = `tsm-admission-request-v1`,
     then `lps` of, in order: `invitation`, `server`, `device`, `platform`,
     `approverKey.ed25519`, `approverKey.mlDsa65`, `slotKey`, `create` (its
     canonical JSON: members sorted, no whitespace; empty when absent),
     `created`, `nonce` (16 random bytes, base64);
   - `signatures`: the new approver key's signature list (9.3) over them,
     proving it holds the key;
   - `mac`: HMAC-SHA-256 under the **proof key** K over them, K =
     HKDF-SHA-256(link secret || the code's normal form, salt
     `tsm-admission-v1`, info empty, 32 bytes).
3. **The import.** The operator imports it on the server (`tom_secrets_relay
   invitations import <file>`, the owner request `owner.admission.import`).
   The server opens it with its link key, checks the invitation is open
   and its own, the proof (a wrong one counts as a wrong code, 6.19: five
   burn the invitation), the signatures and `created` within the
   invitation's validity, then admits the device as 6.19 step 7 does and
   burns the invitation.
4. **The answer.** It writes `<invitation>.tsm-admitted` (answered as
   `owner.admission {invitation, client, device, file}`): an `age` file to
   the device's slot key, whose plaintext is `{format:
   "tsm-admission-answer", version: 1, invitation, server, device, client,
   clientName, realm?, locator, reach, admins, created, identity, mac,
   signature}`: `locator` the first realm's primary, `reach` `{via,
   address?, relay?}` the mode to use, `admins` the client's admin list,
   `identity` the server's public identity key. Its signed bytes are
   `lps(L)` and `lps` of `invitation`, `server`, `device`, `client`,
   `clientName`, `realm`, `locator`, `reach` (canonical JSON), `admins`
   (canonical JSON), `created`, with `L` = `tsm-admission-answer-v1`;
   `mac` is HMAC-SHA-256 under K over them and `signature` the identity
   key's composite signature over them, context `tsm-admission-answer-v1`.
5. **The device imports it** (`invite.import`, `tsm invite --import
   <invitation>.tsm-admitted`, the code typed again):
   checks that `identity` has the link's fingerprint, the signature, the
   proof and the invitation, records the realm and creates its primary at
   its first connection by the mode `reach` names (6.19 step 8).

`vectors/admission.json` pins the proof key, the signed bytes and the
proofs of both files and a wrong code's proof.

### 6.24 Storage kinds **[D]**

A realm's storage (6.16) is one of:

| Kind | Where | Chosen by | Fits |
| --- | --- | --- | --- |
| `local` | the server's disk, `<storage>/clients/<client>/realms/<realm>/` | a client admin | S1, S4, S5 |
| `object` | a bucket: AWS S3 and MinIO (the S3 API), Google Cloud Storage (its JSON API with the workload identity, or its interoperability API) | a client admin, where the owner configured a bucket | S2, S3, S5 |
| `github` | a repository the server reaches with its own token (6.20) | a client admin | every setup with outbound access to GitHub |
| `path` | a directory or NAS share the owner mapped (`owner.realm.map`) | the owner | S4, S5 |

**The `object` layout.** One bucket per server (`storage.object: {endpoint,
bucket, region, pathStyle, credentials}` in the server's configuration),
each realm under `clients/<client>/realms/<realm>/`:

- `blobs/<sha256>`: the blobs (6.17), uploaded there (`PUT
  /v1/store/blobs/...`) and written again with every write that names them
  (so a blob's date says it is in use); a blob no kept version names, an
  upload no write took among them, is deleted once it is an hour old;
- `index/<vault-path>.json`: the vault's kept versions' write records,
  newest first (at most `keepVersions`), replaced only with
  `If-Match: <the ETag read>`, a new vault's with `If-None-Match: *` (on
  Cloud Storage's JSON API `ifGenerationMatch=<the generation read>`, a new
  vault's `ifGenerationMatch=0`), so of
  two server instances on one bucket writing a vault from the same head only
  one wins (the other answers `stale_base`);
- `removed/<client>/<realm>-<time>/`: a realm removed without `purge`.

The server's own state is not in the bucket: its keys stay in its storage
directory, its tenancy (clients, realm table, device lists, invitations)
and secret store in its database (below).
Access is SigV4 with access keys kept in the server's sealed secret store
(`tom_secrets_relay storage object-keys`), or with the credentials of the
AWS role the server runs under (`credentials: role`: an ECS task's or an
EC2 instance's), or Cloud Storage's JSON API with the OAuth access token of
the Google Cloud service account the server runs as, from the metadata
server (`credentials: gcp`: a Compute Engine instance's, a GKE workload
identity's, a Cloud Run service's; no key kept); Google Cloud Storage is
also reached through its interoperability API with HMAC keys. The bucket
policy grants the server's identity alone.
At start the server checks the bucket: a missing bucket, refused
credentials, no kept access keys and a store that ignores conditional
writes (a probe object written twice, the second only when none is
there) stop the
start with what to do; bucket versioning off is a warning (recommended
on, 6.25, B2). Everything in the bucket is ciphertext or a record naming
hashes, sizes, ids and times.

**The database.** A server keeps its tenancy in a SQL database
(`database:` in its configuration): a SQLite file in its storage directory
by default, a MariaDB or PostgreSQL database for several instances. Each
client is a tenant of the server framework's tenancy, its registry row
holding the client's id, name, policy, admin list and state (`active`,
`suspended`, `removed`, `purged`); its realms, device lists and invitations
are rows of that tenant. A request never names the tenant: it is the
client of the device that authenticated (6.17), or of the client admin or
owner whose signature verified (6.18). The same database holds the used
nonces, a change counter, the secret store, the owner proposals waiting
for signatures (6.26) and the realms' head logs (6.21) and audit chains
(6.17). The server migrates it at every start; a
server that finds the files of an older one (`tenancy.json`,
`secrets.json`, `owner-proposals.json`, and a realm's
`logs/<client>/<realm>.json` and `realm-audit/<client>/<realm>.*` at the
realm's first use) takes them in once and keeps them as `*.migrated`.

**Several instances.** Server instances that share one database, one
bucket and the server's keys serve one store:

- each reads the tenancy again whenever another changed it (the change
  counter), so an owner's or client admin's request taken by one holds on
  every other at once;
- a session token is the session's fields under an HMAC keyed from the
  identity key, so a session any instance opened is good at every other,
  and ends when its realm is removed, made again or moved to another
  storage kind;
- a store challenge is recorded in the database with the device's nonce,
  and the database takes each challenge and each signed request's nonce
  once across all instances;
- a blob uploaded to one instance is in the bucket, so the write may come
  to another; the vaults are written safely through the conditional
  writes;
- a change that finds the tenancy changed by another instance since the
  request read it is answered `unavailable` with reason `retry`, and the
  device sends the request again;
- an owner proposal (6.26) is the database's, so any instance lists and
  cosigns it; a cosignature reads, extends and writes it (or deletes the
  one it completes) under a session lock of the database every instance
  takes, and only the instance that deleted it applies the request, once;
- a realm's head log (6.21) and audit chain (6.17) are the database's:
  any instance serves any realm, its devices see one log and one chain.

### 6.25 Backups **[D]**

A backup holds what a restored server needs to serve every client again:
the server's own state (the identity and owner public keys, the clients,
policies, admin and device lists, realm table), every realm's blobs, write
records and head log. It never holds a vault key, a master password, a
GitHub realm's token, the server's or owner's secret keys, or an open
invitation's `w`: they are left out, and a restored server asks for the
tokens again (`store.realm.create`'s token check, 6.20) and has its keys
put back from the owner's emergency sheet. The ways:

| Backup | What | Fits |
| --- | --- | --- |
| B1 | a trusted machine pulls the export over the VPN and commits it to a private repository | S1, S4 |
| B2 | cloud snapshots of the volume, or bucket versioning, plus a copy to another account or region | S2, S3 |
| B3 | the export sealed to the owner's backup recipients, stored anywhere (an object store, a NAS, GitHub, offline media) | every setup |
| B4 | the per-realm GitHub mirror (6.17) | every setup with GitHub |
| B5 | in S5, backups only into the client's storage; optionally a B3 copy to the operator | S5 |

**The export** is a tar archive (POSIX ustar, a member name over 100
characters as GNU tar's long name) whose first member is
`manifest.json`: `{format: "tsm-backup-manifest", version: 1, headerHash?,
server, created, clients, files[{path, size, sha256}]}`, then the files
under `server/` (`identity.pub`, the identity key's public half;
`owner.json`, the owner keys and threshold) and `clients/<client>/`
(`client.json`: name, policy, state, admins; `realms/<realm>/realm.json`,
`lists/<vault>.json`, `heads/<vault>.json` with the kept versions' write
records, `blobs/<sha256>`, `log/leaves.json` the head log,
`log/audit.jsonl` and `log/audit.state.json` the realm's audit). A vault
or list name keeps its folders, every other character outside `A-Z a-z
0-9 . _ ~ -` written as `%XX`, so the export unpacks on every file system.
A `github` realm's vaults stay in its repository: the export holds its
record and lists only. A restore reads the archive or the folder it was
unpacked into, checks every file's hash and refuses an export whose
manifest lists a file that is missing or differs, one made under another
identity key (the server's `keys/` is put back first), and a store that
holds clients. The owner request `owner.backup.run {targets?, sealed?,
recipients?}` (the owner tool's `backup`; one owner key, whatever the
threshold, as it reads the store) takes its snapshot with the server's
writes held back, writes the export into the server's backup folder (its
newest kept, the others removed) and sends it to each target, and answers
`owner.backupInfo` (`sealed` says which kind); `owner.backups` lists the
folder's (`owner.backupList`). The targets:

| Target | Where |
| --- | --- |
| `path:<folder>` | the file in a folder, written beside it and renamed |
| `object:<bucket>/<prefix>` | `<prefix>/<file>` and `<prefix>/last-backup.json` in a bucket of `store.backupObject` (its endpoint and credentials) |
| `git:<repository>` | one commit on `main` that replaces `current/` (the unpacked export) or `current.tsm-backup` (a sealed one) and writes `last-backup.json`; a bare repository on disk (made when missing) or an `https` remote (the token sealed in the secret store) |

A malformed target is refused before the snapshot (`malformed`, reason
`target`); a target that fails is `unavailable` (reason `target`) after the
export is kept. Running them regularly is the operator's own scheduler;
the server records the last backup's time (`/ready`, and the `health`
command's store line), and each target's `last-backup.json` names it. A
restore reads an export file, a folder, `object:<bucket>/<prefix>` or
`git:<repository>`, a sealed one with a backup identity.

**The sealed backup (B3)** is one file `tsm-backup-<created>.tsm-backup`:

1. a **header line**: the canonical JSON `{"created":<time>,"format":
   "tsm-backup","id":<16 random bytes, base64url>,"version":1}` (members
   sorted, no whitespace) and a line feed, at most 1,024 bytes;
2. an `age` v1 file (binary, 6.6) to the owner's **backup recipients**
   (the request's `recipients`, else `store.backupRecipients` in the
   server's configuration: hybrid `age1pq1…` recipients only, the backup
   identities kept on the owner's emergency sheet; none is `malformed`,
   reason `recipients`), whose plaintext is the export, its manifest
   carrying `headerHash`, the SHA-256 of the header line.

The header names nothing about the server or its clients, so wherever the
file lies, it shows only that a backup of some size was made at a time. A
reader refuses a header that is not exactly that canonical line or is not
followed by an `age` file, and after decryption one whose `headerHash` is
not the header's. `vectors/backups.json` pins a header, headers that are
refused, and a manifest.

### 6.26 Who holds the owner key **[D]**

| Option | Holder | How |
| --- | --- | --- |
| K1 | the operator | the owner key made at the first start (6.16), kept on the server or moved to the operator's machine |
| K2 | the client | the client makes the owner key on its own machine and the server is configured with its public key only (`owner.keys`); in S3 and S4 the client is also the operator |
| K3 | both | several owner keys and a threshold, e.g. 2 of {operator, client} (below) |
| K4 | a cloud KMS | the owner key's and the identity key's secrets are kept only wrapped by the cloud's KMS, unwrapped into memory by the server's cloud identity at start and by the owner tool on the server |

**Several owner keys (K3).** The server's owner is a set of owner keys
with a threshold, kept in its storage (`keys/owner-set.json`, at most 8
keys). It is made at the first start from the configuration's
`owner: {keys: [{label, publicKey}], threshold}` (else `owner.publicKey`,
else the owner key the server makes, as a set of one); afterwards a
configuration naming other keys is ignored with a warning in the log, and
the set changes only by `owner.keys.set`. An `owner.request` carries
`signatures` (a list of `{key, signature}`, `key` an owner key's
fingerprint, each the composite signature of 6.18 over the same bytes) in
place of `signature`; a lone `signature` is tried under every owner key,
and a key counts once:

- a request that **reads** (`owner.clients`, `owner.realms`,
  `owner.invites`, `owner.backups`, `owner.proposals`, `owner.audit`) needs
  one owner signature;
- a request that **changes** anything (client create, change, suspend and
  remove, path mapping, invitations, admission, `owner.keys.set`) needs
  `threshold` signatures of different keys; with fewer it is kept as a
  **proposal** for 7 days and answered `owner.proposal {id, body, signers,
  needed, expires}` (with `signerLabels`, `request` decoded, `nonce`,
  `time`, `threshold`, `proposedBy`, `created`); `id` is 16 characters of
  lower-case base32; the time check of 6.18 applies when it is proposed,
  the nonce stays used; the proposals are kept in the server's database
  (6.24), at most 64 at once (one more is `rate_limited`, reason
  `proposals`), and every instance of the server serves them;
- `owner.cosign {id, signature: {key, signature}}` adds one key's
  signature to a proposal (no envelope: the signature over the proposal's
  bytes, `lps(server) || lps(body) || lps(nonce) || lps(time)`, is the
  proof); a key that signed already is refused (`denied`, reason
  `signed`), a proposal that is gone or expired is `not_found`; the
  cosignature that reaches the threshold applies the request and answers
  what it answers (an invitation's code goes to that signer);
- `owner.proposals` lists them, each with its `nonce` and `time` so a
  signer can sign it, for every signer to read what they do
  (`owner.proposalList {owners, proposals}`); an expired proposal is
  dropped;
- `owner.keys.set {keys, threshold}` changes the set, itself needing the
  old threshold, and answers `ok {keys, threshold, droppedProposals}`:
  every waiting proposal is dropped, as its signatures were made under the
  old set; the set never becomes empty, holds no key or label twice, and
  the threshold never exceeds the keys.

A server with one owner key (K1, K2, K4) is a set of one with threshold 1,
and `signature` stands for a list of one. `GET /v1/identity` names the set
(`owners {keys, threshold}`).

The owner tool is the server executable: `tom_secrets_relay owner keygen
<file>` makes a signer's own owner key on that signer's machine; any
request signed with `key=<file>` and sent to `server=<url>` (the server's
words printed to compare); a change with too few signatures prints its
proposal; `owner proposals` and `owner sign <id>` show what a proposal
does, `owner sign <id> --yes` signs it; `owner keys set threshold=<n>
<label>=<public key> ...`.

**K4.** The key files hold the secrets wrapped by the KMS named in the
configuration, `keys.kms: <provider>:<key id>`: `aws:<key id, ARN or
alias>` (AWS KMS `Encrypt` / `Decrypt`, SigV4 with the role the server
runs under or `AWS_ACCESS_KEY_ID`; the region from the ARN, `keys.kmsRegion`
or `AWS_REGION`), `gcp:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`
(Google Cloud KMS `encrypt` / `decrypt` with the workload's service
account's token from the metadata server) or
`azure:https://<vault>.vault.azure.net/keys/<name>[/<version>]` (Key Vault
`wrapkey` / `unwrapkey` with the managed identity, `keys.kmsAlgorithm`
default `RSA-OAEP-256`); `keys.kmsEndpoint` replaces the AWS or Google
endpoint (a private endpoint, an emulator). Each secret (the identity key's,
the owner key's, the server link key's seed) is sealed with AES-256-GCM
under a fresh data key, and only the data key is wrapped by the KMS, bound
to the file's purpose (`tsm-server:<identity|owner|link>`: the encryption
context, the associated data, the framed id); the file keeps
`{version: 2, publicKey, kms, wrappedKey, nonce, ciphertext, mac}`. At
start the server unwraps them into memory; a key file in the clear while
`keys.kms` is set, or a wrapped one without it, stops the start with what
to do, and so does a KMS that refuses: a copy of the server's storage in
another account cannot start, as the KMS refuses its identity.
`tom_secrets_relay keys wrap --kms <provider>:<key id>` rewrites the files
of a server that kept them in the clear, each read back through the KMS
before it replaces the old one. Whoever administers the cloud identity or
the KMS key can use the keys, and the cloud provider is trusted with them.
The server applies the service's process hardening at start (no core
dumps, not dumpable or attachable, its memory locked where the memory-lock
limit allows, swap checked).

### 6.27 Workload machines and enrollment **[D]**

Sections 6.27 to 6.32 are about the machines that **use** secrets: a
service in server mode (6.11) with its key file, run on an isolated
server, in a server group, on a Kubernetes node or in front of serverless
functions. The scenario catalogue
(`tom_secrets_manager/doc/scenarios/catalogue.yaml`) lists every
combination with its steps; the documents and the app's setup assistant
read it.

**Enrollment** is how such a machine gets its device keys into a group
or host record and its key file. The machine always makes its own keys
(identity, approver, slot); no key, key file or token is ever baked into
an image.

| Mode | How | Fits |
| --- | --- | --- |
| E1 | pairing over SSH: `tsm pair --server` (9.8) | a machine a person logs into |
| E2 | offline files over SSH: an enrollment request file out, the sealed key file back | a machine without a path to the store, the relay or the repository |
| E3 | an enrollment token in the deployment: single use, short-lived, bound to a group; an approver approves, unless a policy covers tokens | a machine with persistent state (a token cannot enroll the next image) |
| E4 | platform identity: the machine proves its cloud or Kubernetes identity; a signed enrollment policy names who joins which group | replaced instances, autoscaling, pods |

**The enrollment request** is the JSON `{format:
"tsm-enrollment-request", version: 1, group, device, identity,
approverKey {ed25519, mlDsa65}, slotKey, platform, versions {service,
protocol, state}, created, nonce, proof, signatures}`: `identity` the
service identity public key (6.1), `device` a name (default
`<group>-<4 random base32>`), `nonce` 16 random bytes. Its signed bytes
are `lps("tsm-enroll-request-v1")` and `lps` of `group`, `device`,
`identity`, `approverKey.ed25519`, `approverKey.mlDsa65`, `slotKey`,
`platform`, `versions` (canonical JSON, 6.23), `created`, `nonce`;
`signatures` is the new approver key's list (9.3) over them, so the
machine proves it holds its key. `proof` is outside the signed bytes and
binds to them: the **binding** is the SHA-256 of the signed bytes, in
hex.

**The enrollment bundle** is what a machine is set up from by E2 or E3:
the JSON `{format: "tsm-enrollment-bundle", version: 1, group, keyFile,
approvers [{device, approverKey, slotKey}], relays? [{relay, token}],
readToken?, store? {server, identity, client, realm}, writable?}`,
answered by `group.bundle {group, readToken?}` as `enrollBundle
{bundle}`. `keyFile` is the group key file's locator,
`approvers` the group's approvers' public keys (the machine records them
as the approvers whose signatures it trusts, so a bundle is a trust
anchor and travels like a deployment secret), `relays` the relay servers
whose mailboxes the group uses with their instance tokens, `readToken` a
GitHub token the members read the key file with. `store` names the group's
tsm server a request may be posted to, `writable` that members may write
the control location (so a request may be written there). Neither a member key
nor a secret of the realm is in it. The machine is set up in server mode
(6.11) reading `keyFile`, which has no slot for it until it is a member;
it keeps the request and the bundle's public part in `enrollment.json` in
its data directory, sends the request again every hour until it is a
member, and deletes the file once its key file opens.

It travels by the first of three ways the bundle gives that takes it:

1. **The group's tsm server** when the bundle names one (`store {server,
   identity, client, realm}`; the group was created with `group.create
   {store}` by a client admin): `POST /v1/enroll` with `enroll.request
   {request, client, realm}`, after the server proved its pinned identity
   key, answered `enroll.accepted {id, state}`, `id` the request's id.
   The server checks only the request's own signatures, the client and
   the realm, and keeps it sealed for the client's admins (at most 32
   waiting per client, 32 KiB each, 7 days; 12 enrollment requests and
   status questions per address a minute). The client admins list it
   (`store.enrollments`, 6.17) and answer it (`store.enroll.answer`); the
   machine asks with `POST /v1/enroll/status` (`enroll.status {id}`,
   answered `enroll.state {id, state, groupKeys?}`, `state` `waiting`,
   `approved`, `refused` or `expired`) at most once a minute while its key
   file has no slot for it. Approved, it reads the group key file where
   `groupKeys` names it (its bootstrap rewritten when that is another
   place of the same group's file); refused, it sends nothing more;
   expired, it posts again.
2. **The relay mailbox** of the group's approvers (6.14): a `serverMail`
   of kind `enroll` whose `request` is the request's JSON, put into the
   mailbox of every approver the bundle names, on every relay it names.
3. **A writable group's control location** (`writable` in the bundle, the
   group created with `readOnly: false`): the machine's service writes
   `enroll/<group>/<device>.json` there (the request as `tsm enroll
   --request` writes it) once it runs, with its own token for the
   repository.

A way that fails passes to the next; the request goes again by the same
rule every hour while the machine is no member. E2 writes it as a file
(`tsm enroll --request > <file>`), which an approver imports
(`group.enroll.answer` with the file's text as `request`). An approver
reads its mailboxes, the requests on each group's tsm server and each
writable group's control location at every sync (and when
`group.enrollments` asks), and takes a request only when its own
signatures verify, it names a group the realm's primary keeps (and, from
the control location, the group and device its path names) and, with a
token, the token checks; a refused one is audited (`enrollment_refused`),
answered `refuse` on the server, its file deleted, and the approvers get
the event `enrollment_refused {group, device, reason, message}`. A request
taken waits for an approver: the event `enrollment_needed {group,
request, device, proof, covered, identity?}` (`request` its id, the
first 32 hex digits of its binding), listed by `group.enrollments
{group?}` as `groupEnrollments {requests}` (each with the machine's
identity words and the way it came, `via`); it is answered with
`group.enroll.answer`. An approved machine appears in the group key file
(6.28), which it reads at its next fetch, takes the vault versions seen
from it, and then serves; the answer also goes where the request came
from (the server's `store.enroll.answer`, the control location's file
deleted).

**E3: the enrollment token.** An approver makes one with
`group.token.create {group, ttlMinutes}` (default 60, at most 1,440),
answered once as `enrollToken {token, expires}`:
`tsmenroll1.<group>.<id>.<secret>`, `<id>` 10 random bytes in lower-case
base32, `<secret>` 32 random bytes in base64url. The group key file
records `{id, expires, used}`; the secret's proof key, HKDF-SHA-256(the
32 secret bytes, salt `tsm-enroll-token-v1`, 32 bytes), is kept in the
realm's primary (`.tom-secrets/enroll-tokens/<id>`), never in the group
file, so every approver of the realm can check it and the machines
cannot. The proof is `{kind: "token", token: <id>, mac}`, `mac` the
HMAC-SHA-256 under the proof key over the request's signed bytes. A
token is used once and expires; a used, expired or wrong one is refused
(`denied`, reason `enroll_token`). The group's policy decides whether a
token's request waits for a person (`tokens: "approve"`, the default) or
is taken by an enrollment agent (`"auto"`).

**E4: platform identity.** The proof names its kind and carries the
platform's own evidence; an approver verifies it with tom_core's workload
identity verifiers and matches what it shows against the group's policy.
No token or key is put into a deployment: the machine is started with
`TSM_ENROLL_PROOF=<kind>` and the bundle, and its enrollment mode (the
line `{"proof": "<kind>"}`) makes the proof from its platform; the
service makes a fresh proof every time it sends the request again.

| `kind` | Evidence | Made from | Verified by | Shows | Binding |
| --- | --- | --- | --- | --- | --- |
| `aws-sts` | `request`: a SigV4-signed `sts:GetCallerIdentity` POST with the header `X-Tom-Server-Id: <binding>` among its signed headers, and `X-Tom-Nonce` (16 random bytes, base64url) so that two proofs signed in one second differ | the machine's credentials (`AWS_ACCESS_KEY_ID`, IRSA's web identity, the container's or instance's role), signed for `TSM_ENROLL_AWS_REGION` (default `us-east-1`) | sending it to the STS endpoint of a region the rule names (`regions`, default `us-east-1`; no other host), once, within 5 minutes of its signing | `account`, `arn`, `role` (the assumed role's IAM ARN), `userId` | the signed header |
| `aws-iid` | `pkcs7`: the instance identity document's PKCS#7 signature (the document inside) | the instance metadata service (IMDSv2) | the AWS certificates the rule names (`certificates`) | `account`, `instanceId`, `region` | none: each instance enrolls once, within 10 minutes of the document's `pendingTime`, and never while it is a member |
| `gcp` | `jwt`: the instance or workload identity token, audience `tsm-enroll:<binding>`, format full | the metadata server (`GCE_METADATA_HOST`) | Google's certificates; `aud`, `iss`, `exp` | `project`, `serviceAccount` (its e-mail), `instance`, `zone` | the audience |
| `azure` | `jwt`: an Entra ID token for `api://tsm-enroll` | AKS workload identity when `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` are set (the projected token exchanged at `AZURE_AUTHORITY_HOST` for a token of the pod's own identity), else the managed identity endpoint (`AZURE_CLIENT_ID` for a user-assigned one) | Entra ID's keys, the tenants the rules name; `aud`, `iss`, `exp`; a token without `xms_mirid` (no managed identity's) only by a rule naming its `principal` | `tenant`, `principal` (the object id), `subscription`, `resourceGroup`, `resourceId` (the last three from `xms_mirid`) | none: each token once, within its lifetime |
| `kubernetes` | `jwt`: a projected service-account token, audience `tsm`, living at most 10 minutes | the file `TSM_ENROLL_TOKEN_PATH` (default `/var/run/secrets/tokens/tsm`) | the key set of the cluster's OIDC issuer the rule names (discovered, or the rule's `jwks` for an issuer that cannot be reached) | `issuer`, `namespace`, `serviceAccount`, `pod`, `podUid` | none: each token once, within its lifetime |

A proof whose evidence does not verify, that was presented before, or
shows an identity no rule of the policy matches, is refused (`denied`,
reason `enroll_policy`), and so is a request while the group has
`maxMembers` active members or once the policy has expired; a platform
that cannot be asked is `unavailable`, reason `platform`. A request sent
again while it waits is not verified again.

**The enrollment policy** is a signed object `tsm-enroll-policy-v1`
(9.4): `{id, group, issuer, created, expires?, rules, tokens, agents,
maxMembers, confirm, staleAfter, signatures}`. `rules` is a list of
`{platform, match, proofs?, regions?, certificates?, jwks?}`: `match`
names the identity values to accept, every one equal to what the proof
shows (`aws` `account` (required), `role`, `arn`, `region`,
`instanceId`; `gcp` `project` (required), `serviceAccount`, `instance`,
`zone`; `azure` `tenant` (required), `principal`, `subscription`,
`resourceGroup`, `resourceId`; `kubernetes` `issuer` and `namespace`
(required), `serviceAccount`), `proofs` the AWS proofs taken (default
both; `aws-iid` only with `certificates`), `regions` the STS regions
asked, `certificates` AWS's PEM certificates for instance identity
documents, `jwks` a cluster's key set. `tokens` is `approve` or `auto`,
`agents` the approver key ids that may add members under it (default the
signing device's), `maxMembers` the group's size, `confirm` whether a
person confirms each enrollment it covers (default false when every rule
is Kubernetes or the group autoscales, true otherwise), `staleAfter` the
seconds a member it admitted may go unseen (default 86,400, at least
3,600). An approver sets it with `group.policy.set {group, policy?:
{rules, maxMembers, expires?, tokens?, agents?, confirm?, autoscaling?,
staleAfter?}}` (`tsm groups policy`, the app's Enrollment policy); the
service signs it with its approver key and writes it into the group key
file; without `policy` it is removed. Every approver verifies it under
the realm's approvers before it acts on it.

An **enrollment agent** is a device whose approver key a policy names: it
may add members that match the policy, and nothing else (no grant, no
vault, no other group); it is how a group grows while no person is there
(an always-on approver machine). A request the policy covers is admitted
by an agent at once unless `confirm` is set, also a token's under
`tokens: auto`: audited `enrolled:policy` and told with the event
`enrollment_admitted` (`{group, device, policy, proof, identity?}`); the
member's entry records
`byPolicy {policy, proof, principal}`. Otherwise, and on a device that is
no agent, it waits for a person in `group.enrollments` with `covered`,
`policy` and what the proof showed (`identity`). The new member records
`enrolled:policy` (the group, the policy, the proof and the principal) in
its own audit when it first opens the group key file; its approvers take
it with its audit and raise a first-use alert (7.8).

**Members that leave.** On every refresh an agent removes the members the
policy admitted whose audit has not reached it for `staleAfter` (counted
from their admission while none came): the group key file is written
without their slots, the device is revoked (6.13), the removal is audited
(`member_stale`) and told (`group_member_stale {group, device}`). A
terminated instance or a deleted pod is gone from the group within a day
by default; a member a person admitted is never removed this way.

### 6.28 Server groups **[D]**

A **server group** is the set of machines that run one service (every
instance of an application server). Its members share one key file, its
grants and its pins, so a new member serves at once and none is trusted
alone.

- **The group key file** `hosts/groups/<group>.tsmx` in the group's
  control location (6.14) is a format-2 outer file (6.6) sealed to every
  member's own slot key and the approvers' slot keys, its path bound in.
  Its content is the signed object `tsm-groupkeys-v1` (9.4) `{group,
  version, writer, written, members, vaults, grants, pins, versionsSeen,
  policy, releaseKeys, tokens, approvers, server, config, moved?,
  signatures}`: as a host's key file (6.10; `server` its read-only
  setting, relays and read token, 6.14; `moved` a pointer, below), with
  `members` (each `{device, identity, approverKeyId, slotKey, slotKeyId,
  added, addedBy, state, versions, token?, byPolicy?}`, `byPolicy` how a
  policy admitted it, 6.27), the grants of
  the group, `pins` (the program pins of its grants, each `{grant, state,
  next?, by, at}` or `{grant, removed: true, next?, by, at}`, `next` a
  version approved ahead (6.31), the newer write winning in a merge; a
  server's key file holds `next` entries alone), `versionsSeen`
  (the highest version seen of each vault, 6.8), the enrollment policy,
  the release keys and the tokens' ids. It is signed by an approver; an
  enrollment agent signs only a version that adds members its policy
  covers.
- **Trust the group, never a member.** The approvers sign the member list
  as `tsm-groupmembers-v1 {group, version, members, approvers, written,
  writer, signatures}`; a device or a function that talks to a member (a
  gateway, 6.30) pins the group's approver keys and accepts any member
  the newest statement lists, so adding or replacing a member changes no
  pin.
- **Grants per group.** A grant whose host is `group:<group>` holds on
  every member, for a program by hash (`pin` `hash`) or by signer (6.31).
- **Members** are added by an approver (`group.enroll.answer`) or by the
  policy's agent, removed one by one (`group.member.remove`, the file
  written again without their slots), and declared compromised one by one
  (6.13). Members never approve anything: their approver keys sign only
  their own requests, waiting lists and audit heads.
- **A fresh member** takes the pins and the vault versions from the group
  file, never from its first use (6.8), so a new instance cannot be handed
  an older vault or an unpinned program: it raises its versions seen to
  `versionsSeen` each time it reads the file, before its vaults open.
- **The pins of the group's grants** are the approvers': an approver writes
  a grant's pin when it answers a member's published request "for every
  member" (the member's measured state of the file the grant pins, the
  request's `pinned`, 7.5; a grant the group holds already for that
  program, secret and decision gets the pin, not a twin), or by hand
  (`group.pin.set {group, grantId, state?, remove?}`, answered `ok
  {version}`; refused `malformed` reason `pin` for a grant the file does
  not hold or a state that is not `<sha256>[ folder:<sha256>]`). A member
  compares a group grant's pin with the group's pin as well as with one it
  recorded itself (a release statement, 6.31); one holds and it holds. A
  member never records a group grant's pin at its first use: on the
  `production` profile a group grant without a pin from the group or the
  member asks (its request is published with `pinned`); a development
  profile keeps the first use.
- **Members as cattle.** A member a policy admitted (E4) that is replaced
  by a new one (a terminated instance, a deleted pod) is never pinned by
  anybody: clients pin the group's approver keys (above), grants name the
  group, pins and versions come from the group file. Its approvers show
  the replacement, not a gap: `audit.hosts` names for an old member
  `replacedBy`, the first active member a policy admitted after the old
  one's audit last came whose own audit reaches the approver (then no lag
  alert, 7.7), and for the new one `replaces`; its audit chain is its own
  and starts at its enrollment record (`enrolled:policy`). The stale
  member is removed and revoked after the policy's `staleAfter` (6.27).
  A member declared compromised is never replaced this way.

- **Pairing into a group (E1).** `pair.record` with `record.group` (and
  `serverMode`) adds the paired server to the group key file as an active
  member; the pairing's server bundle names the group key file as its
  key file.
- **A member's grants.** An answer in the approval watch (7.5) with
  `forGroup: true` writes a lasting grant for `group:<group>` into the
  group key file, pinned by the program's hash; the prompt offers "for
  every member of `<group>`". A member's own lasting grants are written
  for it alone, into the group key file too.
- **Removing a member** is a device change (`device.change` revoke, 6.13,
  or `group.member.remove`): it is marked `removed` (or `compromised`),
  its grants go, and the file is written again without its slot; a
  compromised member's report offers the guided rotation of the group's
  vaults. A removed member's key file no longer opens (`no_slot`).
- **A member's own token.** Each member may read with a fine-grained
  GitHub token of its own, `tsm-<device>` (`group.member.token.set`):
  checked as a server's is (6.14: it reaches the repositories of the
  group's vaults and its control location, never the primary's; for a
  read-only group it cannot write unless `allowWrite`), and kept in its
  member entry as `token {sealed, set, expires?, readOnly, writes?,
  repositories?}`: the token itself in `sealed`, an `age` package to that
  member's slot key alone, its reach in the clear. A member reads with its
  own token before any other. Once every active member has one, the group
  file's vault entries carry no token of the primary's list; a member
  added without one brings them back. The approvers' reminders
  (`server_token`, key `server-token:<device>`) and a compromised member's
  report name the member's token.
- **A group's control location** is chosen when the group is created and
  moves as a server's does (6.14, `group.control.move`): the file is
  written at the new place first (one version above the pointer), the
  group's record names the old file, and the old file becomes the pointer
  `moved` (no vault, no member token), sealed to every active member and
  the approvers. Each member follows it at its next fetch without
  enrolling again (its `bootstrap.yaml` names the new place) and reports
  the new place with its audit (`control_followed`, 7.7) or over the
  approval link (`hostState.control`); once every active member did, the
  approver deletes the pointer. A move is refused while a member's own
  token does not reach the new control repository
  (`token_missing_repository`, `details.members`). `group.create` for a
  group that exists is refused (`exists`).
- **Who signs a key file.** A member is a device of the realm, but only
  an approver that is no server and no group member is trusted as the
  signer of a server's or a group's key file.

The approver requests: `groups.list` (answered `groups`),
`group.create {group, control?, layout?, vaults?, readOnly?, relays?,
store?}`,
`group.vaults.set {group, vaults}`, `group.members` (answered
`groupMembers`), `group.member.remove`, `group.policy.set`,
`group.token.create`, `group.bundle` (answered `enrollBundle`),
`group.enrollments` (answered `groupEnrollments`), `group.enroll.answer`,
`group.releaseKey.set {group, keyId, key?, scope {programs, expires?}?,
remove?}`, `group.pin.set {group, grantId, state?, remove?}` (above)
and `group.release.publish {group, release}` (6.31; answered `ok
{version}` and `ok {path}`; 6.15's realm member applies),
`group.member.token.set {group, device, token?, allowWrite?, check?,
clear?}` (the token sealed under the bundle key, 6.4; answered `ok
{version?, repositories, readOnly, expires?, beyond?}`),
`group.control.move {group, control, layout}` (answered `ok {version}`)
and `group.profile {group, profile, password?}` (6.12: the profile every
member takes, a statement for `group:<group>` in the group's key file
signed by this device, the vaults it may not serve taken off in the same
write; a development profile with the master password typed again; tsm
only where command-line approvals are on; audited `security_profile` with
the reference `profile:group:<group>=<profile>` and told as the event
`security_profile` naming the group's host; answered `ok {profile,
version, removed?}`). `group.vaults.set` naming a vault the group's
profile may not serve is refused (`denied`, reason `profile`).
`groups` names per group its `layout`, `readOnly`, its members'
security profile (`profile`), whether its members
may seal their state (`sealedState`, 6.31), its release keys
(`releaseKeys [{keyId, programs, expires?, addedBy?}]`), its grants'
pins (`pins [{grantId, state, by?, at?}]`), its tsm server
(`store {server, client, realm}`, 6.27), the repositories a member's own
token must reach (`tokenRepositories`) and a move in progress (`move
{from, followed}`); `groupMembers` a member's own token's reach
(`token`), never the token. `tsm` sends them with the master password
where a request changes the group (`group.create`, `group.vaults.set`,
`group.token.create`, `group.member.remove`, `group.member.token.set`,
`group.control.move`) and only where command-line approvals are on for
`group.enroll.answer`.

### 6.29 Delivery to Kubernetes **[D]**

A cluster runs the service in one of four ways; the catalogue says when
each fits.

- **K-A, the node service.** A DaemonSet runs the service in server mode
  on each node (a group member, enrolled by E4 with the node's identity).
  Pods reach it through a hostPath socket
  (`/run/tsm/client.sock`, mounted read-only into the pods that may use
  it). It identifies the caller from the peer process: its cgroup gives
  the pod UID and the container, and the kubelet's pod list (`/pods` on
  the node's authenticated port, read as `nodes/proxy` `get`) gives the
  namespace, the service account, the pod's name and the container's
  image digest (`identity.pod`, 7.1). A grant's subject is `k8s
  <cluster>/<namespace>/<serviceAccount>`, optionally followed by
  `image <digest>` and `exe <path>`, the path optionally pinned to its
  file's hash (`exe <path> sha256:<hex>`, 7.3); a Sigstore signer of the image
  (`signer <identity>`, 6.31) is not built. A pod whose service account
  no grant names is refused when it connects and at every request
  (`denied`, reason `pod`), without a prompt; a pod the kubelet does not
  know, or whose container it does not name, is refused (`denied`, reason
  `unidentifiable`). The pods' socket is a second client endpoint the
  node service binds beside its own runtime directory (`TSM_NODE_SOCKET`,
  folder 0755, socket 0666); its admin endpoint and ssh-agent stay root's
  alone. Root on the node can pose as any pod on it: the node service
  separates pods from each other, never from the node.
- **K-B, the CSI provider.** The node service also serves the Secrets
  Store CSI driver's provider interface (`v1alpha1.CSIDriverProvider`,
  `Version` and `Mount`, gRPC on the Unix socket `tsm.sock` in the
  driver's provider folder, mode 0600, `TSM_CSI_SOCKET`). A
  `SecretProviderClass` of provider `tsm` names the values in its
  parameter `objects`, a YAML list of `{ref, field?, path, mode?}` (`path`
  relative without `..`, each once; `mode` octal; at most 64). The driver
  passes the pod's name, namespace, UID and service account
  (`podInfoOnMount`) and its service-account token for the provider's
  audience (`tokenRequests`, default `tsm-csi`); the provider checks the
  token by TokenReview or against the issuer's key set and refuses one
  naming another pod or service account, asks the kubelet for the pod
  (`unidentifiable` when it does not know it or names it otherwise; its
  image digest the one every container pins in its spec, else the one
  every container runs, else none), and reads the values as the pod
  through a client session inside the service: the same `k8s` grants,
  `pod` and `image` refusals and audit as K-A, the identity of kind `csi`
  naming no program, so a grant with `exe` never covers a mount. A mount
  is all or nothing; a refusal is the gRPC status `PERMISSION_DENIED`
  (`UNAVAILABLE` while locked or unreachable) with the reason, shown in
  the pod's events. The driver writes the files into the pod's tmpfs
  mount and calls `Mount` again at each rotation. The values are then
  files in the pod.
- **K-C, a sidecar per pod.** Each pod runs its own service in server
  mode beside the application, a native sidecar (an init container with
  `restartPolicy: Always`, ready before the application), enrolled by E4
  with the pod's service-account token: one member per pod, its state in
  the pod's memory; a member whose audit stops for the policy's
  `staleAfter` is removed. With `TSM_KUBERNETES_SIDECAR=1` the service
  names its pod from the downward API (`TSM_POD_NAME`,
  `TSM_POD_NAMESPACE`, `TSM_POD_UID`, `TSM_POD_SERVICE_ACCOUNT`) and binds
  the pods' endpoint in an `emptyDir` only its pod mounts (a folder of
  root's, 0755, the socket 0666); every peer is that pod, whatever user it
  runs as (identity kind `pod`, `container` `(pod)`, no program, no image
  digest), so the same `k8s` grants decide and a grant limited to a
  program or pinned to an image never names it. The sidecar runs as root
  without capabilities and the application as another user, which checks
  the endpoint as a node service's (`TSM_NODE_SERVICE=1`, 3.3).
  Strongest separation between pods, highest cost: one member and one
  enrollment per pod.
- **K-D, sync into Kubernetes Secrets.** A controller (a group member in
  server mode, `tsm sync --to kubernetes --namespace <ns>` beside the
  service in one pod) writes chosen values into `Secret` objects. Nothing
  is synced unless the entry asks: its field `tsm.sync.kubernetes` names
  the Secret (`<namespace>/<name>`), `tsm.sync.kubernetes.keys` its keys
  (`key=Field,...`, default `value=Password`). The service decides
  (`sync.plan`): an entry outside a `development` vault (a production
  secret) only under a sync exception the approvers signed, a grant
  `k8s-sync <cluster>/<namespace>` naming that one reference, `allow`,
  with an expiry; without one it is refused (`production`), audited
  `denied:production`. `tsm` writes through tom_core's Kubernetes secrets
  provider with the controller's service account: each Secret labelled
  `app.kubernetes.io/managed-by: tom-secrets-manager`, annotated
  `tom-secrets-manager/reference` and `tom-secrets-manager/version` (the
  entry's last modification); a labelled Secret no entry asks for any
  more is removed; a Secret of that name it did not write is never
  touched. A written value is audited `synced`, and tsm's audit ends
  there. **Warning:** every reader of those Secrets (RBAC `get secrets`,
  etcd and its backups, anyone who can create a pod in the namespace)
  reads them. Only for programs that cannot read anything else.

### 6.30 Delivery to serverless functions **[D]**

- **L-A, derived credentials only.** The function uses its own platform
  role; where it needs a short-lived credential tsm derives (5.2), a
  gateway or the build derives it. No long-lived secret reaches the
  function.
- **L-B, the network gateway.** A service in server mode, a member of a
  group, exposes a **network client endpoint** on HTTPS inside the VPC
  (`TSM_GATEWAY_LISTEN`; HTTP/2 and HTTP/1.1 by ALPN), beside its local
  sockets. A function first opens a session: `POST /v1/session` with
  `gateway.auth {proof, nonce}`, `proof` a platform identity proof (6.27;
  `aws-sts`, `gcp`, `azure`, `kubernetes`) whose binding is the SHA-256
  (hex) of `lps("tsm-gateway-v1") || lps(the gateway's group) || nonce`; the
  gateway verifies it against its trust rules (`TSM_GATEWAY_TRUST`: rules
  in an enrollment policy's form, the accounts, projects, tenants and
  clusters it takes), maps the identity to a subject
  (`aws:<account>:<role>`, `gcp:<project>:<email>`,
  `azure:<tenant>:<objectId>`, `k8s:<cluster>/<namespace>/<sa>`) and
  answers `gateway.session {token, expires, subject, identity, group, tls,
  signature}`: a session token (15 minutes), its own identity key, the
  approvers' member statement (`tsm-groupmembers-v1`, written with every
  group key file, 6.28), `tls` the SHA-256 (hex) of the TLS certificate it
  serves, and its composite signature, context `tsm-gateway-v1`, over
  `nonce || lps(subject) || lps(token) || lps(tls)`. The function checks the
  statement against the group's approver keys it was configured with
  (public keys, safe in a deploy configuration), that it names the
  signer's identity fingerprint as an active member, the signature against
  that identity key, and that the connection's certificate is `tls`; from
  then on it talks over no other certificate, so a man in the middle or a
  load balancer ending TLS gets no token (a balancer passes TCP through;
  several members serve one configured certificate). Then every `POST
  /v1/client` carries one client-endpoint request (`get`, `getMany`, 5.2,
  5.3, unchanged) with `Authorization: Tsm <token>` and is answered with
  the message the client endpoint answers, over a client session inside the
  service whose identity is the subject: grants name it as `gateway
  <subject>` (and such a grant names nothing else), the profiles,
  development vaults, rate limits and audit are the client endpoint's. A
  call no grant covers waits for an approval when the function asks to wait
  (`wait: true`); otherwise it is sent with `timeoutMs` 0, which the client
  endpoint answers at once with `denied` reason `approval_needed`, no
  prompt. A replayed AWS proof or GCP token (both bound to the nonce) is
  refused; an Azure or Kubernetes token, which the platform hands out again
  for a while, may open several sessions until it ends. Errors are the
  protocol's `error` with an HTTP status (400 `malformed`, 401 `denied`
  reason `session`, 403 `denied` reason `identity`, 429 `rate_limited`, 503
  `unavailable`). A warm session answers from memory; the target for a cold
  function, from its first request to a value, is under 30 ms inside the
  VPC (one TLS handshake and one platform verification).
- **L-C, a sealed bundle at deploy.** At deploy time a program with a
  grant (a CI job's `tsm bundle`, with command-line approvals or a grant
  for its identity) reads the values and writes a **bundle**
  (`secrets.tsmb`): a header line, the canonical JSON `{created, expires,
  format: "tsm-bundle", id, kms {provider, key}, nonce, version: 1,
  wrappedKey}` and a line feed, then AES-256-GCM (ciphertext, then the
  16-byte tag) of the plaintext under a 32-byte data key, with the header
  line as associated data. The data key is wrapped by the cloud KMS key the
  header names, bound to the data key's id `tsm-bundle:<id>` as tom_core's
  key-encryption keys bind it: AWS KMS `Encrypt` / `Decrypt` with the
  encryption context `{"tom-data-key": "tsm-bundle:<id>"}`, Google Cloud
  KMS `encrypt` / `decrypt` with it as the additional authenticated data,
  Azure Key Vault `wrapkey` / `unwrapkey` of the frame `len(id) || id ||
  key`, zero-padded to a multiple of eight bytes. The KMS key's policy lets
  only the function's role decrypt (an AWS key policy may condition on
  `kms:EncryptionContext:tom-data-key`). `id` is 16 random bytes in
  unpadded base64url, `nonce` 12 bytes in base64, the times
  `YYYY-MM-DDTHH:MM:SSZ`, `expires` at most a year after `created`. The
  plaintext is the canonical JSON `{created, subject, values: [{ref, value,
  version[, encoding: "base64"]}]}`: `created` the header's, `subject` the
  function it was sealed for, `ref` a reference as it was asked for with
  its field after a `#` (`team/Db/Main#UserName`), `version` the entry's
  last modification and the store file's revision, `encoding` only for a
  binary value (`value` then its base64). At start the function unwraps the
  key (one KMS call) and decrypts (`TomSecretsBundle.open`). The values are
  fixed at deploy: a rotation needs a new bundle and a redeploy, and an
  expired bundle is refused.
- **L-D, sync to the cloud's secret store.** A group member in server mode
  runs `tsm sync --to aws-secrets-manager | aws-ssm | gcp-secret-manager |
  azure-key-vault --name <name>` and writes chosen values into that store
  through tom_core's writable providers, where the function reads them
  with its role. As for K-D (6.29), nothing is synced unless an entry asks
  (`tsm.sync.<store>` names the secret there; `tsm.sync.<store>.keys` makes
  it a JSON object of fields, else it is the Password alone), the service
  decides (`sync.plan`), and a production secret is synced only under a
  sync exception, a grant `cloud-sync <store>/<name>` naming its one
  reference, `allow`, with an expiry. Each secret written is tagged
  `tom-writer: tom-secrets-manager` and `tsm-version` (the version in
  milliseconds since the epoch) and, where the store's tags take it,
  `tsm-reference`; the controller deletes the secrets it tagged that no
  entry asks for, and never touches a secret of the same name another
  writer put there. The cloud store's access control is then the guard:
  the account's administrators read the values too, and tsm's audit ends
  at the write (`synced`).

`vectors/workloads.json` pins a bundle's and sealed state's header, what
a reader takes from them, and headers that are refused.
`vectors/serverless.json` is what a function's library in any language is
checked against: a composite ML-DSA-65 + Ed25519 signature and the ones
that must not verify, an approver's member statement, `gateway.session`
answers with the outcome a function's check reaches (accepted, or refused
for its reason: `format`, `group`, `member`, `signature`, `tls`,
`expired`), an `aws-sts` proof as SigV4 writes it for fixed inputs, and a
bundle of each KMS provider with the fake KMS's answer for its wrapped key
(Azure: the frame the vault answers), the values it holds, a changed copy
and the time after its expiry.

### 6.31 Updates without pairing again **[D]**

A new image, a new service version or a new program version must not
need a person to pair again. What an update would lose, and how each case
keeps it:

**State.**

- **A state volume** (the default for long-lived machines): everything a
  device keeps lies below one folder, `TSM_STATE_DIR` (`/var/lib/tsm` in
  the images): the data directory (the bootstrap, the identity key file
  where it is a file, the device container with the trust material and the
  vault versions seen, the audit chain) and `tsm`'s pins (`config/`). A new
  image that mounts it is the same device. `tsm doctor --state` refuses a
  state directory on a container's own layer (overlay, aufs, the root of a
  container) or in memory (tmpfs, ramfs), unless `--ephemeral` says that is
  meant; the node image runs it before it starts.
- **Sealed state** (an instance replaced as a whole, an autoscaling group
  without volumes; offered only where an approver turned it on for the
  group: the group key file's policy `sealedState: true`, set with an E4
  policy): `state.seal {to, store, kmsEndpoint?, remove?}` (answered `ok
  {bytes?}`; refused `denied` reason `sealed_state_off` where the group
  does not allow it) seals the member's data directory now and again
  whenever it changed (checked every 30 seconds, and once more at the lock
  or stop), keeping the place in the data directory's `sealed-state.json`.
  The file is a header line `{created, format: "tsm-sealed-state", id, kms
  {provider, key}, member, nonce, stateVersion, version: 1, wrappedKey}`
  (canonical JSON) and the AES-256-GCM sealed archive with the header line
  as associated data, the data key wrapped by the cloud KMS bound to
  `tsm-sealed-state:<member>` as a bundle's key is bound (6.30). The
  archive is the canonical JSON `{files: [{path, mode, data}]}` of the
  data directory without the offline cache, the service's logs and lock
  files. Stores: `file:<path>`, `s3://<bucket>/<key>` (path style, SigV4),
  `ssm:<name>` (Parameter Store, at most 8 KB) and
  `k8s-secret:<namespace>/<name>` (at most 1 MB). `status.sealedState
  {allowed, to, store, sealedAt?, bytes?, error?}`. The next instance
  restores it at start into its empty data directory with its own cloud
  identity (`tsm start --state-from <store>`, the service executable's
  restore mode `{stateRestore: {dataDirectory, from, endpoint?}}`): never
  over a data directory that holds a state, refused for another identity
  (`kms`), a changed file (`sealed`) or a newer state (`state_version`).
- **Cattle**: members that keep no state and enroll again by policy at
  every start (E4); the old member is removed after the policy's
  `staleAfter`, and the approvers show it replaced, not silent (6.28).
- **A fresh member** takes the pins of the group's grants and the vault
  versions from the group file (6.28); it records no pin at its first use
  on the `production` profile.

**Program updates.**

- **Release statements.** An approver registers a **release key** for a
  group (`group.releaseKey.set {group, keyId, key, scope {programs,
  expires?}}`, kept in the group key file's `releaseKeys` as `{keyId, key,
  scope, added, addedBy}`): an approver-key pair (9.2) kept by the
  release pipeline, `programs` the path patterns it may speak for (`*`
  within a path segment, `**` across). A release is the signed object
  `tsm-release-v1` `{id, scope?, program, platform, version,
  previousHash?, hash, released, releaseKey, signatures}` (9.4): `program`
  the deployed path (or a pattern inside the key's scope), `platform`
  `<os>-<arch>` (`linux-x64`, `macos-arm64`, `windows-x64`), `hash` the
  new version's pinned state as 7.3 records it (the file's SHA-256, or
  `<sha256> folder:<sha256>` with its folder), `previousHash` the one it
  follows (absent: any), `scope` informative (`group:<group>`). An
  approver publishes it (`group.release.publish`, refused `denied` with
  reason `release_scope`, `release_unknown_key`, `release_signature`,
  `release_expired` or `release_format`) into the group's control location
  (`releases/<group>/<id>.json`), where the members read it at each
  refresh of their key file. A member takes a statement only when a
  release key of its key file signed it with both algorithms, the key has
  not expired and its scope covers the program; a refused one is logged
  and audited (`release_refused:<reason>`). A statement that names
  further digests (`images`, an image release below) is signed as
  `tsm-release-v2`, whose signed members end with `images`, and is
  verified only under that label: a digest added to a statement after it
  was signed breaks its signatures (`release_signature`). A statement
  without `images` stays `tsm-release-v1`. When a grant's pin no longer
  holds (7.3), a taken statement for that program on this platform whose
  `previousHash` (if any) is the recorded state's and whose `hash` is the
  program as it is now carries the grant: the new state becomes the
  grant's recorded pin, audited (`release`, refs `program`, `version`,
  `release`, `releaseKey`), and the value is served. Where the folder is
  pinned too (a folder the user can write), only a `hash` naming the
  folder carries it. A release key cannot add a grant, widen one, or
  speak for another program; removing it from the key file stops its
  statements at the members' next refresh. `tsm release keygen` and
  `tsm release sign` (the pipeline; the key made and the statement signed
  by the service executable's helper mode) and `tsm release keys
  add|remove|list` and `tsm release publish` (an approver) are the
  command line.
- **Enclave releases.** A statement with `platform` `nitro` is an enclave
  release (6.11): `program` the enclave image's name
  (`tom-secrets-enclave`), `hash` its PCR state and `previousHash` the one
  it follows; it carries no grant's pin, it gives a group's approvers the
  next image's measurements (`group.enclave.set {release}`).
- **Image releases.** A statement with `platform` `oci` is an image
  release: `program` the image repository (`registry.example/web-api`, or
  a pattern the key's scope covers), `hash` the new image digest
  (`sha256:<hex>`), `previousHash` the digest it follows, `images` the
  further digests of the same build (the per-platform manifests of an
  index), signed with the rest (`tsm-release-v2`). A pod's grant pinned to an image digest (`k8s ... image
  <digest>`, 6.29) whose pod now runs another image is carried when a
  taken image release of the pod image's repository names the grant's
  digest (or the digest a release recorded before) as `previousHash` and
  the new digest as `hash` or in `images`: the new digest becomes the
  grant's image pin on that host, audited `release` (refs `image`,
  `digest`, `version`, `release`, `releaseKey`), and the value is served;
  otherwise the request is refused `image` as before.
- **Hosts outside a group.** A server with a key file keeps its release
  keys in its key file (`releaseKeys`) and reads its statements from
  `releases/<host>/` in its control location; any other host (a desktop,
  a host whose grants live in `tsm.grants/<host>`) has them in the primary
  (`.tom-secrets/release-keys`, an entry per host holding the keys as a
  group key file does) and reads `releases/<host>/` beside the primary, at
  every unlock, refresh and save of the primary. An approver writes them
  with `host.releaseKey.set {host, keyId, key?, scope {programs,
  expires?}?, remove?}` (answered `ok {where}`, `key file` or `primary`;
  a group member is refused: its group's keys hold) and
  `host.release.publish {host, release}` (answered `ok {path}`; refused
  `denied` with the reasons of `group.release.publish`). `releaseKeys.list` (answered `releaseKeys
  {keys, published, taken}`) lists every release key the approver can read
  (each naming its `group` or `host`) and the statements of the last 90
  days: published from this device and taken by the hosts whose audit it
  holds.
- **[D] Every host of the realm.** `host` `*` names every host whose
  release keys live in the primary: the keys of the entry `*` of
  `.tom-secrets/release-keys` and the statements in `releases/_all/`
  count on each of them beside its own. A release key for `*` speaks for
  a tool the workspace builds and every device runs; like any release key
  it only carries a pin a grant already has, never adds or widens one.
- **[D] A tool the workspace builds** (a program of `tom_binaries`, such
  as `deploykit`): the recommended pin (decision 104). Its grants stay
  pinned by hash, as the prompt writes them, and each build is carried to
  its new hash by a release statement of the workspace's release key:
  1. Once: `tsm generate <store>/<path> --kind release-key --purpose
     <why>` makes the key inside the vault (5.10; an approver confirms),
     and `tsm release keys add --all-hosts --public <its public half>
     --program '**/tom_binaries/tom/*/<tool>/<tool>'` registers it for
     every host (a pattern per tool, or `**/tom_binaries/**` for all).
  2. Each build: `tsm release sign --key-ref <the entry> --file <the
     binary> --program '<the pattern>' --version <v>` signs the statement
     (the key read by `tsm`'s own `get`, decided by its grant and audited
     with the purpose `sign release <id>`, handed to the service
     executable's helper mode and never written to a file), and `tsm
     release publish --all-hosts <statement>` publishes it.
  3. At each host's next refresh the statement carries the grant to the
     new build (audited `release`). A build the key did not sign, anyone
     else's, has no statement: its pin does not hold and it is asked
     about.

  The signer pins below check an operating system's or an image's
  signature; a workspace binary on Linux has none, an ad-hoc signed macOS
  binary's signature names only its own hash, and a self-signed
  code-signing certificate would have to be trusted on every machine. A
  release statement works the same on every platform, and its key stays
  in the vault.
- **Signer grants.** A grant's `pin` may be `signer:<kind>:<value>`
  instead of a hash (7.3): any build of the program the signer signed is
  covered, the signature checked by the service itself, nothing recorded.
  `macos-dr` is a designated requirement (`anchor apple generic and
  certificate leaf[subject.OU] = "76GL2352WM"`, or a self-signed
  certificate's `certificate leaf = H"<sha1>"`), checked with
  `SecStaticCodeCheckValidity` on macOS. `authenticode` is the publisher's
  certificate subject (an X.500 name as `CertGetNameStringW` writes it)
  and the SHA-1 thumbprint of the chain's root, `<subject>;root=<sha1>`,
  checked on Windows with `WinVerifyTrust`
  (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, revocation checked along the
  chain but the root): the signature valid and trusted, the signer's
  subject and root the pin's. `sigstore` is `<identity>|<issuer>` (a
  keyless signature's certificate identity, its first URI or e-mail
  subject alternative name, and its OIDC issuer, Fulcio's extension
  `1.3.6.1.4.1.57264.1.8`, else `.1.1`), only on a pod's grant: the
  subject `k8s ... signer <identity>|<issuer>`, or the pin
  `signer:sigstore:<identity>|<issuer>` on a `k8s` subject, the same. A
  node service with a trust root (`TSM_SIGSTORE_TRUST_ROOT`, a JSON file:
  Sigstore's `trusted_root.json`, each certificate authority and ECDSA log
  key used within its `validFor` window, or `{fulcio: [PEM], rekor:
  [PEM]}`; without one such a grant never holds)
  fetches the pod image's cosign signature from its registry (the
  `<repository>:sha256-<hex>.sig` artifact, an anonymous token where the
  registry asks; plain HTTP only for the registries named in
  `TSM_SIGSTORE_INSECURE_REGISTRIES`) and verifies it offline: the
  certificate chain up to a Fulcio root, the signature over the
  simple-signing payload naming the image's digest, the Rekor entry's
  signed entry timestamp with a Rekor key, the entry (a `hashedrekord`)
  binding this signature, payload and certificate, and every certificate
  valid at the entry's integrated time. A pod whose image that signer
  signed is served for any digest; another signer, an unsigned or an
  unverifiable image is refused `image` without a prompt. A pod's prompt
  names its image's verified signer (`podSigner`); a lasting answer with
  `imageSigner` writes the `signer` subject. A service that cannot check a
  kind never lets its pin hold. A prompt for a validly signed program
  (not ad hoc) names its `signer {kind, value, label}`; a lasting answer
  with `pin` `signer` (the app's "Any build signed by `<label>`") writes
  that signer's pin; on a server group member the published request
  carries the signer, and the approver's answer pins it.
- **By hand, ahead of the deploy.** `grants.prepare {hash, grantId? |
  program?, host?}` (answered `ok {grants}`) approves the next version of
  pinned grants: `hash` its pinned state (`<sha256>[ folder:<sha256>]`)
  or, for a pod's grant, its image digest; the grants by id, or every
  pinned grant whose pinned file is `program`. This host's own are kept in
  its trust material (`nextPins`), a server's or a group's are written
  into its key file (`pins[].next`, 6.28), which the member reads; another
  host keeps its own pins (refused `malformed`, reason `prepare`). At the
  first request of that version the grant holds without a prompt, the
  state becomes its recorded pin (an image digest its image pin), the
  host's own entry goes, and the use is audited `next_version`. `tsm` needs
  command-line approvals on. Otherwise a new version is approved at its
  first request, as before.

**Service upgrades.**

- The OS trust follows the signature, not the file: the macOS keychain
  item trusts the service's code signature (an ad-hoc signed service's
  item that one build, so an update asks once at the screen; a
  team-signed service's the team's designated requirement, which every
  build keeps); Windows DPAPI is per account.
- A TPM seal (a systemd credential, 6.11) of an unattended server is
  bound to the TPM alone (`--tpm2-pcrs=`) or to a signed PCR policy
  (`--tpm2-public-key`), never to raw PCR values (systemd's default binds
  PCR 7, which a firmware or Secure Boot update changes); a Windows system
  install's identity key is sealed by a non-exportable TPM key of its
  account, bound to no PCR. `tsm doctor` reads each credential's header
  (systemd's `encrypted_credential_header`) and says what it is bound to;
  one bound to PCR values is a finding (`seal_pcrs`), with the command to
  seal it again.
- Every state file has a **state version** (`stateVersion`): the device
  settings container and its trust material (the container's `state`
  fragment), the key file reader and the group file (their signed
  objects' `stateVersion`), the audit chain (`chain.state`) and the store
  heads (`store-heads.json`). The data directory's `state.json` records
  them all with the service that wrote them, the versions before a
  migration and its backups; a service reads it first at its start. A
  newer service migrates forward, every file it rewrites kept as
  `<file>.v<n>.bak` until its next start that unlocks (its good start);
  `status.state.migratedFrom` says so and whether the versions before
  still read the state as it is. A service never reads a state version
  newer than it knows: its start fails (`state_version`, `tsm start`
  exits `unsupported`) naming `tsm state rollback`, which (the service
  stopped, the service executable's `stateRollback` mode) puts the
  backups back and returns `state.json` to the versions before. A key
  file in a newer format is refused (`state_version`).
- During a rolling update a group runs versions n and n-1 side by side:
  changes to the group file are additive within a major version, and a
  writer writes the lowest state version its active members report
  (`members[].versions.state.groupKeys`; a member reporting none counts
  as 1). A member reports its `versions` in its enrollment request and,
  when its entry names others (after an update), in its audit (outcome
  `versions`), which its approvers write into its entry; a machine whose
  protocol is more than one version apart is not admitted (`unsupported`,
  reason `versions`).
- `tsm doctor --update [--to <service>]` says what an update would stop
  at: an ad-hoc signed service on macOS (its keychain item trusts that one
  build: the update asks once, which nobody answers on a headless Mac), a
  seal bound to PCR values, a state newer than the release named reads
  (the service executable's `stateVersions` mode answers the versions it
  reads and the data directory's `state.json`).

**The restart.** A rolling update restarts services under running
programs; no request fails for it:

- **Clients retry.** Every client library tries a call again while it
  fails as `not_running`: no runtime directory, socket or port file, a
  refused connection, one reset or closed before `welcome`, no `welcome`
  in time, or a connection that drops while the request waits (the
  request is then sent again on a new connection; every client request is
  a read). It tries until `retryWindowMs` (default 10,000; 0: never) has
  passed since the call's first failure, waiting 100 ms, then twice as
  long each time up to a second, and raises `not_running` after the last
  try. An `error` the service sent, `service_untrusted`, a broken protocol
  (`internal`) and a call the program ended by closing its client are
  never tried again. The function libraries' gateway clients (6.30) try a
  request whose connection is refused, reset or closed before an answer
  the same way; the values they hold stay through it, and a session the
  restarted gateway forgot is opened again (401).
- **Readiness.** `tsm status --ready` (the node service's and the
  sidecar's readiness probe) and `/ready` (6.32, the gateway's) answer
  by one rule, `status.notReady`: ready only after the unlock and, in
  server mode, with the key file read and current (`hostKeys` state
  `current`) and a route for waiting requests; never while the service
  drains.
- **The drain.** On `SIGTERM` the service stops taking connections (every
  endpoint closes) and lets the requests open on its connections finish
  for up to 10 seconds, then stops; a second `SIGTERM` stops it at once.
  `SIGINT` and `SIGHUP` stop it at once.
- **Kubernetes.** The node service's DaemonSet updates one node at a time
  (`maxUnavailable: 1`); its `preStop` removes the pods' socket first, so
  their clients retry until the new service listens. The gateway's
  Deployment updates one member at a time (`maxSurge: 1`,
  `maxUnavailable: 0`); its `preStop` waits until the member left the
  Service's endpoints. Both give the pod 30 seconds to end.

### 6.32 Operations **[D]**

- **Versions.** Every service, gateway, node service and tsm server
  reports `versions {service, protocol, features[], state {container,
  hostKeys, groupKeys}}` in `status`, at `GET /v1/version` and in its
  group record (`members[].versions`), which its enrollment request
  fills and its audit's `versions` keeps current after an update; `state`
  names the formats it reads. The integer protocol stays 1 (section 8); features carry
  additions; a group tolerates n and n-1 (6.31). A client whose feature a
  gateway lacks gets `unsupported` with `details.features`.
- **Health and metrics.** `GET /health` answers `200 {status: "alive"}`
  while the process runs. `GET /ready` answers `200 {status: "ready"}`,
  else `503 {status: "not_ready", reason}` by `status.notReady` (6.31):
  `draining`, `locked`, in server mode `key_file:<state>` (the key file
  not current) or `no_route` (no route for a waiting request, 6.14).
  `GET /v1/version` answers `200 {versions}`. The gateway serves the
  three on its HTTPS listener (6.30). The operations listener serves them
  and `/metrics` over plain HTTP on the address `TSM_METRICS_LISTEN` names
  (`host:port`; a bare port is loopback; unset: no listener; an in-app
  service never listens); it stays open while the service drains, so a
  probe sees it not ready. `/metrics` is the Prometheus text format
  (0.0.4): `tsm_service_requests_total {op, outcome}` (outcome `ok` or the
  error kind), `tsm_service_approvals_total {outcome, reason, by}` (by
  `grant`, `approver` or `none`), `tsm_service_enrollments_total
  {outcome, reason}`, `tsm_service_key_file_age_seconds` (server mode:
  since the key file was last read or confirmed current),
  `tsm_service_unlocked` and `tsm_service_build_info {version,
  protocol}`. A metric never names a secret, a reference or a program:
  its labels come from the protocol's fixed lists. Anything else on the
  operations listener is 404; any method but `GET` and `HEAD` 405.
- **What each scenario logs and audits.** The operational log (no value,
  no reference beyond its store) and the audit chain (7.7) as for a
  server; a node service and a gateway audit every request with its
  subject; enrollments, member removals, release statements taken and
  policy changes are audited on the member and on the approver that
  wrote them; K-D and L-D audit the sync, not the reads that follow.

### 6.33 The tenant key service **[D]**

A tsm server's client (a tenant) keeps its own **key-encryption keys** on
the server, and lets a program of another product use them with a
**workload identity** the tenant trusts: Tom UAM wraps a tenant's
token-signing and SAML keys a second time with the tenant's key ("bring
your own key"). The server holds these keys as a key service does: sealed
in its secret store (6.16) under a key derived from its identity key (with
K4, 6.26, wrapped by a KMS), never in a realm's vaults, which it cannot
read.

**Keys.** A key is an AES-256 key at a path `<realm>/<vault>/<key>` of the
client (the realm must exist; the vault is a name; a vault's own key is
`tenant-key`), named outside the server by a key reference
`tsm-key:https://<server>/<client>/<realm>/<vault>[/<key>]`. It has
versions, the newest the current one, and a state: `enabled`, `disabled`
(revoked by the tenant, enabled again by it), `deleted` (a tombstone: its
material gone, its state kept) or `pending` (imported, waiting for its
importer's confirmation). A wrapped value is `TK1` (3 bytes), the version
(4 bytes, big-endian), then AES-256-GCM of the plaintext (nonce, ciphertext,
tag) with the associated data `tsm-key-v1`, a space, the path, a space and
the 7 header bytes,
so `unwrap` finds its version itself and refuses a value of another key or
path.

**Principals.** `POST /v1/keys` carries one request as JSON, the
principal's proof in `Authorization` and its request id in `X-Request-Id`
(or `requestId`):

- `Bearer <OIDC identity token>`: accepted when a trust of the tenant names
  its `iss` and `sub`, and its signature, `aud` (the trust's audience) and
  times verify against the issuer's discovery document and key set
  (tom_core_cloud_credentials' `TomIdentityTokenCheck`). Tom UAM's own
  issuer, a Kubernetes service account's projected token
  (`system:serviceaccount:<namespace>:<name>`), a Google Cloud or an Azure
  identity token are all such tokens;
- `TSM-AWS <proof>`: an AWS identity proof (a signed `GetCallerIdentity`
  request naming the server's identity fingerprint, with `X-Tom-Nonce`, 16
  random bytes base64url among its signed headers so that two proofs signed
  in one second differ; tom_core's `TomAwsIdentityProof`), accepted when a
  trust names its account and role; each proof once, within five minutes.

Only the trust is kept (issuer, subject and audience, or account and role),
never a credential. The trust's id is the principal grants name. The server
reads the `Authorization` of `/v1/keys` only as the key service's proof:
no other authentication of the server reads it there.

**Grants.** Per key and principal: `encrypt` (`key.wrap`), `decrypt`
(`key.unwrap`), `read` (`key.version`, `key.status`), `rotate`
(`key.rotate`) and `import` (`key.importKey`, `key.import`, `key.confirm`,
`key.discard` at that path). No grant gives deletion, the key material or
a list of keys. Trusts and grants are written by the client's admin
devices as signed client-admin requests (6.18), and a revoked grant is
refused from the next request on.

| Request | Answer | What |
| --- | --- | --- |
| `key.wrap {client, key, plaintext, requestId?}` | `key.answer {requestId?, key, version, ciphertext}` | wrap a data key (1 to 4096 bytes) with the current version; not idempotent |
| `key.unwrap {client, key, ciphertext, requestId?}` | `key.answer {requestId?, key, version, plaintext}` | unwrap with the version that wrapped it, any version not destroyed; idempotent |
| `key.version {client, key, requestId?}` | `key.answer {key, state, current, versions, created, updated}` | the key's metadata: its state, its current version and every version (`enabled`, or `destroyed` once deleted) |
| `key.status {client, key, requestId?}` | `key.answer {key, state}` | `enabled`, `disabled`, `deleted` or `pending` |
| `key.rotate {client, key, requestId?}` | `key.answer {key, version, current}` | a new current version; the older ones stay for unwrap (also a client admin's request) |
| `key.importKey {client, key, requestId?}` | `key.answer {vault, kid, algorithm, oaepHash, jwk}` | the vault's import key, RSA-3072, made at the first ask |
| `key.import {client, key, kid, wrapped, requestId?}` | `key.answer {key, state, version, expires}` | an AES-256 key wrapped for the import key `kid` with `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP SHA-256 of a fresh AES-256 key, then AES-KWP, RFC 5649; tom_crypto's `TomRsaAesKeyWrap`); `key` a free path or a vault (its default key); the key is `pending` |
| `key.confirm {client, key, requestId?}` | `key.answer {key, state}` | the importer enables its pending key |
| `key.discard {client, key, requestId?}` | `key.answer {key, discarded}` | the importer discards its pending key: the only removal a principal makes |
| `key.list {client}` | `key.listed {keys, trusts}` | a client admin: every key with its versions and grants, and the trusts |
| `key.create {client, key, requestId?}` | `key.done {key, state, current, versions}` | a client admin: a new key, enabled |
| `key.disable {client, key, requestId?}` | `key.done {key, state}` | a client admin: revoke the key |
| `key.enable {client, key, requestId?}` | `key.done {key, state}` | a client admin: enable a disabled key again |
| `key.delete {client, key, confirm, requestId?}` | `key.done {key, state}` | a client admin: delete the key, `confirm` naming its path again; its material goes, its tombstone and grants stay |
| `key.trust.set {client, trust, requestId?}` | `key.done {trust}` | a client admin: trust `{id, kind: oidc, issuer, subject, audience}` or `{id, kind: aws, account, role}` (an issuer is https, http only on loopback) |
| `key.trust.remove {client, id, requestId?}` | `key.done {removed}` | a client admin: remove a trust and its grants |
| `key.grant.set {client, key, principal, ops}` | `key.done {key, principal, ops}` | a client admin: grant a trust operations on one key |
| `key.grant.revoke {client, key, principal}` | `key.done {key, revoked}` | a client admin: revoke a trust's grant on one key |

**Errors.** `error` with its own kind for each case a caller acts on:
`key_disabled` (403) and `key_deleted` (410) are fatal until the tenant
acts; `key_pending` (409) a key not confirmed yet; `not_authorized` (403;
reason `credential`, `trust`, `token`, `grant`, `client`); `invalid_input`
(400); `not_found` (404); `unavailable` (503, reason `identity` when the
issuer's key set or STS cannot be asked): retry; `rate_limited` (429, 600
requests per address and minute). A client tells an unreachable server
(refused, timed out, no TLS) from all of these.

**Import.** The material travels wrapped for the vault's import key only.
Opening a key file (raw, PKCS#8, JWK, an encrypted PKCS#8 or PKCS#12) is
the importer's, before the import. A pending key not confirmed within an
hour is discarded.

**Audit.** Every request and refusal goes into the realm's audit (6.17)
with the principal, the key, the version, the caller's request id and its
address (`key_wrap`, `key_unwrap`, ..., `key_refused` with the kind), and
every client-admin request (`key_admin_create`, `key_admin_grant_set`,
...) with the admin device; never key material.

**Load and timing.** A caller asks a few times per tenant every 15 minutes
(Tom UAM: a status and a test wrap and unwrap, one unwrap per tenant and
node, a wrap at each re-wrap); answers come from the server's own store in
milliseconds and are safe to send again. TLS (1.2 or later) ends at the
server's reverse proxy, as for every endpoint (6.22).

**The test harness.** `tom_secrets_relay keyharness` starts a throwaway
server with a test tenant, its key and a demo issuer, controls that
disable, enable, delete and rotate the key, revoke and grant again, and
cut and restore the service (the relay's operator guide).

### 6.34 Delivery to containers on a Docker host **[D]**

**D-A, the Docker host's service.** The delivery of K-A (6.29) on a plain
Docker or Compose host: one service on the host, in server mode (a
server or a group member, 6.11, 6.27), serves the host's containers. It
runs as root with the host's PID namespace and the Docker Engine's socket
(`/var/run/docker.sock`, read only through `GET /containers/<id>/json`):
the node image (6.29) as a container with `pid: host`, `cgroup: host`
and a restart policy, or a root systemd unit. `TSM_DOCKER_HOST` names
the host as grants write it (lower-case letters, digits, `-` and `.`);
`TSM_DOCKER_SOCKET` the Engine's socket; never with
`TSM_KUBERNETES_CLUSTER`.

- **The socket.** The containers' client socket is a second client
  endpoint beside the service's runtime directory (`TSM_NODE_SOCKET`,
  default `/run/tsm/client.sock`, folder 0755, socket 0666), bind-mounted
  read-only into the Compose services that may use it; their clients reach
  it with `TSM_NODE_SERVICE=1` (3.3: root's folder, socket and peer). Its
  admin endpoint and ssh-agent stay root's alone.
- **Who asks.** The peer process's cgroup names its container (the last
  path segment `docker-<id>.scope`, or the id after a `docker` segment);
  the Engine's inspection names its Compose project and service (the
  labels `com.docker.compose.project` and `com.docker.compose.service`),
  its name, the image it names and the id of the image it runs
  (`identity.container`, 7.1). A container the Engine does not know, or
  one outside Compose (no project or service label), is refused
  (`denied`, reason `unidentifiable`). The connection is followed by the
  process that connected (its start time, program and container), as a
  pod's (7.1).
- **Grants.** A grant's subject is `docker <host>/<project>/<service>`,
  optionally followed by `image <id>` and `exe <path>`, the path
  optionally pinned to its file's hash (`exe <path> sha256:<hex>`, 7.3).
  A container whose Compose service no grant names is refused when it
  connects and at every request (`denied`, reason `container`), without a
  prompt; one whose image a grant of its service pins otherwise is
  refused (`denied`, reason `image`), without a prompt. A lasting answer
  names the Compose service and, unless the approver unticks it, the
  image. The grants are pre-approvals for a deployment (`grants.add`, `tsm
  allow <host> "docker …" <ref>`), written into the server's or group's
  key file by its approvers.
- **Images.** `image` is the image's content-addressed id (`docker image
  inspect --format '{{.Id}}'`), present for a pulled and a locally built
  image alike; a new image is a new id, so a grant pinned to an image
  asks for a grant of the new one (the approver writes it before the
  deployment). Release statements and signer grants (6.31) do not carry
  a `docker` grant.
- **Restarts.** Containers keep their ids across a restart of their own
  and of the host; the service restarts unattended in server mode (6.11),
  so after a restart of host and container a granted container is served
  again with nothing typed.
- **What it separates.** Root on the host, and every member of the
  `docker` group (who may start a container with the host's PID namespace
  or any label), can pose as any container: the service separates the
  containers of a host from each other, never from the host's
  administrators.

## 7. Approvals and grants

### 7.1 The identity

The service measures each connecting process when the connection is
accepted, and never trusts what a client says about itself: the peer's PID
(`SO_PEERCRED` on Linux, `LOCAL_PEERPID` on macOS, the owner of the
localhost TCP connection on Windows), then its executable, arguments,
working directory, start time and parent. The OS user is the process's
token's user; a Windows system install's service, whose account may not
open another user's token, reads the owner of the process object instead,
which is its token's owner, and which a process of another user who is no
administrator cannot set to the user's SID. A process of another OS user is
refused (`denied`, reason `other_user`), and so is one that cannot be
measured or changed under the measurement (`unidentifiable`): the service
answers the refusal and closes the connection once the client's first frame
has come.

**Injection variables.** The service also reads the environment the process
was started with (Linux `/proc/<pid>/environ`, macOS `KERN_PROCARGS2` after
the arguments, Windows the process parameters block) for the **injection
variables**: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`, every
`DYLD_*`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE`, `NODE_OPTIONS`,
`NODE_PATH`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `RUBYOPT`, `RUBYLIB`,
`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`,
`DART_VM_OPTIONS`, `BASH_ENV`, `ENV`, `ZDOTDIR`, `COR_PROFILER`,
`COR_PROFILER_PATH`, `CORECLR_PROFILER` and `CORECLR_PROFILER_PATH` (on
Windows in any case). They make a program run code it was not started to run,
so another program that starts a granted program with one set runs its own
code inside it. Only their names are kept, never their values. A request
(`get`, `getMany`, `getFile`, `match`, `propose`, the passkey requests, an
ssh-agent request) from a process carrying one is answered `error`
`denied`, reason `injected`, `details.variables` the names, and audited,
unless it is a `get`, `getMany` or `getFile` of development secrets
relaxing it on a development profile (7.3, Development vaults; 6.12). The
device setting `allowedInjectionVariables` lets the variables it names
through only for such a request (every secret in a `development` vault
relaxing the injection check, a profile allowing that relaxation), also
where the device turned the broad relaxation off
(`security.injectionVariables: false`, so it narrows it to those names);
for any other request, and on `production` for every request, it counts
for nothing and is named in `status.securityProfile.ignored` (decision
83); for the
service's own `tsm get` the caller's injection variables count too. A process
whose environment cannot be read (macOS hides that of Apple's own programs)
is not refused for it (decision 68).

The measurement is pinned to the connection, and checked when it is taken
and again before every request is served: every process holding the
client's end of the connection must be the program measured (Linux, macOS),
the connector must not have exec'd since (macOS, its audit token's pid
version), the connection's owning process must stay the same (Windows). A
connection that fails it is answered `denied` with reason `unidentifiable`
and closed, so a process cannot connect and then become a program that holds
a grant while a sibling holding the socket drives it. A client therefore
keeps its connection to itself: closed on exec, not inherited by the
processes it starts (decision 63). The **identity**
object shown, matched and audited is:

| Member | Content |
| --- | --- |
| `kind` | `exe`, `script` or `interpreter` |
| `exe` | the executable's real path |
| `exeHash` | its SHA-256 in hex, when computed (for a pinned grant) |
| `interpreter`, `script`, `scriptHash`, `packageRoot` | for an interpreted client: the interpreter, the script, its SHA-256 and the package root (`dart run`, `python -m`) |
| `args` | the arguments |
| `cwd` | the working directory |
| `parent` | `{exe, args?, script?, injection?, parent?: {exe}}` of the parent process: its injection variables, its script (a real path) when it is an interpreter running a file, and the executable of the parent's own parent (who started the tool a helper serves, or the caller of `tsm get`) when it could be read; for the browser host started through `cmd.exe` (the Chromium browsers on Windows), the shell's parent, the browser |
| `uid` | the OS user (a number, or a SID string on Windows) |
| `browserExtension` | **[B]** the browser host only: the extension it serves, `<family>:<id>` (`chromium:<id>`, `firefox:<id>`, `safari:<bundle id>`), read from its measured arguments once admitted (5.5) |
| `tsm` | `true` when the client is the service's own `tsm` (named `tsm` and one of the admin executables it admits, 6.1); absent for any other program, a program named `tsm` included |
| `command` | the service's own `tsm` only: the program `tsm run` starts, as its request named it (5.2), a real path |
| `profile` | **[D]** the service's own `tsm` only: the environment profile `tsm env` runs the command with, `{ref, dims, digest}`, as the service checked it against the profile's plan (5.9) |
| `injection` | the injection variables the process was started with, by name, sorted; absent when its environment could not be read |
| `unit` | Linux: the systemd system unit the process runs in, from `/proc/<pid>/cgroup` (the cgroup v2 path, else v1's `name=systemd` one): the first `.service` of the path, so a unit's delegated sub-cgroups cannot name another; absent outside a service, under a user manager (`user@<uid>.service`, whose units a user names himself) and on other OSes |
| `pod` | **[D]** a node service only (6.29): the pod the process runs in, `{cluster, namespace, serviceAccount, pod, podUid, container, image?, imageDigest?, exeHash?}`; the pod UID and container from its cgroup (the first path segment naming a pod, `…pod<uid>.slice` or `pod<uid>`, and the container's scope after it), the rest from the node's kubelet; `exeHash` the SHA-256 (hex) of the program's file as the node reads it in the container's file system (`/proc/<pid>/root/<exe>`). Its `exe`, `script` and `cwd` are paths inside the container |
| `container` | **[D]** a Docker host's service only (6.34): the Docker container the process runs in, `{host, project, service, containerId, name, image?, imageDigest?, exeHash?}`; the container's id from its cgroup, its Compose project and service, name, image and image id (`imageDigest`) from the host's Docker Engine; `exeHash` as a pod's. Its `exe`, `script` and `cwd` are paths inside the container |

### 7.2 The approval flow

A request that no grant answers goes to the approvers: the attached manager
app and, over the approval link, the connected apps of trusted devices get
`approval_needed`. The first `approve` wins and the others get
`approval_closed`. `decision` is `once` (answers this request only, or the
whole `getMany`), `always`, `confirm` (as `always`, but every later use is
confirmed: `approval_needed` with `confirmOnly`, answered `once` or `never`;
not for a browser prompt or a client token), `folder` (with `folder`, covering
everything below it) or `never`; a helper's call (`git-credential-tsm`,
`docker-credential-tsm`, `tsm aws-credentials`, `tsm kube-credential`) is
marked `helper` in `approval_needed`; `secret` is `ref` (this reference,
canonical), `store` (every secret of the resolved store) or `all`; `pin` is
`hash`, `off` or `{relaxedUntil}`. For a decision other than `once`, the
approving app writes a signed grant (7.3).

**A paired host's prompts.** The service of an approver device keeps the
approval link (9.7) open to every paired host it approves for while it is
unlocked, as the initiator (it holds the private link and approver keys; the
app holds neither), and opens it again when it ends (after a pause doubling
from 5 s to 5 minutes). It passes the host's `approval_needed` and
`approval_closed` to its attached app with `approvalId` qualified as
`<host>/<approvalId>` (a host's own ids contain no `/`), and ends them
(`approval_closed`, `outcome` `unreachable` or `abandoned`) when the link ends
or it locks; the host sends what still waits when the link is open again.
The app answers with `approve` and the qualified id as for its own host's
prompts; the service carries it over the link: `once` as `approve`, a lasting
decision as grants it signs, sent as `grant` to apply at once and followed
by `approve`, and only then written into the host's group (a server's key
file, 6.11, which takes seconds on GitHub: the host has the answer before
it), an `always` with a client token as its `exe-token` grant with
`clientToken` and `approvalId` (7.4), which answers the request. A host it cannot reach answers
`unavailable` with `host`. `approvals.list` stays this host's. Unanswered
within the approval timeout the request ends `timeout`; with no approver
connected it falls back to the approval code
(7.5) and ends `denied` (reason `no_approver`) when no token comes in time.

### 7.3 Grants

A **grant** of the allow list:

| Member | Content |
| --- | --- |
| `id` | the grant's id |
| `host` | the host it holds on; a service applies only its own host's grants |
| `subject` | `exe <path>`, `script <interpreter> <path>`, `interpreter <path>`, `folder <path> [interpreter]`, `exe-token <path> <tokenId>`, `tsm-run <tsm path> => <working directory> => <command path> => <arguments>` (`tsm run` of the service's own `tsm` in that folder, starting that command with those arguments), `tsm-get <launcher path or -> => <caller> => <tsm path>` (`tsm get` of the service's own `tsm`, called by that program, its script for an interpreter, which that launcher started; `-` when it could not be read), or **[D]** `tsm-env <digest> <tsm path> => <working directory> => <command path> => <arguments>` (`tsm env`, or `tsm run --profile`, of the service's own `tsm` in that folder, starting that command with the environment profile whose plan has that digest, 5.9: the profile, its dimensions and each variable's reference and delivery), or **[B]** `exe-from <parent path> => <path>` (the executable started by that parent: `ssh` started by `git`), or **[B]** `exe-from-extension <family>:<id> <browser path> => <browser host path>` (the browser host started by that browser for that extension, 5.5), or `exe-from-chain <launcher path> => <parent path> => <path>` (a helper's call: the helper started by its tool, started by that launcher; an `exe-from` subject does not name a helper's call whose launcher was read), or **[D]** `k8s <cluster>/<namespace>/<serviceAccount>[ image <sha256 digest> \| signer <identity>\|<issuer>][ exe <path in the container>[ sha256:<hex>]]` (a program in a pod of that service account, on a node service, 6.29; `sha256:<hex>` pins the program's file, so a program replaced in the container's writable layer is not covered; `signer` any image a Sigstore signature of that identity and OIDC issuer signs, 6.31), or **[D]** `docker <host>/<project>/<service>[ image <sha256 image id>][ exe <path in the container>[ sha256:<hex>]]` (a program in a container of that Compose service on a Docker host's service, 6.34; it names nothing else, and nothing else names the container), or **[D]** `gateway aws:<account>:<role>` / `gateway gcp:<project>:<email>` / `gateway azure:<tenant>:<objectId>` / `gateway k8s:<cluster>/<namespace>/<sa>` (a function at the network gateway with that platform identity, 6.30; it names nothing else, and nothing else names the function) |
| `secret` | a canonical reference (4.5), `store <name>` or `all`; **[B]** for the ssh-agent `ssh-key [host <fingerprint>[,<fingerprint>…]] [forward] <target>` (7.6) |
| `decision` | `allow`, `never` or `confirm` (allowed, each use confirmed: a value request it decides asks `approval_needed` with `confirmOnly`; a service that knows only `allow` and `never` refuses it) |
| `created`, `lastUsed` | times |
| `expires` | when it ends (a time): 365 days after it is signed; a grant without one (signed before grants had one) does not end |
| `pin` | `hash`, `off`, `{relaxedUntil}` or **[D]** `signer:<kind>:<value>` (any build its signer signed, 6.31); an answer's `signer` takes the prompt's signer |
| `unit` | Linux: the systemd unit the program must run in (`identity.unit`); a grant naming one is signed as `tsm-grant-v3` (9.3) |
| `approver` | the trusted device that made it |
| `signatures` | the signature list, items `{alg, keyId, sig}` (section 9) |

Matching: the most specific subject wins (exe-from-extension,
exe-from-chain, tsm-run, tsm-env or tsm-get, then exe-from and `k8s` with `image`
or `exe`, then exe, script, exe-token and `k8s` alone, then folder, then
interpreter); a program in a pod (`identity.pod`) is named by a `k8s`
subject alone and a `k8s` subject names nothing else, since its paths are
its container's; the browser host is named by an
`exe-from-extension` subject of its extension alone, never by a subject of
its browser or its executable; the service's own `tsm` hands the values on,
so it is named by a `tsm-run`, `tsm-env` or `tsm-get` subject alone (a
helper's call by its helper subjects), never by one of `tsm` itself, its
folder or its parent, and a `tsm run` that names no command, or a `tsm get`
whose caller could not be read, gets no lasting grant (decision 67). A run
with a profile is named by a `tsm-env` subject alone, of that plan's digest:
a profile changed in any variable, reference, delivery or dimension asks
again. A pinned `tsm-run` or `tsm-env` grant pins the command it starts, a pinned `tsm-get` grant the caller. A pin covers the
program's file and, when the user can write the folder it is in, every entry
of that folder (each file by its SHA-256, each folder and link by name), so a
module or library planted or changed beside the program asks again (decision
68). For one subject a reference beats a store and a store beats `all`;
a `never` grant beats an `allow` grant of the same specificity. A value
request is decided only by value grants and an ssh-agent request only by agent
grants (`ssh-key …`, 7.6); a service that does not know a subject or secret
form never matches it. A service accepts a grant only when its signatures
verify against an approver key it recorded at pairing (section 9), and applies
it until its `expires`. An `allow` or `confirm` grant naming a `unit` holds only while the program runs in that unit: the same program outside it, or in another unit, is answered `error` `denied`, reason `unit`, and audited (`denied:unit`), without a prompt; the app preselects "Only when started by `<unit>`" for a program a unit started (`approve` `unit`), which the user may untick, and a pre-approval names it with `grants.add` (decision 82). **[D]** A `k8s` grant is never pinned to a file (`pin` `off`): its `image <digest>` part pins the pod's image, which the app's "Only for this image" (`approve` `image`, default true) writes and "Only for this program in the pod" (`approve` `program`) narrows to the program; a pod of a service account some grant names, whose request only a grant pinned to another image (or to a Sigstore signer that did not sign its image, 6.31) covers, is answered `denied`, reason `image`, and audited (`denied:image`), without a prompt; "Any image signed by `<identity>`" (`approve` `imageSigner`, offered where the node service verified the image's signature) writes `signer <identity>|<issuer>` in place of the digest. Root can move a process into the unit's cgroup; a process of the user cannot, since cgroup v2 asks for write access to the common ancestor's `cgroup.procs`, which is root's. A grant of its own host that was used and ends within
30 days is signed again by the host's own key for another 365 days (with
`lastUsed` written); a revoked grant never is. The revocations a device has
seen hold on it for good (6.8).

**Grant maintenance.** `grants.list` with a `filter` selects grants by
every criterion it gives, one of several values of a criterion being
enough: `hosts`; `hostsIn` (address ranges in CIDR: the devices whose record
names an address in one); `labels` (the devices labelled so, `device.label`);
`kinds` (`tsm-run`, `tsm-env`, `tsm-get`, `helper` for `exe-from-chain`, `browser` for
`exe-from-extension`, `program` for `exe` and `exe-from`, `script`,
`folder`, `interpreter`, `client-token` for `exe-token`, `ssh-agent` for an
`ssh-key …` secret); `program` (a path prefix of any path the subject
names); `secret` (exactly); `store` (a grant naming that store, not an
`all` grant); `decisions`; `approver`; `createdBefore`; `unusedSince`
(never used included); `neverUsed`; `expiringWithinDays`; `pinned`;
`pinBroken` (this host's pinned grant whose program changed); `text` (in the
id, host, subject or secret). Each device writes its own addresses (every
interface's but loopback and link-local) into its record at the unlock and
at every refresh. `grants.revokeMany` and `grants.update` take the grants
named (as a filtered list answered them), write them in one change of the
primary signed by this device, audit them as one action (`grants_revoke`,
`grants_confirm`, `grants_expires`), and send each to its host over the
approval link when it is open (`revoke`, `grant`; else the host takes them
at its next refresh). `grants.update` changes only this host's grants and
those of hosts this device approves for: another host would not accept its
signature. `tsm` reads and changes grants and labels only where
command-line approvals are on (decision 72).

**Development vaults.** A vault of kind `development` names in its metadata
(`tsm.development`, comma-separated; absent: the first two; `none`: none)
the checks it relaxes for its secrets:

| Id | Relaxed check |
| --- | --- |
| `injection-variables` | a process carrying an injection variable is served (7.1) |
| `folder-pin` | a pin compares the program's file, not the entries of its folder; what is recorded is still the whole state |
| `pins` | a lasting answer without `pin` is written `off`, a script's too |
| `tsm-run-command` | a `tsm-run` grant's pin on its command is not compared |
| `prompts` | no hold-back after refusals, no cap of three prompts per program, and the prompt waits at least 10 minutes |
| `folder-decision` | the app preselects `folder` in the prompt |

A value request (`get`, `getMany`, `getFile`) is decided with the checks
that every vault it resolves in relaxes: one that also names a secret of
another kind, or of a development vault relaxing less, is decided as
strictly as that one. `approval_needed` names the relaxed checks
(`development`, the ids) so the app says so and preselects by them.
`match`, `propose`, the passkey requests and the ssh-agent are never
relaxed. A service without a desktop session (a server: no input idle time)
serves a development vault only when `servedStores` names it (decision 71).

**The maximum age of system secrets.** Every entry of a `system` vault has a
maximum age in days: its own `tsm.maxAgeDays` field, else its vault's (the
metadata entry's `tsm.maxAgeDays`), else 365. The device setting
`secretMaxAgeDays` shortens it, never lengthens it. It is counted from the
last change of the entry's secret material: its Password, or the
attachments of a typed key (`ssh-key`, `certificate`, `pgp-key`) and of an
entry without a Password (a GitHub App derivation source's
`github-app.pem`), the oldest version of its history still holding it. A
derivation source (5.2) counts; the credentials derived from it are no
entries. From 30 days before it, the entry is in `keys` and
`status.expiring` (`secret_age`) of every service serving the vault, with a
`key_expiry` once a week, and in the health report. A `development` vault's
entries get none on any profile unless the device asks for them
(`security.ageReminders: true`); personal and shared vaults get none
(decision 82).

### 7.4 Client tokens

A client token tells apart programs one process hosts (an extension host
running many extensions), which the measured identity cannot. The
**approving device makes it**; the host never makes a token or a token id
for an approver to sign blind:

- A client asks with `wantClientToken`; its prompt says so
  (`approval_needed.wantClientToken`).
- The approver that answers **always** makes the token, 32 random bytes,
  and its **token id**, the first 16 bytes in lower-case hex of
  SHA-256(lps("tsm-client-token-v1") || token). The grant's subject is
  `exe-token <path> <tokenId>`, `<path>` the client's measured executable.
  - The attached app sends the token in `approve` (`clientToken`); its own
    service signs the grant.
  - A remote approver signs the grant itself and sends it with the token
    over the approval link: `grant {id, grant, clientToken, approvalId}`
    (9.7). The host checks that the subject names that token's id, and
    `approvalId` makes the grant answer the waiting request.
- The host keeps only the token's hash (in its device settings, never in the
  vault) and hands the token to the client in its `value` (`clientToken`).
- The client sends the token in every later `hello` (`clientToken`): a
  connection whose measured executable is the grant's and whose token's id
  is the subject's is that subject; without it the connection is the bare
  executable and gets no grant made for the token. The host records the
  measured identity each token first and last came with.
- Revoking the grant invalidates the token; a token no grant of the host
  names any more is forgotten.
- An approval code issues no token: a code's answer to a token request is
  the value alone.

A library hands the token to its caller and never stores it itself.

### 7.5 Approval codes and tokens

- An **approval code** is ten characters of the RFC 4648 base32 alphabet
  (`A`–`Z`, `2`–`7`), shown with a request waiting on a host without a
  connected approver (`progress.approvalCode`, `approval_needed.approvalCode`).
- An **approval token** is 26 characters of the same alphabet: a 128-bit tag a
  trusted device computes for a code (`approval.issue`), typed into the
  waiting host (`approval.redeem`). It is single-use and expires with its
  code.

The code's derivation is 9.5, the token's tag and its redemption 9.6. `tsm
approve` without a token takes a signed approval record for a waiting code
from the vault instead (9.4).

**The approval watch.** A host whose approvers cannot reach it publishes
what waits, and a trusted device answers it through the vault repository:

- **Publishing.** While requests wait on it with an approval code, the host
  writes them as `waiting/<host>.tsmx` beside the primary vault (a server:
  in its control location, 6.14), about two seconds after the list changed,
  and deletes the file once none waits. A read-only server writes nothing:
  it sends the same signed list over the approval link or into its
  approvers' relay mailboxes (6.14).
  The file is the signed object `tsm-waiting-v1` (9.4), signed with the
  host's approver key and written as a format-2 outer file (6.6) to the
  slot keys of the approvers it recorded at pairing (from their device
  records) and its own. Per request it holds `approvalId`,
  `approvalCode`, `since`, `expires`, the measured `identity`, `refs`
  and `resolved`, and on a server group member `pinned` (the pinned state
  of each file of the program by path, 6.28), never a value; at most 32 requests and 64 KiB, the
  oldest left out first. A choice of logins (`pick`), a passkey, a
  confirmation of a `confirm` grant and a browser's request are not
  published. Without an approver whose record names a slot key nothing is
  published.
- **Fast refresh.** While a request waits with a code, the host fetches
  the primary vault (a server: its key file) every 20 seconds, whatever its
  refresh interval.
- **Watching.** A device that approves for the host reads the file
  (`approvals.watch`): opened with its own slot key and taken only when the
  approver key in the host's device record signed it; expired requests are
  left out. `tsm approvals --watch --host <host>` and the app's Clients
  screen poll it every 15 seconds by default.
- **Answering.** `approvals.watch.answer` writes into the host's group of
  the primary vault (a server in server mode: its key file, 6.10), signed
  by the answering device: for a lasting
  decision the grant (7.3; pinned by default), and for every decision an
  approval record for the request's code (`confirm` recorded as
  `always`). Records older than two hours are
  removed. The host takes the record at its next fast refresh and
  answers the waiting request as a token would; the grant answers that
  program from then on.

A device's settings decide how long a code waits (`codeTimeoutSeconds`,
60 to 3600 seconds): a server whose programs start while nobody watches
gets 15 minutes with `codeTimeoutSeconds=900`.

### 7.6 The ssh-agent [B]

The service's agent (1, part-os-integration) serves the vaults' `ssh-key`
entries (part-structure: the key an attachment, `KeeAgent.settings` beside
it). Private keys never leave the service.

- **Messages:** `REQUEST_IDENTITIES`; `SIGN_REQUEST` (an RSA key signs with
  `rsa-sha2-256` or `rsa-sha2-512` only, as the request's flags ask; a SHA-1
  request is refused); `EXTENSION session-bind@openssh.com` (OpenSSH 8.9+:
  the destination's host key, its signature of the session id, which must
  verify, and whether the connection is forwarded, recorded per connection).
  Everything else (`ADD_IDENTITY`, `REMOVE_IDENTITY`, `REMOVE_ALL_IDENTITIES`,
  `LOCK`, `UNLOCK`, other extensions) is answered `FAILURE`: keys are added in
  the app, and the agent locks with the service. A user authentication on a
  bound connection must name the last binding's session id (and, host-bound,
  its host key).
- **Peers** are measured as clients are (7.1); one that cannot be measured
  gets no key and no signature.
- **The keys listed:** unlocked, every `ssh-key` entry whose KeeAgent settings
  allow the agent and add the key when the vault opens, whose key the agent
  reads (Ed25519, ECDSA P-256 / P-384 / P-521, RSA; OpenSSH or PEM, a
  passphrase in the entry's `Password`), less those a `never` grant refuses
  the client; the comment is the entry's title. A forwarded connection sees
  only the keys an agent grant lets it use forwarded. Locked, the public keys
  the agent kept at the last unlock with the subjects of the `allow` grants
  that cover them, to the clients those subjects name (`agent_keys.json` in
  the service's data directory; public keys are no secrets).
- **An agent grant** (7.3) names the client, the keys (`<target>`: a canonical
  reference, here the entry's uuid reference `<store>/~<uuid>`; `store
  <name>`; `all`), optionally the destination hosts by their host keys'
  fingerprints (`host SHA256:…`; it decides only on a connection bound to one
  of them) and `forward`, which lets a forwarded connection use the key; a
  forwarding grant names one key and its hosts. Among the matching grants the
  most specific subject, then key, then one limited to hosts wins.
- **Deciding a signature:** a `never` grant refuses. A forwarded request
  (`ssh -A`, an earlier binding forwarded) without an agent grant that allows
  forwarding is refused without a prompt. An `allow` grant signs, but
  a forwarded request, or a key whose KeeAgent settings ask for confirmation,
  or a key of a vault whose metadata sets `tsm.ssh-confirm`, is confirmed each
  time: `approval_needed` with `confirmOnly`, answered `once` or `never`,
  nothing written. Without a grant the approvers are asked (7.2): the request's
  `refs` are the entry's uuid reference, `ssh` is `{key, keyType, title?,
  host?, hostNames?, forwarded, purpose, namespace?}` — the key's fingerprint,
  the destination's host key fingerprint and its names in the user's
  `known_hosts`, `purpose` `userauth`, `sshsig` (with its `namespace`,
  `git` for a signed commit) or `other`; a lasting answer writes an agent
  grant, limited to the destination when `approve` says `sshHost`.
- **Locked:** a sign request sends `unlock_needed` and waits up to the
  approval timeout; still locked, it is answered `FAILURE` and `ssh` tries its
  next method.
- **Audit:** every decision is audited (6.3 `audit.query`) with `ssh`.

### 7.7 The audit a device cannot erase [C]

Every service keeps an audit log (6.3 `audit.query`): who asked for what
and what they got, never a value. A device's approvers hold a copy it
cannot change afterwards, so root on a compromised device cannot erase or
rewrite what happened before.

**What is recorded:** every `get`, `getMany` and `getFile` (allowed,
refused, or derived, 5.2) with the client's measured identity, the
references and the entries; every lookup (`match`, `propose`); every
approval and grant decision and grant maintenance; every unlock
(`unlock`), lock (`lock`, the reason in `refs`) and failed unlock
(`unlock_failed:<reason>`, made while locked and written at the next
unlock); every admin request that changes something (`admin:<op>`, or
`admin:<op>:<error kind>` when it was refused, `refs` naming its `store`,
`host`, `device`, `vault` or `repository`), the key-file, profile,
settings and device changes included.

**The chain.** Each record is an entry `{seq, prev, record}`: `seq` counts
from 1, `prev` is the hash of the entry before (64 zeros before the first),
the hash is SHA-256 (hex) over the entry's canonical JSON (members sorted
by name at every depth, no white space). The device signs its chain head
with its own approver key, as the signed objects of 9.4 are signed: the
object `tsm-audithead-v1` with the members `host`, `seq` (decimal text),
`hash` and `time`, after 100 entries, a minute after the last head when
entries came, and at least every hour (a heartbeat). A gap, a reordering or
a changed record breaks the chain where it happened; a head that does not
verify under the device's approver key (its device record), or that names
another hash for its `seq`, breaks it too (`bad_head`, `changed`). The log
keeps the chain's state and heads beside its day files.

**Shipped to the approvers**, the devices that approve for it (recorded at
pairing):

- **Over the approval link** (9.7): the approver says how far it holds the
  chain (`auditHave {seq}`) when the session opens; the host answers with
  the entries after it and the heads (`audit`); the approver verifies
  them, holds them and acknowledges with `auditHave` again. New entries
  follow within seconds, the heads that sign them within the minute.
- **Through the repository**, while no approver is connected: the entries
  after the last acknowledged (or written) one, at most every five minutes,
  as the file `hosts/<host>.audit/<from>-<to>.tsmx` beside the primary
  vault (a server: in its control location; a read-only server puts the
  batch into its approvers' relay mailboxes instead, 6.14) (`from`, `to`
  twelve digits wide): `{host, entries[], heads[]}` as
  JSON in a format-2 outer file (6.6) sealed to the slot keys of the
  host's approvers and its own, its path bound in. A heartbeat head alone
  goes at most every six hours. An approver opens the files of the hosts
  it approves for at the same interval, takes them as it takes `audit`,
  and deletes those it holds whole; the host counts a deleted file as
  acknowledged. The history compaction cuts the old commits. **[D]** A
  batch sealed before the device became the host's approver holds no
  slot for it: it is left to the approvers it was sealed to, skipped
  without being read again while its revision stays the same, and logged
  once (`audit_batches_not_for_this_device`, the count). A new approver
  holds the host's chain from the first entries shipped after its pairing
  (`baseSeq`); the records before stay with the approvers of that time
  and on the host (`audit.query`).

The host keeps a day file of its log past the retention (90 days) until an
approver acknowledged every entry in it; a device without approvers keeps
the retention alone.

**On an approver** each host's chain is kept in its data directory
(`audit-hosts/<host>/`, encrypted under its audit-log key): the entries,
the heads taken, and how far it is verified. A host's first entries may
start after 1 (earlier ones were acknowledged to another approver and
deleted): the chain is held from there (`baseSeq`). A broken chain is not
walked on. The approver alerts (`audit_alert`, a red line in the app's
device list and a notification):

- `broken`, at once: "the audit of `<host>` was changed or cut";
- `unsigned`: entries held for more than 10 minutes that no signed head
  covers (the same words);
- `lag`: nothing signed for more than 24 hours, 7 days for a host on a
  development profile (6.12), counted from the newest head, else from when
  the approver began to hold the host; none for a server group member
  replaced as cattle (`replacedBy`, 6.28).

**Profiles** (6.12): every record is shipped on every profile, except on a
`dev-workstation` whose setting `security.auditShipDevelopment` is `false`:
a record whose every reference is in a development vault is written to
the device's own log outside the chain (it stays in `audit.query`). A
manager app's own service running beside the standalone one of the same
device (6.7) keeps its records apart (`audit-app/`) and ships none: the
standalone service holds the device's chain. **[D]** One service writes
a device's chain at a time, the one holding the chain lock
(`<data>/audit.lock`): an in-app service that unlocked alone holds it;
once a standalone service of the device runs, the in-app service signs a
head over what it wrote, gives the lock up and keeps its records apart
from then on, and takes the chain back once the standalone service ended.
A standalone service that unlocks while the in-app service still holds
the chain keeps its records until it can take it. So a switch between
the two leaves the chain whole and signed.

**Not protected:** a device under an attacker's control can stop shipping,
which shows as lag, and can record lies from the moment it was taken over;
what it shipped before stays as it was.

### 7.8 Alerts on unusual use [C]

An approver device computes alerts from the audit its hosts shipped to it
(7.7), in the manager app (Clients › Alerts) and in `tsm alerts --watch`
(where command-line approvals are on), never on the host: a compromised
host can suppress them only by stopping its audit, which shows as lag. It
reads the records with `audit.hosts` and `audit.host.query`, the hosts'
profiles from `pair.list` (6.12, verified), its own `security.alerts.*`
settings and the development vaults it has open from `settings.get`; the
service computes nothing (`tom_secrets_client`'s `TomSecretsUsageWatch`).

A **program** is the identity the host measured (7.1): its executable and
hash, or its interpreter and script with the script's hash, the command
`tsm run` started, the browser extension; another path or hash is another
program. A **secret** is a record's reference as asked.

| Alert | Raised when (production) |
| --- | --- |
| `firstUse` | a host served a secret (`outcome` `allowed`) to a program that never received it under the same grant (`grantId`, or none) with no person answering a prompt for it (no `approver`); the first uses of one host within a minute make one alert |
| `volume` | a program read more than 20 distinct secrets in 10 minutes, or in an hour more than 3 times the median of its distinct secrets per clock hour over the 7 days before (the hours it was served in), at least 10 |
| `refusals` | a program was refused (`outcome` `denied:*`) 5 times in 10 minutes |

A `volume` or `refusals` alert is raised once per crossing: again only
after the counts fell back under the limits. On a host of a development
profile (`dev-server`, `dev-workstation`), a secret whose reference names
a development vault the approver knows has no `firstUse` alert, and the
volume limits of those secrets are 5 times higher (100 in 10 minutes; 15
times the median, at least 50), counted apart from the other secrets; a key
reference names no vault and keeps the production rules, as does every
other secret. The approver's device settings make every kind stricter,
never looser: `security.alerts.firstUse` `true` alerts development
secrets' first uses too; `volumeLimit` (1–20), `volumeFactor` (1–3),
`volumeFloor` (1–10), `developmentFactor` (1–5) and `refusals` (1–5)
lower the thresholds; `security.quieterAlerts` `false` takes the
production rules for development secrets too.

Each alert has the id `<host>:<kind>:<seq>` (`seq` of the record that
raised it, a group's first), the records behind it, and three answers:
"Revoke this grant" (`grants.revokeMany` of the grants behind it), "This
device was compromised…" (`device.compromised`, 6.13) and "Expected": a
first use is not alerted again (as every combination once seen), and a
program's volume or refusal limits are raised to the peak of that
crossing for 7 days from the alert.

**The approver's state** is `alerts.json` beside the pin file (6.1; the app
and `tsm` share it, 0600): per host the `seq` it began to watch at (the
records before it are learnt from and never alerted, so a new approver
does not alert the past), the alerts told (30 days) and the decisions by
alert id. It names hosts, alert ids and times, never a program or a
secret; the records are read again from the held audit at every start, so
the same alerts come out with the same ids. **[D]** A device with several
realms (6.15) watches each unlocked realm on its own, its requests naming
the realm, each realm's state beside the default realm's
(`alerts.<realm>.json`).

**Not seen:** what a host never recorded (a host under an attacker's
control records lies from then on, 7.7), a secret read through a broad
grant at the program's usual pace, and the reads of the approver's own
service (it holds no shipped audit of itself).

## 8. Versioning and extension

- `protocol` is an integer, `1` for this document. It is raised only for an
  incompatible change. `hello` and `challenge` carry it; a service that does
  not speak a client's version answers `unsupported` and closes.
- Additive changes of the client endpoint are announced as **features** in
  `welcome.features`; both sides ignore members they do not know, so a new
  optional member needs no feature, and a new client message or frame type
  does. The client features:

  | Feature | What it adds |
  | --- | --- |
  | `binary` | **[B]** binary frames (2.5) |
  | `getFile` | **[B]** `getFile`, `file`, `end` |
  | `match` | **[B]** `match`, `matches` |
  | `propose` | **[B]** `propose`, `accepted`, and the admin event `proposal` |
  | `passkey` | **[C]** `passkeys`, `passkeyCandidates`, `passkeyGet`, `passkeyAssertion`, `passkeyCreate`, `passkeyCreated` |
  | `realms` | **[D]** the realm prefix and binding in references (4.8), `entry.realm` in a value; no new message |
  | `profiles` | **[D]** `profile.resolve`, `profile.plan`, and a `getMany`'s `profile` member (5.9) |
  | `fileKeys` | **[D]** `fileKey` in `match` and `propose`, `rekeyFile`, `rekeyed`, and `fileKey` / `toModify` in the event `proposal` (5.5, 5.7) |
  | `generate` | **[D]** `generate`, `generated`, and `generate` in the event `approval_needed` (5.10) |
  | `requests` | **[D]** `entry.request`, `entry.requested`, `entry.state`, `entry.fields` (5.11) |
  | `fingerprints` | **[D]** `fingerprint`, `fingerprints`, `fingerprint.compare`, `fingerprint.compared` (5.12) |
  | `config` | **[D]** `config.get`, `config` (5.13) |
  | `vaults` | **[D]** `vaults.list`, `vaults` (5.14) |

  A client sends a feature's messages only when `welcome.features` names it,
  and names in `hello.features` the features it takes; the service sends
  binary frames only to a client whose `hello.features` names `binary`. A
  phase-A service ignores `hello.features` and offers none; a phase-B
  service offers the first four, a phase-C service `passkey` too, and a
  phase-D service the features its parts offer (`realms`, `profiles`,
  `fileKeys`). This is
  the version handshake: the integer `protocol` stays `1` for every
  additive change, and a client finds out what a service speaks from
  `welcome.features`. A client asking a phase-A service for a phase-B
  message gets `unsupported` (an unknown `op`), never a silent answer.
- The admin endpoint's features are offered in `challenge.features` and
  taken in `auth.features` or `claim.features`:

  | Feature | What it adds |
  | --- | --- |
  | `chunked` | chunked members (2.7) |
  | `identity` | the identity exchange (`identify`, `identity`, 6.1); offered only |

  An admin message needs no feature: the manager app and `tsm` are
  released with their service, and an admin request a service does not know
  is answered `unsupported` (an unknown `op`) like any other.
- An unknown `op` on an open connection is answered `error` `unsupported`
  with `details.op` and the connection stays open.
- A value of an enumerated member that a receiver does not know (a new error
  kind, a new store state) is treated as the most general one it knows: an
  unknown error kind as `internal`, an unknown state as `unavailable`, an
  unknown `source` as `cache` (no claim to be fresh).

## 9. Signed objects and the approval link

### 9.1 The length-prefixed encoding

Everything signed, tagged or digested in this section is a sequence of byte
strings, each written as `lp(x)`: the length of `x` as 4 bytes big-endian,
then `x`. A text is its UTF-8 (`lps(text)`), with no normalisation. A list is
its item count as 4 bytes big-endian, then `lp` of each item. No JSON is ever
signed, so nothing depends on how a writer orders or escapes JSON.

### 9.2 Approver keys

An **approver key** is an Ed25519 key and an ML-DSA-65 key (FIPS 204) used
together. Its **key id** is the first 16 bytes, as 32 lower-case hex digits,
of

```text
SHA-256(lps("tsm-approver-key-v1") || lp(Ed25519 public key, 32 bytes)
        || lp(ML-DSA-65 public key, 1,952 bytes))
```

A host's service records, at pairing, the public keys of each approver device
with their key id and the device's id; only those records make a device an
approver. A key id names a recorded key; it is never trusted on its own.

### 9.3 The signature list

A signed object carries `signatures`, a list of items `{alg, keyId, sig}`
(`sig` in base64). An approver key signs the object's signed bytes `m`
(9.4), made under the object's domain label `L`, twice:

| `alg` | `sig` |
| --- | --- |
| `ed25519` | the Ed25519 signature of `m` (RFC 8032, 64 bytes) |
| `ml-dsa-65` | the ML-DSA-65 signature of `m` with `L` as its context string (FIPS 204, 3,309 bytes), in the hedged mode |

A receiver **accepts** the object when, for one recorded approver key, the
list holds an `ed25519` item and an `ml-dsa-65` item with that key's id that
both verify (the ML-DSA-65 one under the context `L`). One algorithm alone is
never enough, so a forgery has to break Ed25519 and ML-DSA-65 alike. Items of
an `alg` the receiver does not know, and items of key ids it has not
recorded, are ignored; that is how a later algorithm is added (section 8).
The label in the signed bytes and in the ML-DSA context keeps a signature of
one kind of object from passing as another.

### 9.4 The signed objects

The signed bytes of an object are `lps(L)` followed by `lps(member)` for each
member below, in this order. An absent optional member is the empty string;
`pin` is written `hash`, `off` or `relaxed:<relaxedUntil>`. **[D]** In a realm
with a uid, a realm-bound object has `lps("tsm-realm:" + uid)` between
`lps(L)` and its members (6.15 names which objects are realm-bound).

| Object | Label `L` | Members, in order | Where it is |
| --- | --- | --- | --- |
| grant (7.3) | `tsm-grant-v1` | `id`, `host`, `subject`, `secret`, `decision`, `created`, `pin`, `approver` | `tsm.grants/<host>`; `grant` on the link; `grantList` |
| grant with `expires` (7.3) | `tsm-grant-v2` | `id`, `host`, `subject`, `secret`, `decision`, `created`, `pin`, `approver`, `expires` | as a grant; a grant naming `expires` is signed and checked under this label |
| grant with `unit` (7.3) | `tsm-grant-v3` | `id`, `host`, `subject`, `secret`, `decision`, `created`, `pin`, `approver`, `expires`, `unit` | as a grant; a grant naming a systemd `unit` is signed and checked under this label, so a version that does not check the unit refuses it |
| revocation | `tsm-revoke-v1` | `host`, `grantId`, `revoked`, `approver` | `tsm.grants/<host>`; `revoke` on the link |
| approval record | `tsm-approval-v1` | `host`, `code`, `decision`, `approver`, `created` | `tsm.grants/<host>` |
| waiting requests | `tsm-waiting-v1` | `host`, `published`, `requests` (the JSON array) | `waiting/<host>.tsmx` in the host's control location, beside the primary vault for a desktop or a server on L0 (7.5, 6.14); a read-only server's list goes over the approval link or into the relay mailboxes instead |
| server key file | `tsm-hostkeys-v1` | `host`, `version`, `writer`, `written`, `vaults`, `grants`, `approvers` (JSON arrays), `config`, `server`, `moved` | `hosts/<host>.tsmx` in the server's control location (6.10, 6.14) |
| key-change statement | `tsm-keychange-v1` | `device`, `oldKeyId`, `newKeyId`, `newEd25519`, `newMlDsa65`, `time` | `tsm.grants/<host>`; `keychange` on the link |
| **[C]** device change | `tsm-devicechange-v1` | `id`, `action`, `device`, `outerKey`, `preparedBy`, `approver`, `by`, `created` | the revoked device's record (`revocation`); `devicechange.answer` on the link |
| security profile | `tsm-profile-v1` | `device`, `profile`, `approver`, `set` | the device's record (`tsm.security-profile`); a server's key file (its grants list) (6.12) |
| **[C]** share | `tsm-share-v2` | `body` (the JSON text) | the share document inside its `age` file (an inbox package, a `.tsmshare` file, the armoured text) |
| **[D]** store session | `tsm-store-auth-v1` | `server`, `client`, `realm`, `device`, `keyId`, `nonce`, `clientNonce`, `time` | `store.auth` (6.17) |
| **[D]** write record | `tsm-store-write-v1` | `server`, `client`, `realm`, `vault`, `version`, `previousBlob`, `blob`, `size`, `writer`, `written` | `store.write`; kept with the blob and answered with every head (6.17) |
| **[D]** vault removal | `tsm-store-delete-v1` | `server`, `client`, `realm`, `vault`, `version`, `previousBlob`, `deleter`, `deleted` | `store.delete` (6.17) |
| **[D]** signed head | `tsm-store-head-v1` | `server`, `client`, `realm`, `vault`, `version`, `blob`, `device`, `time` | `store.heads.put`, `storeHeads` on the link, the head log (6.21) |
| **[D]** device list | `tsm-store-devices-v1` | `server`, `client`, `realm`, `vault`, `version`, `devices` (the JSON array), `admin`, `issued` | `store.devices.set`, `store.deviceLists` (6.17) |
| **[D]** admin list | `tsm-store-admins-v1` | `server`, `client`, `version`, `admins` (the JSON array), `writer`, `issued` | `store.admins.set`, `store.deviceLists` (6.17) |
| **[D]** enrollment request | `tsm-enroll-request-v1` | `group`, `device`, `identity`, `approverKey.ed25519`, `approverKey.mlDsa65`, `slotKey`, `platform`, `versions` (canonical JSON), `created`, `nonce` | `enroll.request`, the approvers' mailboxes, `enroll/<group>/` (6.27) |
| **[D]** enrollment policy | `tsm-enroll-policy-v1` | `id`, `group`, `issuer`, `created`, `expires`, `rules`, `tokens`, `agents` (canonical JSON), `maxMembers`, `confirm` (`true` or `false`), `staleAfter` | the group key file (6.27) |
| **[D]** group key file | `tsm-groupkeys-v1` | `group`, `version`, `writer`, `written`, `members`, `vaults`, `grants`, `pins`, `versionsSeen`, `policy`, `releaseKeys`, `tokens`, `approvers`, `server`, `config`, `moved` (JSON members as canonical JSON) | `hosts/groups/<group>.tsmx` (6.28) |
| **[D]** group members | `tsm-groupmembers-v1` | `group`, `version`, `members`, `approvers` (canonical JSON), `written`, `writer` | `gateway.session`, the group's control location (6.28, 6.30) |
| **[D]** release | `tsm-release-v1` | `id`, `scope`, `program`, `platform`, `version`, `previousHash`, `hash`, `released`, `releaseKey` | `releases/<group>/`, the group key file (6.31) |
| **[D]** release naming further digests | `tsm-release-v2` | `id`, `scope`, `program`, `platform`, `version`, `previousHash`, `hash`, `released`, `releaseKey`, `images` (canonical JSON) | `releases/<group>/` (6.31): a statement with `images`; verified only under this label |
| **[D]** client-admin request | `tsm-store-request-v1` | `server`, `client`, `device`, `body` (the JSON text), `nonce`, `time` | `store.signed` (6.18) |

- **[C]** A **device change** `{id, action, device, outerKey?, preparedBy,
  approver, by, created, signatures}` revokes a device, sets its slot key
  or forgets its record. `by` `device`: signed by the approver key of
  `approver`, which is neither `device` nor `preparedBy`; the host that
  prepared it checks the key it recorded at pairing, every other writer
  the approver key in `approver`'s device record. `by` `masterPassword`:
  signed by `preparedBy` itself, after the master password was typed
  there, which only a host without another approver accepts. A writer of
  a format-2 file leaves out the slot of a revoked device only for an
  accepted revocation.
- **[C]** A **share** `{format: "tsm.share", version: 2, body,
  signatures?}` is signed by its sender's member signing key: an approver
  key pair (9.2) derived from the member key's 32-byte seed with
  HKDF-SHA-256 (no salt; info `tsm-member-signing-v1/ed25519` for the
  Ed25519 seed, `tsm-member-signing-v1/ml-dsa-65` for the ML-DSA-65 seed).
  `body` is a JSON text holding `created`, `from` (`name`, `fingerprint`),
  `to` (the recipients' member ids; empty under a passphrase),
  `signingKey` (its public key, as an approver key's JSON) and `entries`;
  the signatures verify under the `signingKey` it names. Its id is the
  base32 SHA-256 of the Ed25519 public key followed by the ML-DSA-65
  public key; the published member key file names it (`# signing-key:`),
  and the fingerprint people compare is the base32 SHA-256 of the
  recipient, a line feed and that id. A receiver accepts the sender named
  in `from` only when the signing key's id is the one recorded for that
  member, and refuses a share signed by another key or whose signatures
  fail. A share without `signatures`, or version 1, is unsigned. The
  service never opens a share.
- **Fields added to a signed object.** A server key file signed before
  `server` and `moved` were among its signed fields (its signed fields
  then ended with `config`), and a group key file signed before `moved`
  was (ending with `config`), are accepted in that older form only while
  they hold none of the fields added since; a file that holds one is
  checked in the current form alone, so an added field cannot be slipped
  into an older signature.
- **[D]** The **store's objects** (`tsm-store-*`) name in `server` the
  server identity key's fingerprint (64 hex digits), so an object signed for
  one server is refused by another; `version`, `size` and the like are
  decimal text. They are signed by a device's approver key in that realm
  and accepted under the key the realm's device list (or, for the lists and
  requests, the client's admin list) names; the realm prefix of 6.15 is not
  written into them. The objects the server itself signs (the challenge,
  the tree head, 6.17 and 6.21) and the owner's requests (6.18) are signed
  with a composite key (RFC 10073) under the context their section names.
- A **grant** is accepted as 9.3 says; `lastUsed` is not signed (the service
  updates it). A service applies only the grants of its own `host`.
- A **revocation** `{host, grantId, revoked, approver, signatures}` removes
  the grant `grantId` of `host`. It is accepted like a grant.
- An **approval record** `{host, code, decision, approver, created,
  signatures}` answers the request waiting with approval code `code` on
  `host` (9.5), as a token would (9.6). It is what an approving app writes into
  the vault when the user approves a code; `tsm approve` without a token makes
  the service reload the primary vault and take the record for a waiting code.
  It answers that one request: a lasting decision comes only from a grant,
  written beside it.
- **Waiting requests** `{host, published, requests, signatures}` are the
  list a host publishes for its approvers (7.5), signed with its own
  approver key; a watcher takes them only under the approver key of
  `host`'s device record, and only from the file of that host's name
  (the file's path is bound into its outer encryption).
- A **key-change statement** carries the device's new approver key: its id
  (`newKeyId`), its public keys in base64 (`newEd25519`, `newMlDsa65`) and the
  id of the key it replaces (`oldKeyId`). It is signed by the old key and by
  the new key, each with both algorithms: four items. A host records the new
  key only when `oldKeyId` is the id of the key it recorded for `device`,
  `newKeyId` is the id of the public keys in the statement (9.2), and the
  statement is accepted under the old key and under the new key.

### 9.5 The approval code

A request waiting on a host without a connected approver gets an approval code
(7.2, 7.5). The service chooses the request's `approvalId` (unique among the
service's requests since it started) and derives the code from it, the host and
the request:

```text
requestDigest = SHA-256(lps("tsm-approval-request-v1")
                || lps(kind) || lps(exe) || lps(interpreter) || lps(script)
                || lps(cwd) || lps(uid as text) || args as a list
                || the references, each in canonical form (4.5), as a list)
code = the first 10 characters of
       base32(SHA-256(lps("tsm-approval-code-v1") || lps(host)
                      || lps(approvalId) || requestDigest))
```

The identity members are those of 7.1 (`interpreter` and `script` empty when
absent; `uid` a decimal number or the SID). `base32` is RFC 4648's alphabet
`A`–`Z`, `2`–`7`, upper case, without padding; a reader takes a code in any
case and without the spaces a person may type. The code is shown, not secret:
it names the request, and the token proves the approval.

### 9.6 The approval-code token

Pairing gives each approver device and host an **approval-token key**, 32
bytes both keep in their device settings. For a code shown on `host`, the
approving device computes

```text
token = base32(the first 16 bytes of HMAC-SHA256(approvalTokenKey,
          lps("tsm-code-token-v1") || lps(host) || lps(code) || lps(decision))
```

26 characters (128 bits), where `decision` is `once`, `always`, `folder` or
`never` (`approval.issue` returns it as `approvalToken`). The approval id and
the request enter through the code, which is all the approving device is
given. For a decision other than `once`, the approving app also writes the
signed grant into the vault.

The service redeems a token (`approval.redeem`, `tsm approve <token>`):

1. It reads the token in any case, without spaces; anything that is not 26
   base32 characters is refused.
2. For every request waiting with a code, every recorded approval-token key
   and every decision, it recomputes the token and compares in constant time.
3. A match answers that request: allowed for `once`, `always` and `folder`,
   `denied` (reason `refused`) for `never`. A lasting decision is applied only
   from the signed grant (7.2), never from the token.
4. A token is single-use: the service records each redeemed token until its
   request has ended and refuses it again. It expires with its code, when the
   request ends (the code timeout, default 5 minutes); a token for an ended or
   unknown request matches nothing.
5. A token that matches nothing is answered `error` `denied` (reason
   `bad_token`), counts as a failed admin authentication and counts against
   every request waiting with a code; the third ends such a request `denied`
   (section 11).

### 9.7 The approval link

The approval link joins a host's service and the service of a paired
approver device, on behalf of its manager app (7.2). The approver connects;
the host listens on its VPN or LAN address only (phase A). The link runs
over an `ApprovalChannel`, a bidirectional byte stream (`incoming`, `send`,
`close`) that a TCP connection implements in phase A and the relay in
phase C. On the channel every message is a **frame**:
its length as 4 bytes big-endian, then its bytes; a frame over 1 MiB closes
the link. The first two frames are the handshake, every later frame one
transport message.

**Keys.** Each side has a **link key**: an X25519 key and an ML-KEM-768 key
(FIPS 203, encapsulation key 1,184 bytes). Pairing records each side's public
link key at the other; they are the only trust anchor.

**The handshake** is the Noise pattern `KK`, with every Diffie-Hellman step
paired with an ML-KEM-768 encapsulation and both secrets mixed into the key
schedule, under the protocol name

`tsm-link-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`

The symmetric state is Noise's with SHA-256: `h` = SHA-256(protocol name),
`ck` = `h`; `MixHash(x)`: `h` = SHA-256(`h` || `x`); `MixKey(x)`: (`ck`, `k`)
= HKDF(`ck`, `x`) with Noise's HKDF over HMAC-SHA256, and the nonce counter
`n` to 0; `EncryptAndHash(p)`: `c` = ChaCha20-Poly1305(`k`, `n`, ad `h`, `p`),
`n` + 1, `MixHash(c)`; `DecryptAndHash` the inverse. The nonce is 4 zero bytes
followed by `n` as 8 bytes little-endian. A DH output of all zeros, from a
low-order point, aborts the handshake. The approver is the initiator (`i`),
the host the responder (`r`); `s` is a static key, `e` an ephemeral one.

1. **Both** start with `MixHash` of `i`'s static X25519 public key, `i`'s
   static ML-KEM public key, `r`'s static X25519 public key and `r`'s static
   ML-KEM public key, in that order. **[D]** In a realm with a uid (6.15)
   both then `MixHash(lps("tsm-realm:" + uid))`; a side of another realm,
   or a legacy one, cannot complete the handshake.
2. **Message 1**, approver to host: `e` (32 bytes) || `ek` (1,184) || `c0`
   (1,088) || the encrypted payload.
   - `e`: a fresh X25519 key, `MixHash(e)`; `ek`: a fresh ML-KEM-768 key,
     `MixHash(ek)`.
   - `MixKey(DH(e, rs))`, then `MixKey(DH(is, rs))`.
   - `c0`: an encapsulation to `r`'s static ML-KEM key; `MixHash(c0)`, then
     `MixKey` of its shared secret.
   - The payload `{"protocol":1,"device":<the approver's device id>}`, by
     `EncryptAndHash`.
3. **Message 2**, host to approver: `e` (32) || `c1` (1,088) || `c2` (1,088)
   || the encrypted payload.
   - `e`: a fresh X25519 key, `MixHash(e)`.
   - `MixKey(DH(re, ie))`, then `MixKey(DH(re, is))`.
   - `c1`: an encapsulation to the approver's `ek`; `c2`: one to its static
     ML-KEM key. For each: `MixHash`, then `MixKey` of its shared secret.
   - The payload `{"protocol":1,"host":<the host's name>}`, by
     `EncryptAndHash`.
4. **Split**: (`k1`, `k2`) = HKDF(`ck`, empty). `k1` encrypts approver to
   host, `k2` host to approver; the final `h` is the handshake hash. The
   ephemeral keys are dropped.

A payload that does not decrypt, a message of the wrong length or an unknown
protocol version closes the link before any transport message. A peer whose
static keys are not the recorded ones cannot produce a message that decrypts,
so an unknown peer is closed at message 1 (by the host) or message 2 (by the
approver). A device id that is not the paired one for the recorded keys closes
it too. Each side is authenticated by its static X25519 key and by its static
ML-KEM key, and the session keys depend on X25519 and ML-KEM-768 secrets alike.

**Transport.** Each direction has its key and counter `n` from 0: a transport
message is ChaCha20-Poly1305(`k`, `n`, empty ad, the message's JSON), `n` + 1.
A frame that does not decrypt (altered, replayed, dropped or reordered) closes
the link. The messages are the JSON messages of section 2.2, each with `op`:

| From | Message | Answer | Meaning |
| --- | --- | --- | --- |
| approver | `ready` | — | its first transport frame; the host sends nothing after message 2 before it has decrypted `ready`, which proves the approver holds its static ML-KEM key |
| host | `approval_needed` | — | as on the admin endpoint (7.2) |
| approver | `approve {id, approvalId, decision, secret, folder?, pin?, pick?, store?}` | `ok` or `error` | the answer to a prompt; for a decision other than `once` the app also writes the signed grant |
| host | `approval_closed` | — | the prompt was answered or ended |
| approver | `grant {id, grant, clientToken?, approvalId?}` | `ok` or `error` | a signed grant (9.4) for the host to apply at once, before the vault copy arrives; with `approvalId` it answers that waiting request, with `clientToken` it brings the token its `exe-token` subject names (7.4) |
| approver | `revoke {id, host, grantId, revoked, approver, signatures}` | `ok` or `error` | a signed revocation (9.4), applied at once |
| approver | `keychange {id, statement}` | `ok` or `error` | a key-change statement (9.4); one the host took already (from the vault) is answered `ok` |
| either | `linkKey {id, device, x25519, mlKem768}` | `ok` or `error` | the sender's new link public key; the peer records it, authenticated by this session under the old keys, and accepts the old key for the migration period. A host that rotated its own link key and is reached by an approver under its previous key sends its new key first in that session (`id` `host-link-key`, before it answers anything); the approver records it for that host and answers `ok` (`error` when `device` is not the host it connected to) |
| approver | `settings.get {id}` | `deviceSettings {id, device, cliApprovals, stores[]}` or `error` | **[C]** the host's device settings, as 6.3 answers them; only from an approver the host records (`denied`, reason `refused`, otherwise) |
| approver | `settings.set {id, device}` | `ok {id, nextUnlock[]}` or `error` | **[C]** writes the host's device settings as 6.3 does (no password: the approver's link key is the proof); refused with the reason 6.3 gives (e.g. `not_found`, reason `store`); the host audits the change (outcome `settings`, the changed keys in `refs`, the approver) |
| host | `held {grant}` | — | a server in server mode (6.11): a grant it signed itself for a lasting answer given on it, which the approver writes into its key file unless revoked or there already; sent again at every connection and last-use flush until the key file brings it |
| host | `renew {grantIds[]}` | — | a server in server mode: grants it used that end within 30 days; the approver signs each again for a year in its key file (never a revoked or ended one) |
| approver | `confidential.escrow {id, platform}` | `ok {id, slotSecret}` or `error` | **[D]** asks a server in server mode for its slot key, for the escrow in its key file (6.11); it answers once its machine gives evidence of `platform` (`unsupported` otherwise) and keeps the key at rest until its key file holds the escrow |
| approver | `confidential.restore {id, slotSecret}` | `ok` or `error` | **[D]** gives a confidential server its escrowed slot key back: it keeps it at rest again |
| host | `release_needed {host, platform, evidence, certificates?, recipient, version}` | `release_key` or `release_refused` | **[D]** a confidential server waits for its slot key at its start (6.11): its evidence (base64; SEV-SNP certificates by kind) binding this session's handshake hash, its one-time hybrid `age` recipient and its service version; only before it unlocks |
| approver | `release_key {sealed, state?}` | — | **[D]** the slot key as an `age` file to that recipient, and the expected state the evidence matched |
| approver | `release_refused {reason, message}` | — | **[D]** nothing released: `format`, `signature`, `chain`, `debug`, `tcb`, `chip`, `binding`, `measurement`, `version`, `host_data`, `platform` or `expectation` |
| host | `hostState {host, hostKeys?, control?, stores[]}` | — | **[C]** its key file's state (server mode, as `status.hostKeys` without `locator`), where it reads its control files (server mode, as `status.control`, 6.14: an approver deletes a move's old files once it names the new place) and its stores' states (as `status.stores`), when the session opens and whenever they change; the approver keeps the last one per host and reports it with `hosts.state`, so the approver's app shows a headless server offline with the cached copy's age. A host sends it locked too, with no stores |
| host | `devicechange_needed {approvalId, host, change}` | — | **[C]** a device change this host prepared (9.4) waits for this approver's answer; sent only to approvers other than the device it changes |
| approver | `devicechange.answer {id, approvalId, decision, change?}` | `ok` or `error` | **[C]** the answer: `never` refuses it; `approve` carries `change` signed by this approver (`by` `device`), which the host checks against the change it prepared and the approver key it recorded at pairing, then carries out |
| host | `devicechange_closed {approvalId, host, outcome}` | — | **[C]** the change was approved, refused or cancelled |
| approver | `auditHave {seq}` | — | **[C]** how far it holds the host's audit chain (7.7), at the start of a session and after every `audit` it took: an acknowledgement up to `seq`, and where the host goes on |
| host | `audit {host, entries[], heads[]}` | — | **[C]** the entries of its audit chain after the approver's `seq` (at most 1,000) and the signed heads that cover them with the newest one (7.7) |
| either | `storeHeads {realm, sth, heads[]}` | — | **[D]** the realm's latest signed tree head and the heads this device took (6.21), at each session's start and when a head changes; the receiver checks them against its own and hands new ones to the server (`store.heads.put`) |
| host | `ping` | `pong` | **[D]** the keepalive (below): sent every 30 seconds; the approver answers each with `pong` (no `id`) |
| either | `rekey` | — | after sending it the sender replaces its sending key `k` by Noise's REKEY (the first 32 bytes of ChaCha20-Poly1305(`k`, 2^64 − 1, empty ad, 32 zero bytes)); the receiver does the same to its receiving key after decrypting it. The counter goes on. Each side sends it after 2^20 frames or an hour |

The answers are `ok {id}` and `error {id, kind, message, details?}` of
sections 6 and 10 (`denied` for an object whose signatures are not accepted).
Any other message closes the link. A new connection makes a new handshake.

**[D] Keepalive.** A link over an address carries nothing while nothing
happens, so a peer that went away without closing (a laptop that slept, a
network that changed) would leave a half-open connection that only the next
write notices. The host sends `ping` every 30 seconds; the approver answers
each with `pong`. Each side ends the session when it has received no frame
for 66 seconds (twice the interval and a fifth), but only once the peer has
shown it speaks the keepalive in this session (a `ping` received by the
approver, a `pong` by the host): a peer of a version before the keepalive is
never cut off, and an approver never sends `ping`, which a host of such a
version would answer by closing the link. The silence is measured on the
wall clock, so a device that wakes from sleep ends its stale sessions at its
first check. An approver whose session ended opens the link again as after
any end (from 5 seconds, doubling up to five minutes); the host keeps no
state of a dropped approver. Links through a relay server carry the same
keepalive inside the session, beside the relay's own `ping` frames (6.4).

### 9.8 Pairing

Pairing brings a machine into the user's fleet (part-sharing).
It runs between the two machines, not on the service's endpoints:
the giving side's app opens a pairing window, a TCP port bound to its LAN
and VPN addresses only (private IPv4, IPv6 unique local) for at most five
minutes, and shows a one-time code `<number>-<word>-<word>` (the number
1..999, the words from tom_secrets_core's fixed list of 256). While the
window is open the giving side announces it on the LAN by mDNS (DNS-SD) as
a service of type `_tsm-pair._tcp`, named by its device, with the TXT keys
`v` (`1`), `n` (the code's number) and `a` (the window's addresses, comma
separated); the receiving side browses and takes the one window whose
number the user typed, else (none or several, or over the VPN, which mDNS
does not cross) the user types the address. The receiving side connects.
The window takes the first connection only and closes after that one
attempt, right or wrong. The frames are the approval link's (4-byte
length, at most 1 MiB, 9.7), so a phase-C relay carries them unchanged.

1. The receiving side (SPAKE2's A) sends `{"op":"hello","version":1,
   "device"}`; the giving side (B) answers `{"op":"hello","version":1,
   "device","message":pB}`; A then sends `{"op":"message","message":pA}`.
   SPAKE2 is RFC 9382's P256-SHA256-HKDF-HMAC with the RFC's M and N, the
   device names as the identities A and B, the AAD `tsm-pair-v1`, and w =
   HKDF-SHA-256(the code, salt `tsm-pair-code-v1`, 40 bytes) mod the group
   order. A point that is not an uncompressed point of P-256 is refused.
2. A sends `{"op":"confirm","mac":cA}`; B checks it and answers
   `{"op":"confirm","mac":cB}`, or `{"op":"error","reason":"wrong_code"}`
   and ends (the code is burnt).
3. Under the SPAKE2 key (HKDF-SHA-256(Ke, info `tsm-pair-channel-v1`)), A
   sends `{"op":"kem","encapsulationKey"}` (a fresh ML-KEM-768 key) and B
   answers `{"op":"kem","ciphertext"}`. The session key is HKDF-SHA-256 over
   Ke || the ML-KEM shared secret, salt SHA-256(TT || encapsulation key ||
   ciphertext), info `tsm-pair-session-v1`. A sends `{"op":"confirm","mac"}`
   = HMAC(session key, `tsm-pair-confirm-A` || that hash), B answers with
   `tsm-pair-confirm-B`.
4. The giving side shows the receiving device's name and what it may get;
   the user confirms. B sends `{"op":"bundle","bundle"}` or
   `{"op":"declined"}`. The bundle carries the vaults chosen (`name`,
   `locator`, `primary`, `keyFile`, `repositoryKey`), the shared
   configuration (`configYaml`), tokens pasted for this device
   (`repository`, `token`, `expires`), and the giving device's public keys
   (`giverKeys`: `approverKey`, `linkKey`, `linkAddress`, `serviceKey`,
   **[D]** `realm`: the uid of the realm it pairs into, 6.15, absent for a
   legacy realm; the receiving device records it in its trust material),
   and the highest version the giving device has seen of each vault sent
   (`vaultVersions`, `{locator: version}`, 6.8). Never a private
   approver or link key, a master password, the allow list or the audit
   log.
5. A answers `{"op":"done","keys","platform"}` with its own public keys
   (`linkKey`, `approverKey` when it approves, `linkAddress`: where its
   approval link listens, its device setting `approvalLink`, when it has
   one, and `serviceKey`: the public identity key, 6.1, of the service a
   machine being set up will run, made before the pairing and written into
   its data directory once it is set up; the giving side records it in the
   device record, `pair.record`'s `record.serviceKey`; a phone names none)
   and its platform (`macos`, `linux`, `windows`, `ios`, `android`;
   the giving side records it in the device record, `pair.record`'s
   `record.platform`, and leaves out one that is no lower-case name), or
   `{"op":"refused","reason"}` when it cannot take the bundle (a machine
   being set up needs the primary, and a `github:` primary its token); then
   both sides end and nothing is stored. Both derive the approval-token key,
   HKDF-SHA-256(session key, info `tsm-pair-token-key-v1`, 32 bytes).

The frames of steps 3 to 5 are XChaCha20-Poly1305 boxes (nonce, ciphertext,
tag) with the sender's role and a counter per role as associated data
(`A0`, `A1`, … / `B0`, …). The receiving side stores nothing before step 5
is done. The giving side then hands its service what it keeps
(`pair.record`, 6.3): the receiving device as a host it approves for (and
as an approver when it sent an approver key), with its device record in the
primary. A machine set up by the pairing (the First run, or `tsm pair`
through the service's pairing mode) writes its new trust material with
the giving device recorded as its approver and, when it approves too, as a
host it approves for; a running service records the same through
`pair.record`. A machine set up by pairing with an approval link (`tsm pair
--link`, or the First run wizard's "This machine's approval link") is set
up with that `approvalLink` and sends it as its `linkAddress`, so the
giving side records it with the host (`pair.record`'s `host.address`) and
its service opens the link as soon as the new machine's service listens.
An `approvalLink` is `host:port` of one VPN or LAN address (an IPv6
address in brackets), never every interface (`0.0.0.0`, `::`).

**[D]** A link switched on, moved or off after the pairing reaches the
approvers too: only its address travels, the link keys stay those pinned at
the pairing (a wrong address only fails the handshake). A device that
writes the primary names where its link listens in its own device record
(`.tom-secrets/devices`: `tsm.link-address`, and `tsm.link-address-seen`
when it wrote it; seen without an address: its link is off), written at
the unlock that applies the setting; a device that never had a link
writes nothing, and the manager app's own service never writes it (6.7).
A server in server mode writes no primary: at every unlock it records
`link_address` in its audit (`refs`: the address, none when off), which
reaches its approvers by the mailbox or the control location (7.7). An
approver follows the newest address of each host it approves for, from the
device record at its unlock and at each refresh that reopened the primary,
from the audit as it takes it in, keeps it in its trust material, and
opens, moves or closes the link.

**A server.** A machine that pairs as a server in server mode (6.11; `tsm
pair --server`) says so in its first message: `{"op":"hello", ...,
"role":"server"}`, and its SPAKE2 identity A is `<device>\nserver`, so a
role added or removed on the way fails the key confirmation. A giving side
that pairs no servers declines it. The user chooses the vaults it serves
(never the primary), and B sends a **server's bundle**: no vault at all,
`hostKeys` (the locator of `hosts/<device>.tsmx` in the control location the
user chose, 6.14; beside the primary for layout L0, 6.10), the server's own
token (6.14; the tokens pasted for it before), and `giverKeys`. Either side refuses a bundle of
the other kind (a server's bundle to a device, a device's to a server); a
server also refuses one that carries any vault, names another host's key
file, lacks a token for the key file's GitHub repository or an approver
key. The server is set up at once, without a master password: its device
settings under its identity key's derived key (6.11) with the giver
recorded as approver and host, the GitHub tokens in them, `bootstrap.yaml`
naming the key file. It is refused before the exchange where its identity
key would lie in a plain file of a user other than root (Linux without
the system install). The
giving side then keeps the device as a server (`pair.record`'s
`record.serverMode`, no key ids) and writes its key file with the vaults
chosen (`host.keys.set`); the server takes it at its next refresh (`tsm
pair --server` fetches it for half a minute). The approval link, relays
and the watch work as for any paired host.

**[D] Into a realm.** A device in several realms (6.15) gives from one
of them: every request of its pairing names that realm (`pair.identity`,
`vaultKeys`, `pair.record`, the device list), so the bundle carries that
realm's vaults and keys only and the receiving device's record goes into
that realm's primary alone. `giverKeys` add `realmName` (the giver's local
name of the realm, which the receiving device proposes as its own) beside
`realm`. A device that is already set up receives with `realm.pair` (6.15,
`tsm pair --realm <name>`): fresh trust material for the new realm, set
up in `realms/<name>/` as a First run sets a device up (a server's bundle
in server mode), its realm entry added to `bootstrap.yaml`; its other
realms are not touched. Each realm keeps its own device records, approver,
link and slot keys, grants and approval links; the service identity key is
the device's one, the same in every realm. Revoking a device ("This device
was compromised" too) is a device change of that realm and touches no
other.

**[D] Into a client's realm on a tsm server.** When the giver's realm
lives on a tsm server, `giverKeys.serverRealm` names it: `{address,
identity, client, realm, reach?}`, the server's public address and its
identity key, which the receiving device pins from the bundle without a
separate comparison (the code proved the bundle), and where the giver
reaches it when not at its public address (6.22 R2). The receiving device
makes keys of its own for the store and answers with them in its keys
(`storeKeys {approverKey, slotKey}`). The giving device, a client admin,
then writes them into every device list of the realm with a signed write
(`pair.record`'s `store`; into the client's admin list too when the giver
chose `admin`, off by default), and the server serves the new device as a
device of that same client. The receiving device keeps the server realm's
record (with its own store keys) in its keychain and reads the primary
through the server, waiting up to two minutes for the giver's write. The
server owner is not involved. A device may pair, or redeem invitations
(6.19), into realms of different clients and servers as often as it is
given: each pairing adds one realm with keys of its own, so no server
learns that two of its clients share a device. A revocation of the device
in that realm takes its keys out of the realm's device lists (and the
admin list): the server refuses it at once.

**[C] Over the relay server.** The relay server (`tom_secrets_relay`,
`tsm:<url>`) carries the pairing's bytes unchanged: the giving side
allocates the nameplate (the code's number) and its join ticket (four
letters of `abcdefghjkmnpqrstuvwxyz`) with `POST /v1/pair`, both sides open
the WebSocket `/v1/pair/<nameplate><ticket>`, and every binary message of
one reaches the other. A connection without the ticket, or to a nameplate
unknown, expired or taken, gets one and the same 404, and each address may
make 20 pairing connections an hour. The giving side's code then starts
with the nameplate and the ticket and has three words
(`7kqfm-guitar-orbit-maple`); a window waiting on a GitHub repository or a
magic-wormhole server shows three words after the number alone. SPAKE2's
password is the whole code. The relay sees only the frames above, never
the code's words. The same server carries the approval link's bytes on
`/v1/link/<link-id>` (with its instance token in token mode) and holds
mailbox items, `age` packages a recipient reads after proving its member
key; its API is in that package's README. On both kinds of channel the
relay also sends a text frame `ping` at its keepalive interval (30 s by
default), so a reverse proxy's idle timeout does not close a channel that
carries nothing; a client ignores text frames.

A recipient's proof is one request's: the client posts its full recipient
string to `/v1/mailbox/<recipient>/challenge` and decrypts the answer to
`tsm-relay-proof-v1 <relay> <recipient> <token>`, `<relay>` the relay's
host (and port, unless 80 or 443) as the client reached it, in lower case.
The client sends `Authorization: Bearer <token>` only when `<relay>` and
`<recipient>` are the relay and the mailbox it asked, so a relay passing
on another relay's challenge receives nothing it could use there. The
token opens the mailbox for that one request within 5 minutes.

**[C] The approval link through a relay server.** A pairing may agree on
a relay server for the approval link, for two devices that do not reach
each other on the network or the VPN later. Each side's public keys may
name `linkRelay` (a relay server, `tsm:<url>`) and `linkId` (128 random
bits in base64url, `^[A-Za-z0-9_-]{8,128}$`): the giving side's when it
names them (the app passes its pairing relay to `pair.identity`), else the
receiving side's (the relay it paired through, when that is a relay
server). Both sides record the agreed relay and id with the host and the
approver (`pair.record`'s `link` on the giving side): each direction is its
own channel on the relay, `<linkId>-g` for the giving device as the host,
`<linkId>-r` for the receiving device. A host keeps the channel of each of
its approvers open while unlocked (`/v1/link/<channel>`); an approver
tries the host's address first and opens the channel when it does not
answer, or when the host has none. The handshake and the messages of 9.7
run over the channel unchanged. A relay in token mode refuses a link
without its instance token, which the app keeps per relay in the keychain
through the service (`relay.token.set`); `tsm pair --relay tsm:<url>
--token-env <VAR>` hands it to a machine set up by pairing. A pairing in
which neither side names a relay link agrees on none, and the link uses the
address only.

### 9.9 Test vectors

- [`vectors/signatures.json`](vectors/signatures.json): three approver keys
  from seeds, with their key ids; a grant, a grant with a relaxed pin, a
  revocation, an approval record and a key-change statement, each with its
  signed bytes and signatures, all accepted under the recorded key; and
  objects that must be refused: a changed member, one algorithm alone, an
  unrecorded key, a grant's signatures on a revocation, signatures of two
  different objects, a key change signed by the old key only, and one whose
  `newKeyId` is not its keys' id. **[D]** The realm cases (6.15, two realm
  uids in `realms`, a case's `realm` the uid it is read in): a grant and a
  key-change statement signed in a realm, accepted there; that grant read
  in another realm and in a legacy realm, a legacy grant read in a realm
  and the statement read in another realm, refused. ML-DSA-65 signs in its
  deterministic mode there (all-zero randomness), which verifies like the
  hedged mode.
- [`vectors/approval_codes.json`](vectors/approval_codes.json): requests with
  their request digests and codes; tokens for every decision with their HMAC
  input; redemption cases with their outcome.
- [`vectors/link_handshake.json`](vectors/link_handshake.json): both link keys
  and every random input of a handshake (ephemeral seeds, encapsulation
  coins); both messages and frames, the handshake hash after message 1 and at
  the end, the transport keys; transport frames with their plaintext,
  ciphertext and a rekey in each direction; and failures the receiver must
  detect.

## 10. Error kinds

An `error` has `kind`, `message` (for people; never a value, a token or a
key) and optional `details`. Every library maps the kinds to its own error
type and adds `not_running` (section 3) and `service_untrusted` (3.3;
`details.reason`: `owner`, `mode`, `peer_user`). An admin library's
`service_untrusted` also covers 6.0 and 6.1 (`details.reason`: `owner`, `mode`,
`peer_user` (also an `identity` answer that cannot be read),
`peer_executable`, `unpinned` with `details.words`, `fingerprint` and
`key`, `no_identity`), `service_key_changed` (6.1; `details.pinned` and
`details.presented`, the words), `service_impostor` (a signature of the
identity exchange that does not verify, a key of the wrong length, or a
wrong `mac2`, 6.1) and `closed` (the connection ended while a request
waited). None of them is a message: no one sends them.

| Kind | Meaning | `details` |
| --- | --- | --- |
| `locked` | the service is locked and no unlock came in time, or `wait` was `false`; for an admin request, the service is locked | — |
| `denied` | the client may not have this, or a connection is refused | `reason`: `never` (a never grant), `refused` (at the prompt), `no_approver`, **[D]** `approval_needed` (a request with `wait` `false` or `timeoutMs` 0 that no grant covers, 5.6, or a `generate` that needs an approval, 5.10), `not_granted` (an `entry.request` or `entry.state` no grant covers, 5.11), `unidentifiable` (the identity could not be measured), `reserved_field` (a passkey field), `not_allowed_op` (`match` / `propose` from a client that is not the browser host or a helper, 5.5, or a `propose` without a grant; **[C]** a passkey request from a client that is neither the browser host nor the passkey plugin, or a `get` / `getMany` / `getFile` / `match` / `propose` from the passkey plugin, 5.8), `system_vault` (a system vault's value asked by the browser host, 5.5), `unlocked` (a `keychain.take` after the unlock, 6.3), **[B]** `extension` (a browser host serving an extension the service does not admit, 5.5), `browser_automation` (a browser host started by a browser under remote control or with a command prefix, or whose command line could not be read, 5.5), `release_build` (a `settings.set` turning on `browserDevelopmentExtension` in a release build, 5.5), `injected` (a process started with an injection variable the device does not allow, `variables` naming them, 7.1), `bad_token` (Windows `hello.token`, or an approval token that matches no waiting request, 9.6), `bad_mac`, `bad_password`, `password_needed` (a `settings.set` or `history.resolve` from an admin other than the app without the master password, 6.3), `bad_seal` (a claim that does not open, 6.2), `needs_key` (a claim checked against a primary no held key opens, 6.2, or an `unlock` of a `.tsmx` primary no key held or given opens, `key` naming the key, 6.4), `bad_bundle`, `bad_pin`, `pin_wiped`, `quick_expired`, `no_quick_unlock`, `rekeyed`, `password_first` (the quick unlock, 6.4; a token that does not open is `bad_token`), `wrong_executable` (admin), `other_user` (a peer of another OS user), `stale_base` (a write over a file that moved: a `save` of a revision the file has moved past, a re-keyed `save` whose branch moved, a `vault.move` whose old file is not the copy held, or **[C]** a `vault.recipients.set` over a recipients file that moved, an `inbox.put` over a package of that name, 6.4), `history_rewritten` (a `save` to a branch rewritten without a compaction, or a `history.resolve` of a branch rewritten again; the app decides, 6.4), `remote` (a `claim` over the remote admin link, 6.9), `rolled_back` (a `save`, or the service's own write of the primary, to a store whose file is older than the version known, or a `history.resolve` `take: merge` without a newer copy held, 6.8), `branch_moving` (a write whose branch moved during every attempt or meanwhile: `save`, `vault.move`, `history.resolve`, `compact`, **[C]** `vault.recipients.set`, `inbox.put`, `inbox.delete`; write again), `target_exists` (a `vault.move` or `vault.create` to a place a file is at already, 6.4), `token_refused`, `token_no_access`, `token_read_only` (a `token.set` whose token GitHub refuses, which does not see the repository, or which may not write there, 6.3; `token_refused` also a `host.token.set`), `read_only` (a `save` or another write of a served vault on a read-only server, 6.14); **[D]** for workload machines (6.27 to 6.31): `enroll_token` (a token used, expired or wrong), `enroll_policy` (a proof that does not verify or matches no rule), `not_member` (a device not, or no longer, in the group file), `release_scope` (a release statement outside its key's scope or after it expired); on a node service (6.29): `pod` (a pod whose service account no grant names), `image` (a pod whose image a grant of its service account does not pin); on a Docker host's service (6.34): `container` (a container whose Compose service no grant names), `image` (a container whose image a grant of its service does not pin); on a tsm server's store (6.17, 6.18): `session` (no session, or one expired or revoked), `not_listed` (a device not in the vault's list, or revoked), `bad_signature` (a write, list, request or session whose signatures do not verify), `suspended` (a suspended client), `quota` (over the client's quota or vault count), `policy` (a realm beyond the policy's count or storage kinds), `stale_base` and `rolled_back` (a write that is no fast-forward or not newer, a device or admin list not newer than the one held), `nonce` (a store challenge unknown, used or expired; a signed request's nonce used), `time` (a signed request's time more than 5 minutes from the server's), `exists` (a client or realm created twice), `owner` (an owner request not from the loopback address where `owner.loopbackOnly` asks it); and on a device `split_view` (a `save` of a vault whose heads conflict, 6.21); **[C]** `exists` (a `relay.create` of a file that is there, 6.4; **[D]** a `generate` of an entry that is there, without `replace`, 5.10), `not_github` (a `relay.*` request for a store that is not in a GitHub repository, 6.4), `rp_id` (a relying party that is not the page's, 5.8), `not_matched` (a `passkeyGet` of no candidate), `excluded` (a `passkeyCreate` of a passkey the vaults hold), `timeout` (a `passkeyCreate` not confirmed in time); **[D]** `not_installed` and `no_permission` (a `github.repository.create` for an account the GitHub App is not installed on, or installed without Administration: write, `settingsUrl` its settings page, 6.14); **[D]** `not_config` (a `config.get` of an entry of another type, 5.13), `secret_field` (a configuration entry holding a protected value or an attachment, 5.13) |
| `not_found` | no candidate, or the winning entry lacks the field; for admin requests no store of that name | `dimensions` (the request's values), `entry` (`{store, path, uuid}`, when the field is missing), `field`; **[C]** `reason` `no_recipients` (a `vault.recipients` of a vault without a recipients file, 6.4), `inbox` (an `inbox.read` of a package that is gone, 6.4); `file` (a `vault.add` with no vault file there, 6.4); `store` (a `settings.set` naming a store the primary does not list, 6.3); **[B]** `no_github_app` (a `github.signIn` with no App named, 6.3); **[D]** `client`, `vault`, `blob` (an owner request naming no client; a store request naming no vault or no blob the session reads, 6.17, 6.18), `proposal` (an `owner.cosign` of a proposal that is gone or expired, 6.26), `not_signed_in` (a `github.repository.*` request while the device is not signed in with the GitHub App, 6.14), `realm` (a realm the service does not hold, 4.8; on a tsm server a realm or client that does not exist or is another client's, the same answer for both, 6.17) |
| `ambiguous` | several candidates rank equal | `candidates`: `[{store, path, uuid}]`, never values |
| `needs_unlock` | the store holding the answer could not be reopened since its key changed; **[C]** a `save` of a store served from its copy under the old key | `store`; **[C]** `reason` `key_changed` (6.4) |
| `unavailable` | the store holding the answer could not be fetched and has no offline copy; for `propose`, no app is attached; for an admin request, something it needs is not there (6.3) | `store`, `reason` (`no_cache`, `no_app`; **[C]** `no_vault`, `offline` (a `passkeyCreate`, 5.8), `key` (a `passkeyGet` whose key cannot sign), `link` (no session to a paired host), `no_keychain`, `keychain`, `relay` with `relay`, 6.3; `remote_admin_off`, a `remote.pair` while nothing listens, 6.9; `server_mode`, a request a service in server mode does not answer, `identity_store`, `host_keys` and `hardening`, an unlock in server mode it cannot make, 6.11; `control`, a server's control location that cannot be read, or written with an approver's token, 6.14; **[D]** `migrating`, a write to a server realm being moved to another storage kind, 6.20; `retry`, a tsm server's change that found its tenancy changed by another instance since the request read it, sent again, 6.24; `tunnel`, a server not registered at the relay its R3 locator names, 6.22; `platform`, an identity provider or its keys that cannot be reached, `kms`, a KMS that refuses or cannot be reached, 6.27, 6.30, 6.31); `derive` (a derived credential that could not be made, 5.2); **[D]** `github` (GitHub refused a `github.repository.*` request, its status and message named, 6.14); **[D]** reason `fingerprint_key` (a vault without a fingerprint key this device cannot write, 5.12) |
| `offline` | admin only: a `reload` whose fetch failed for a network reason, a `save` that cannot be taken while offline (6.4), or an `unlock` whose primary cannot be fetched while the device keeps no copy of it | `stores`; `reason` `no_copy` (the `unlock`), **[C]** `recipients` (as for `token_expired`) |
| `token_expired` | admin only: as `offline`, because GitHub answered 401 or 403 or the token is past its expiry | `stores`; `reason` `no_copy` (the `unlock`, with `repository`, the primary's `owner/name`, whose token `token.set` renews while locked), **[C]** `recipients` (a `vault.create` whose recipients file was not written, the vault created) |
| `malformed` | a frame, a reference, a binding or a request cannot be read | `reason` (section 4.6, 4.7, or `duplicate_id`, `frame`, `unsealed` (a claim in the clear, 6.2), `pin` (a quick-unlock PIN of fewer than 6 characters, or one that is not UTF-8, 6.4); **[B]** `url`, `propose` (5.5); **[C]** `client_data`, `credentials`, `passkey` (5.8); **[D]** `kind`, `params`, `path`, `purpose`, `replace` (a `generate`, 5.10), `fields` (an `entry.request` or `entry.state`, 5.11); for admin requests the member that cannot be read, e.g. `password`, `stores`, `repository`, `retentionDays`, and `bytes` for a `save` whose file is no base64 or does not open with the store's keys, 6.4, or the request's own name where its members do not fit (`add`, `remove`, `bundle`, `history`, `move`, `create`, `inbox`, `pair`, `settings`, `device_change`); **[C]** `relay` for a `relay.*` request without a store or a path below `relay/`, or a file over 1 MiB; `token` for a server's token that does not fit its layout, `details.problem` `token_reaches_primary`, `token_writes`, `token_cannot_write` or `token_missing_repository` with `details.repositories`; `control` and `layout` for a control location that is no `github:` or `file:` folder, or the primary's own, and a layout not of 6.14; **[D]** `bad_realm` and `duplicate_realm` (4.8), `locator` (a `tsm:` locator that is neither a relay nor a vault, 6.16), `invitation` (a link or code that is no invitation's, 6.19), `admission` (an admission file that does not open or read, 6.23), `owner` (an owner request whose signatures are neither one signature nor a list of distinct owner keys, 6.26), `enrollment`, `bundle`, `state` and `release` (a request, bundle, sealed state or release statement that does not read, 6.27 to 6.31); on a tsm server's store the member that does not read: `clientNonce`, `vault`, `blob`, `size`, `version`, `list`, `admins`, `realm`, `client`, `storage`, `repository`, `path`, `policy`, `admin`, `request`, `body`); **[D]** `context`, `candidate`, `realms` (a fingerprint request's context, candidate, or references of several realms, 5.12) |
| `timeout` | an approval was not answered in time | — |
| `rate_limited` | the identity is held back (section 11) | `retryAfterMs`; `reason`: `requests` (the token bucket), `connections` (a connection over the caps, answered at its `hello` and closed), `held_back` (three refusals at prompts), `too_many_prompts` |
| `unsupported` | an unknown `op`, a protocol the service does not speak, or a feature not announced; for admin requests something this service or connection cannot do (6.3) | `op`, `protocols` or `features`; `reason` `no_keychain`, `too_large` (with `size`), `system_install`, **[C]** `algorithm`, **[D]** `state_version` (a state file newer than this version reads, 6.31), **[D]** `versions` (an enrollment of a machine whose protocol is more than one version apart, 6.31); **[D]** reason `derived` (a fingerprint of a derived credential, 5.12) |
| `internal` | a failure of the service | `code`, never a value |

## 11. Rate limits

Per measured identity, configurable in the service (the values below are the
defaults):

| What | Limit |
| --- | --- |
| `get`, `getMany` and **[B]** `getFile`, `match`, `propose` and **[C]** `passkeys`, `passkeyGet`, `passkeyCreate` and **[D]** `rekeyFile`, `generate`, `entry.request`, `entry.state` | a token bucket of 20 per second, bursts of 50 |
| refusals (`denied`, `not_found`, `ambiguous`) | ten in a minute make the identity wait 10 s per request for ten minutes |
| open connections | 16 per identity, 256 in all; one over is answered `rate_limited` at its `hello` and closed |
| pending prompts | one per identity and reference, at most three per identity; three refusals in ten minutes hold the identity back ten minutes |
| failed admin authentications | the growing delay of 6.1 |
| approval tokens | a token that fails counts as a failed authentication; three for one waiting request end it `denied` |

**[D]** A tsm server (6.16) limits per device key and per address
(`store.limits` in its configuration; these are the defaults), on top of
the relay's per-address blocks:

| What | Limit |
| --- | --- |
| store requests of a session (`/v1/ops`, blobs) | a token bucket of 20 per second, bursts of 50, per device key |
| challenges and sessions | 60 a minute per address; 10 failed sessions (`bad_signature`, `not_listed`) in an hour block the address an hour, doubling up to a week |
| blob uploads | the client's `maxBlobBytes` per blob; 1 GiB an hour per client |
| owner requests | 60 a minute; a request with a bad signature, an old time or a used nonce counts as a failure, 10 in an hour block the address an hour |
| invitation redemptions | 10 connections an hour per address; 5 wrong codes burn the invitation (6.19) |
| `/v1/store/subscribe` | 4 open per device key, 1,000 per client |
| tunnels at a relay (6.22) | one registration per server; 256 open streams per server; 20 new streams a minute per device address; 1 MiB buffered per stream |
| proposals (6.26) | 64 open per server; 7 days each |
| enrollment requests (6.27) | at the group's tsm server 12 requests and status questions a minute per address and 32 waiting per client (32 KiB each); at the approvers 60 an hour and 256 waiting per group; a request waits 7 days |
| platform proofs at a gateway (6.30) | 100 sessions a minute per subject; 10 failed proofs a minute per address block it for an hour |
| gateway calls | as the client endpoint's token bucket, per subject |

A limit is answered `rate_limited` (HTTP 429 with `Retry-After`).
The tsm server applies the challenges per address
(`store.challengesPerMinute`), the requests of a device's sessions and its
signed client-admin requests together per device key
(`store.requestsPerMinute`, 1,200 a minute, in place of the bucket), 60
owner requests a minute per address, the invitation openings per address
(`store.invitationOpensPerHour`), and per address 12 enrollment requests
a minute (`/v1/enroll`, 6.27), 600 tenant key requests a minute
(`/v1/keys`, 6.33) and 20 confidential release requests a minute (6.11),
behind the relay's escalating per-address blocks. The blocks after failed
sessions and owner requests, the upload volume, the subscription limits and
the approvers' per-group enrollment limits are specified and not built.

## 12. Schemas, vectors and tools

- [`schema/`](schema/): 395 message schemas, one per `op` (JSON Schema draft
  2020-12, file `<op>.json`), and `common.json` with the shared definitions,
  the signed objects of 9.4 among them. Each schema's `x-tsm` member names
  its endpoint (`client`, `admin`, `link` for the approval link, `any` for
  `error`; **[D]** `store` and `owner` for a tsm server's HTTPS bodies, 6.17
  and 6.18), direction (`c2s` client to service, `s2c`, `a2s` admin to
  service, `s2a`; on the link `a2h` approver to host, `h2a`, `both`; on a
  server `d2s` device to server, `s2d`, `o2s` owner to server, `s2o`) and
  phase (`A` to `D`), and `alsoOn` the further endpoints a message is used on unchanged.
  A schema's `$id` is where it is published, so a validator resolves the
  `$ref`s into `common.json` from there:

  ```text
  https://raw.githubusercontent.com/al-the-bear/tom_secrets_clients/
    main/protocol/schema/<op>.json
  ```

- [`vectors/frames.json`](vectors/frames.json): a frame for every message, as
  hex with its decoded JSON, a phase-B binary chunk, and the invalid frames of
  2.4 with their outcome.
- [`vectors/references.json`](vectors/references.json): valid references with
  their parse results and canonical forms, invalid ones with their reason,
  and formatting cases.
- **[D]** [`vectors/references_realms.json`](vectors/references_realms.json):
  the realm grammar (4.8) with the feature on, the cases it changes, and
  formatting.
- **[D]** [`vectors/invitations.json`](vectors/invitations.json): invitation
  links and codes, valid and not, and a redemption's transcript (6.19):
  SPAKE2's messages, transcript, Ke and confirmations, the ML-KEM-768
  exchange from [`vectors/invitation_kem.json`](vectors/invitation_kem.json),
  the channel and session keys and confirmations, the messages in order,
  and a wrong code.
- **[D]** [`vectors/serverless.json`](vectors/serverless.json): what a
  function's library checks and opens (6.30): the composite signature, the
  member statement, gateway sessions accepted and refused, an `aws-sts`
  proof, and a KMS-sealed bundle of each provider with its fake KMS.
- **[D]** [`vectors/store.json`](vectors/store.json): one example of every
  store, tunnel and owner message (6.17, 6.18, 6.22, 6.26), valid against
  its schema.
- **[D]** [`vectors/admission.json`](vectors/admission.json): the offline
  admission files (6.23): the invitation file, the proof key, both files'
  plaintexts, signed bytes and proofs, and a wrong code's proof.
- **[D]** [`vectors/backups.json`](vectors/backups.json): the sealed
  backup's header line (6.25), as read and as refused, and a manifest
  binding it.
- **[D]** [`vectors/workloads.json`](vectors/workloads.json): an
  enrollment token with its proof key and proof, a request's signed bytes
  and binding, an enrollment policy, a group member statement and a
  release statement with their signed bytes, and the headers of a sealed
  bundle and of sealed state (6.27 to 6.31).
- [`vectors/hmac.json`](vectors/hmac.json): the admin challenge's inputs and
  MACs.
- [`vectors/identity_words.json`](vectors/identity_words.json): the 256
  words of an identity key's fingerprint (6.1), with examples.
- [`vectors/discovery.json`](vectors/discovery.json): the runtime directory
  per OS and environment, and port files.
- [`vectors/signatures.json`](vectors/signatures.json),
  [`vectors/approval_codes.json`](vectors/approval_codes.json) and
  [`vectors/link_handshake.json`](vectors/link_handshake.json): section 9's
  signed objects, approval codes and tokens, and the approval link (9.9).
- [`tool/`](tool/): `tsm_protocol.py`, the reference implementation of the
  computable parts (references, frames, the MAC, discovery);
  `gen_schemas.py` and `gen_vectors.py`, which write `schema/` and
  `vectors/`; and `check_protocol.py`, which checks that this document, the
  schemas and the vectors agree (every message its tables name has a schema
  with every member its row lists, and a frame). Of section 9,
  `tsm_protocol.py` computes the signed bytes, key ids, codes and tokens;
  the signatures and the link need ML-DSA and ML-KEM:
  - `vectors_dart/` (Dart, on `tom_pqc`) writes `signatures.json`,
    `link_handshake.json`, `bundles.json` and `invitation_kem.json` and
    tests both roles of the link and the invitation's decapsulation against
    them;
  - `vectors_go/` recomputes every signature, handshake message, key and
    transport frame of those two files, and the codes and tokens of
    `approval_codes.json`, with Go's standard library (Go 1.27 or later),
    independently of the Dart and the Python tool.

  Run by hand (Python 3.9 or later, with `jsonschema` for the checker), the
  Dart tool first, since `frames.json` carries its signed grant:

  ```text
  python3 protocol/tool/gen_schemas.py
  (cd protocol/tool/vectors_dart && dart run bin/gen_vectors.dart)
  python3 protocol/tool/gen_vectors.py
  python3 protocol/tool/check_protocol.py
  (cd protocol/tool/vectors_dart && testkit :test)
  (cd protocol/tool/vectors_go && go run .)
  ```

Every value in the vectors is demo data under demo keys derived from labels;
no real secret is in them.

## 13. Decisions this document makes

The design (the idea document's part-protocol, part-structure and
part-service) leaves these open; this document fixes them:

1. The frame length counts the payload only; the limits apply to the payload.
2. Every JSON message names itself in `op`, answers included; the answers of
   admin requests are `ok` (with the members a request's row names) or a
   named result message.
3. A request `id` is an integer from 1 to 2^53 − 1; a duplicate open `id` is
   `malformed` (`duplicate_id`).
4. **Store names** follow part-structure's rule `[a-z0-9][a-z0-9_-]*` (a
   leading digit allowed), where the design's grammar wrote `store = name`
   (a leading letter); the grammar of 4.1 follows the rule.
5. Path segments may not begin with an unescaped `@` or `~` (4.4), so overlays
   and uuid references are never confused with paths.
6. Control characters appear in references only escaped; escapes must form
   well-formed UTF-8.
7. The canonical form (4.5) sorts bindings, escapes minimally with upper-case
   hex and omits `#Password`.
8. In `getMany`, `wait` and `timeoutMs` apply to the whole request and each
   item carries `ref`, `dimensions` and `field`; at most 256 items.
9. The admin MAC's input encodes `serviceStart` as 8 bytes big-endian
   milliseconds; `challenge` also carries the protocol version.
10. Port files and `client.token` allow one trailing line end; `client.token`
    is base64 of 32 bytes.
11. Discovery falls back to `/tmp/tsm-<uid>/` on macOS without `$TMPDIR`, and
    to `%USERPROFILE%\AppData\Local` on Windows without `LOCALAPPDATA`.
12. A binary chunk carries its request id in 8 bytes; a `getFile` answer ends
    with `end {id, sha256}`.
13. An unknown enumerated value is read as the most general known one.
14. Signatures are a list of separate Ed25519 and ML-DSA-65 items over
    length-prefixed bytes (9.1, 9.3), not a composite signature: a list lets a
    later algorithm be added beside them, and the ML-DSA context carries the
    object's label.
15. An approver key id is 16 bytes of a labelled SHA-256 of both public keys
    (9.2); a key-change statement names the old key by its id, which the host
    checks against the key it recorded.
16. The vault path of an approval code (`tsm approve` without a token) is a
    signed **approval record** (`tsm-approval-v1`, 9.4) answering the waiting
    code, beside the grant of a lasting decision.
17. The approval-code token's tag covers the host, the code and the decision
    (9.6); the approval id and the request enter through the code (9.5),
    because the approving device is given only the code. `approval.issue`
    therefore names the `host`. What a lasting decision covers is signed in the
    grant, so the tag carries no digest of it.
18. The request digest of the approval code covers the identity's kind, exe,
    interpreter, script, cwd, uid and arguments and the canonical references.
19. On the approval link (9.7): the static keys are mixed into `h` first, in
    the order initiator X25519, initiator ML-KEM, responder X25519, responder
    ML-KEM; the handshake payloads are `{"protocol":1,"device"}` and
    `{"protocol":1,"host"}`; a frame is at most 1 MiB; a `rekey` message
    announces each REKEY, so both sides switch at the same frame; a new link
    key is passed as `linkKey` inside a session under the old keys.
20. `hello` carries the client's `features` **[B]**, so that binary frames
    (2.5), which both sides must announce, can be announced by the client.
21. `source` (5.2, 6) has a third value, `file`, for a `file:` vault read from
    the local disk in this refresh cycle: neither `github` (it was not
    fetched from GitHub) nor `cache` (it is no offline copy) says what
    happened. A `file:` vault has no offline copy, so it answers `file` or is
    `unavailable`.
22. The editing path (6.4): a store's `keys` are `password`, `keyFile` and
    `outerKey`; a `save` must open with them; a moved file is merged when
    `baseRevision` is the service's held copy and refused (`stale_base`)
    otherwise; `statusReport.hardening` names `noCoreDumps`, `notDumpable`,
    `privateFiles` and `memoryAccessDenied`.
23. The peer identity (7.1): a peer of another OS user is refused with
    `other_user`, and a refused client gets its answer before the connection
    closes (after its first frame); an admin's executable is checked before
    its key, against `tsm` and the manager app beside the service and the
    bootstrap's `admin_executables`.
24. Approvals and grants (7.2, 7.3, 9):
    - a request's items are decided together, so a `getMany` gets one
      prompt; a repeat of a waiting prompt (the same identity and
      references) joins it;
    - an approver on the admin endpoint is a subscribed admin that is not
      `tsm`; with none attached and no link connected the request gets an
      approval code;
    - the service of the approving device signs what its app decides
      (`approve` with a lasting decision, `grants.add`, `grants.revoke`)
      with that device's approver key and writes it into `tsm.grants/<host>`;
    - a grant's signed members carry no hash: the hash a pinned grant holds
      is recorded by the host in its device settings, at the approval made
      there or at the first use of a grant that came from elsewhere, so no
      one who can write the vault can move a pin; a server group's grant
      takes the pin its approvers wrote into the group key file, and a
      member on the `production` profile records none at first use (6.28);
    - a `never` at a prompt also writes a `never` grant; `rate_limited`
      answers carry `retryAfterMs`; a request waiting when the service locks
      ends `locked` (`approval_closed` `abandoned`);
    - the approval link listens on the device setting `approvalLink`
      (`address:port`, a VPN or LAN address, never every interface);
    - the audit log keeps one record per resolved item:
      `{time, host, identity, refs, outcome, grantId?, approver?, entries}`,
      `outcome` being `allowed`, `denied:<reason>`, an error kind,
      `matched`, `proposed` or `settings` (6.3, 9.7).
25. Client tokens (7.4): the approving device makes the token and
    its id (derived from the token, so the host checks that a grant names
    the token it is sent); the attached app sends it in `approve`, a remote
    approver with its grant over the link (`grant {grant, clientToken,
    approvalId}`); `approval_needed` says `wantClientToken` and carries no
    token id; the host keeps the hash and the identities a token came with;
    an approval code issues no token.
26. The app edits the copy of a store the service holds (`vaultFile`, 6.4),
    not a copy it fetches itself: the `revision` it saves against is then
    always one the service accepts, the app needs no GitHub token or clone,
    and editing works while a store is served from its offline copy. A file
    over the answer limit travels as chunked members (2.7).
27. A key rotation (6.4) writes the new keys into the primary before the
    re-keyed vault, and the service takes a further vault's new keys from
    the primary rather than from the save: the primary is the one place a
    vault's keys are kept, a failed re-keyed save is made again with the
    keys listed, and the old keys stay in the primary entry's history.
    A re-keyed file is never merged, since a merge would need both key sets.
28. A renewed GitHub token (`token.set`, 6.3) is checked before it replaces
    the old one, by a write the vaults do not see: a branch created at the
    default branch's head and deleted again. A fine-grained token's
    permissions are not reported on the wire, and a token that can only read
    would otherwise be found out at the next save.
29. A device rotates its own key pairs together (`keys.rotate`, 6.3) and
    keeps its previous link key for 14 days, in both of its link roles: as
    the approver it connects with it to the hosts the new key has not
    reached, as a host it answers the approvers that still hold it and
    passes them its new key in that session (`linkKey`, 9.7). The
    key-change statement also goes into the vault, so a host the link does
    not reach takes it at its next refresh, and a host that took it there
    answers the same statement over the link `ok`.
30. Adding or removing a vault's outer encryption moves it (`vault.move`,
    6.4): the service writes the new file and only then removes the old one,
    a `github:` vault in one commit, so a failed move leaves the old file;
    the vault's entry in the primary, or for the primary its bootstrap file
    and keychain handles, follow on the device that moves it.
31. Pairing (9.8) runs between the two machines' apps over a pairing
    window, not on the service's endpoints; the services keep only its
    result (`pair.record`). The receiving side is SPAKE2's A because it
    connects; its SPAKE2 message follows the giving side's hello, since both
    identities enter the transcript.
32. A further vault is created through the service (`vault.create`, 6.4):
    the app makes the file, the service writes it where it lives and only
    then lists it in the primary, so a failed write lists nothing and a
    listed vault always has its file.
33. Phase B adds messages as features (`binary`, `getFile`, `match`,
    `propose`, section 8) under protocol `1`: nothing in it is incompatible,
    so the integer is not raised; `welcome.features` is the handshake.
34. `match` and `propose` know the browser host and the helpers by their
    measured executables beside the service (5.5), and `match` lists only
    the entries an `allow` grant of the client covers, never a system
    vault's to the browser host, which gets no system vault's value either.
    A helper's `match` raises no prompt but for `pick`; the browser host's
    raises the browser prompt when nothing is covered (decision 39). URL
    matching (5.7) uses the Public Suffix List, so `example.github.io` and
    `other.github.io` are different sites.
35. The ssh-agent (7.6) speaks OpenSSH's agent protocol on an endpoint of
    its own, not these frames. Its grants are grants of 7.3, so they are
    signed, listed, revoked and re-signed as every grant is: what they cover
    is written into the signed `secret` (`ssh-key …`) and a parent-qualified
    client into `subject` (`exe-from`), forms a service that does not know
    them never matches. A confirmation (`confirmOnly`) is a prompt that
    writes nothing.
36. A helper asks for one credential (git's `get`), so `match` takes `pick`:
    the grants decide when they can, and otherwise the user picks the login
    at a prompt, as part-os-integration asks. The pick is remembered as a
    reference grant, which outranks a store grant that covers several
    logins; a `once` pick is a one-time read on the connection. The lookup
    uses the host rule, as git names one host.
37. The GitHub App's user tokens are kept and renewed by the service alone
    (`github.signIn`, part-key-rotation §3): two processes renewing one
    refresh token would spend it twice. A device signed in uses the App's
    token for every `github:` vault; the pasted token stays a choice per
    device (`github.signOut`), the one way to cut off a single device.
38. The OS unlock's bundle carries the composite key, not the password
    (part-os-unlock): the OS-gated store never holds the
    password text, Argon2 runs again at every unlock, and the key survives
    saves. A service unlocked by a bundle holds no password: the app's
    editing path takes `keys.compositeKey` (with the key file the keychain
    holds beside it) and hands it back in the primary's `save` and
    `vault.move` keys; a re-key that keeps the password but changes the key
    file needs the password typed, and the next unlock writes a new
    bundle. Lock mode (c) (`osUnlock`) relocks the service like (b) on
    idle; the attached app, which senses the screen lock, sends `lock`
    then.
39. The browser host gets its grant by a prompt at its first `match` that
    nothing covers: an extension can only ask by listing, and a
    grant made by hand or by switching the browser on in the app would not
    know which browser starts the host. The prompt's lasting answer names
    the measured browser (`exe-from`), so each browser is approved once and
    on its own; on Windows the measured parent is taken above `cmd.exe`,
    which the Chromium browsers start a host through. A `once` holds for
    the browser, not the connection, for 10 minutes, since the list and the
    fill run in separate host processes. The grant names the extension too
    (decision 64).
40. A shared vault's keys travel in an `age` file beside it, never through
    the service (part-sharing): only a member's app holds the
    member key that opens it, and the file opens with the `age` command line
    too. The service reads and writes the file as bytes, and a member
    removed re-keys the vault and rewrites the file in one commit, so no
    commit pairs a vault with a recipients file that does not open it.
41. A device whose keys no longer open a vault's current file keeps reading
    its copy under the old key, read-only, instead of losing the vault
    (part-key-rotation, the migration period): during a rotation the
    devices take up the new key one by one, and refusing every write keeps
    a device from committing a file under a key the others have left.
42. Single-entry exports travel in `inbox/<member>/` folders beside a
    shared vault as opaque `age` files (part-sharing): the service
    lists, reads, writes and deletes them but never holds a key to them, a
    package is never merged or rewritten, and the date in its name lets any
    member's app expire it after 30 days without opening it.
43. The guided rotation of the own vaults keeps the next keys in the
    primary, which every device already reads, and lets each service take
    them on its own (part-key-rotation): no message carries a key between
    devices, the device records say who holds the new key, and a two-slot
    `.tsmx` lets a device that has not yet taken it keep reading while it
    writes nothing.
44. A typed key entry served as a file answers its key material when no
    field is named: a program asking for a certificate or PGP key
    gets the key it needs to use it, `get` keeps answering `Password` (the
    key's passphrase), and naming a field always wins, so no reference
    changes its meaning.
45. A pairing through GitHub keeps its frames as files in the repository
    the receiving machine reaches with its own token (part-relay): no
    server of ours, the pairing protocol unchanged over the files, the
    service only a store of bytes for the app (`relay.*`, the `relay/`
    folder only, so no request reaches the vaults' files); every frame is
    a commit, which the conditional reads keep within GitHub's rate limit.
46. The relay server knows nothing of the protocols it carries (part-relay):
    a pairing and an approval link are opaque bytes between two
    WebSockets, a mailbox item an `age` package; a recipient proves it holds
    the member key by reading a token the relay encrypted to it, so the
    relay needs no account, and only an instance token (in its default
    token mode) decides who may send. A pairing nameplate has a join ticket
    the code carries, so no stranger finds or takes it; a proof names the
    relay and is good for one request, so it opens no mailbox elsewhere.
47. The approval link through a relay server is agreed at pairing, not
    configured later (part-relay): the relay and a random link id travel
    with the public keys the pairing exchanges anyway, so no further message
    is needed and a peer that names none links over the address only;
    each direction has its own channel, so a host's channel and its
    approver's never meet a third side; the address stays first and the
    relay is only the way when it does not answer; the instance token is
    the app's to keep, in the keychain through the service, never in a file
    or the primary.
48. The browser's passkeys are signed by the service, never handed over
    (part-browser): the browser host gets names and credential ids
    to list and a signature for the one the user picked, so a page, an
    extension or a host process never holds a passkey's key. The
    extension's own list, which the page cannot reach, is the user's
    gesture for a sign-in; a new passkey is confirmed in the app, as it is
    written into a vault. Creating one is answered only once the vault is
    written, so a site never holds a credential the vaults lost. The
    Windows passkey plugin uses the same three messages: Windows'
    dialog is the gesture there, its grants are the plugin's
    (`exe-from` its activating process), and it holds no key either.
49. Files cross the admin endpoint as chunked members, not in larger
    frames: a vault of any size is saved and opened, while the frame limits
    stay the same for every peer and for the client endpoint. The chunks
    are generic (any large string member of any request or answer), so the
    handlers and the app's code are unchanged. They are read only after the
    admin has authenticated, so an unauthenticated peer can never make the
    service hold more than one 64 KiB frame.
50. The receiving device names its own platform in the pairing's `done`
    answer, so the device record says what each paired device is without a
    message of its own; the field is optional, so a device that names
    none leaves the platform of its record empty, and a value that
    is no lower-case name is dropped rather than recorded.
51. Vaults are kept in memory only by default: the device setting
    `offlineCache` is off unless the user turns it on, so a stolen or copied
    disk holds no vault file and old copies do not outlive a rotation; a
    restarted service fetches the vaults again, and while it runs it serves
    the copies it holds through an outage. Without a cache, a save the
    remote cannot take waits in memory and is merged and written at the
    next refresh that reaches it, as the phone does, at the price of losing
    it if the service stops first; the app says so. Device settings without
    the default's marker take the default once, and
    `statusReport.offlineCacheRemoved` reports the cache deleted.
52. An admin checks who answers before it sends an `auth` or a `claim`
    (6.0): the endpoint's files are the user's alone, the process answering
    runs as the user and is the service executable expected. A claim hands
    over the master password and cannot run the challenge, so without the
    check it would go to whatever answered: another user's process on a shared
    host that took `/tmp/tsm-<uid>` first, or any local process on the
    Windows port a dead service left in its port file. The checks are the
    ones the service makes of its peers, turned round. The reasons are
    told apart, since what the user does differs. On Linux the executable
    of a hardened service cannot be read by its own user; the user check
    still holds there, and a key the admin pins at pairing closes what is
    left.
53. Every service has an identity key, and an admin sends an `auth` or a
    `claim` only to the service whose key it pinned (6.1). The checks of
    6.0 say whose process answers, not which: on Linux the executable of a
    hardened service cannot be read, and any process of the user could
    answer in its place. The key is a signature key, hybrid like every
    other key of the product, because it must hold for the product's
    lifetime. It is pinned without a question where there is a channel
    that is the service's alone (the pipe of the process the admin
    started, the primary vault's device records, a pairing), and by the
    words a person compares otherwise; there is no phrase of the user's
    for the service to show, since what the service shows a process in
    its place could show too. A changed key stops the admin with no way
    on: an "enter the password anyway" is the one thing an impostor needs.
    A claim's master password is sealed to a one-time key the service
    signed for that connection (6.2), so the password reaches the pinned
    service and nothing between. The identity exchange precedes `auth`
    too, so the proof of the admin key is not sent to another service
    either. `tsm` stays free of post-quantum code (it is a pub.dev package
    without native build steps): the service executable beside it runs the
    two public operations.
54. The identity key's secret is kept behind the strongest boundary the
    platform gives a program of the user without a team signature: on macOS
    a keychain item whose access list trusts the service's signature, on
    Windows DPAPI (per user), on Linux the file. Only a different account
    keeps the user's own programs out on Linux and Windows. On Linux that
    account is a group: a system install makes the service set-group-ID to
    `tsm-identity`, which alone reaches the keys; the service drops it
    right after reading the key, so it still runs as the user, and nothing
    else of the per-user model changes. No privileged helper signs for the
    service: anyone could ask it. On Windows a group does not suffice: the
    whole service runs under an account of its own (decision 59).
55. The quick unlock keeps the primary's keys sealed in the running
    service's memory, never on a disk: a PIN is short, so its strength is
    the attempt limit (5) of a process that holds the only salt, not its
    length, and a copy of the disk holds nothing to try PINs against. A
    restart therefore asks for the master password once, which also keeps
    it remembered, and the PIN once more; the switch that a PIN is on is
    all the device settings keep. The biometric goes the same way: the app
    keeps a random token behind it, not the keys, so the biometric releases
    what the service holds and nothing outlives the service. The PIN is for
    the apps only; `tsm` keeps the master password, so a session on a
    server cannot try PINs. The 7-day limit bounds how long a device unlocks
    without the master password.
56. The device settings are changed from three places, each with its own
    proof: the app (its executable, as for every other setting), `tsm`
    (the master password, because a command line on a shared server is
    the weakest of the three, and the admin key alone is a file of the
    user's), and a paired desktop over the approval link (the approver's
    link key, which pairing recorded; the host audits it). No secret is
    among the settings, so `settings.get` stays open to every admin.
57. A format-2 outer file (6.6) gives every device a slot of its own and
    its recovery key one whose secret is only on the emergency sheet; the
    slots are key pairs, so a writer needs only public keys and a revoked
    device holds nothing that opens a file written after its revocation,
    while the others keep their keys. A symmetric key per device would have
    to be known to every writer, and so to the device revoked. Revoking a
    device, setting its slot key and forgetting it are approved by another
    trusted device over the approval link (`tsm-devicechange-v1`): whoever
    holds one device cannot lock the others out. Only a host with no other
    approver takes the master password instead, which is then no weaker
    than the master password itself. The approval guards the program; a
    device whose own code is changed holds the keys it holds.
58. A client checks who answers as an admin does (3.3), the runtime
    directory, its socket and the user of the process answering, and
    reports `service_untrusted` rather than `not_running`: a client sends
    no secret, but the value it is answered is used as a secret, and on a
    shared host without `$XDG_RUNTIME_DIR` anyone can make `/tmp/tsm-<uid>`
    first. The peer's user is checked as well as the files, so Windows,
    whose port file a dead service may leave naming a port another process
    took, is covered too. The executable is not checked: a client does not
    know which service its user runs, and a process of the user's own can
    read the user's secrets anyway.
59. A Windows system install runs each user's service as a Windows service
    of its own under the virtual account `NT SERVICE\TomSecrets-<the
    user's SID>`, so the user's own programs reach neither its memory nor
    its files: its data folder (the identity key, its key store in place of
    the Credential Manager, the bootstrap) grants only that account and
    SYSTEM. The name binds the account to the user, and its SID follows
    from the name, so every client computes the one account it accepts
    without reading a record or an access list in nine languages; only an
    administrator can create a service of that name. The user's runtime
    directory stays the place clients look, with the account added to its
    access list. A small native host is the Windows service (the service
    control manager's interface needs threads of its own) and runs the
    service as its child; nobody holds the admin key it hands over, so
    every admin claims the service with the master password. The service
    has the debug privilege to measure the user's programs and grants the
    user the right to read its own token, so the measurement holds both
    ways.
60. The manager app's own service is a child process speaking the admin
    protocol over its standard input and output (6.7), not a service on an
    endpoint: nothing else on the machine can reach the channel, so there is
    no endpoint to defend, and the service still runs as its own process,
    so a fault in it does not end the app and its memory is not the
    window's. The protocol is the endpoint's unchanged (the identity key
    against the status line, the admin key against the handover): one
    implementation, and a child that is not the one started is refused.
    Programs are served by a standalone service, which may run beside it:
    both are one device on one data directory, so the vaults, grants and
    settings are the same whichever runs.
61. A vault's freshness is a version counter inside its encrypted file
    (6.8), raised by every write, and each device remembers the highest
    version it has seen of each vault, handing them to a device it pairs:
    a writer of a repository without the vault's keys can put an older file
    back, but never a higher number, so the older file is found and flagged
    instead of merged. The counter lies inside the KDBX because only a key
    holder can then raise it; a counter in the outer header or a commit
    could be raised by anyone who writes the repository. A compaction's
    trailer is believed only when it names the head the device knew, or the
    file's version shows it is not older. Grants end (365 days, renewed by
    use) and revocations are remembered by each device, so a rolled-back
    vault cannot bring a revoked grant back where the version was not seen.
62. Remote admin (6.9) runs the admin protocol unchanged inside the
    approval link's Noise KK hybrid handshake under its own protocol name,
    with the session's admin key derived from the handshake hash: who may
    administer is proved by the pairing alone, nothing secret per device is
    stored on either side but the link keys, and the two handshakes never
    complete as each other. The service keeps what it needs before the
    unlock under a key derived from its identity key, so it has that key's
    protection on every platform. Pairing and the link share one port, the
    first frame telling them apart, and only a standalone service listens.
63. A connection's measured identity is pinned to the connection, not only
    taken at accept (7.1): `exec` keeps a PID, so a process could be measured
    as the program it became while a sibling holding the socket drives it.
    The service checks before every request that every process holding the
    client's end is the program measured; on macOS the connector's pid
    version must also stand, on Windows (no `exec`) the owning process. The
    holders are compared, not only the connector, because the attacker's
    code is the sibling; the check is repeated per request because a holder
    may change while the connection lives. **[D]** A node service's pod
    client (6.29) is followed by the connector alone (its start time,
    program file and pod): the service's end of the connection lies in the
    pod's network namespace, out of the node service's `sock_diag`, and
    entering it would need `CAP_SYS_ADMIN`; the pod is what a pod grant
    names, so only a grant of one program of the pod is weakened.
64. The browser host serves only the product's published extensions, and a
    browser grant names the extension besides the browser
    (`exe-from-extension`). An extension's id is a hash of its public key,
    and the development build's key is in the repository: anyone can load
    an unpacked extension with that id into the user's own browser (a
    second profile with `--load-extension`), and a grant of the browser
    alone would then serve it every login of every site it names. A
    published id is fixed by a key only the store holds; the development
    id is admitted only by a development build whose user turned it on,
    and a grant of one extension never covers another in the same browser.
    The service reads the extension from the host's measured arguments,
    which the browser writes and the host cannot change. Firefox lets a
    temporary add-on take any id, and a Chromium browser may be driven over
    DevTools or run another program in its place, so the browser's own
    command line is read too: a browser under remote control (which a
    program needs to load a temporary add-on) or with a command prefix is
    refused, and so is one whose command line cannot be read. What stays is
    a temporary add-on a user loads by hand; the prompt shows it.
65. On macOS each program keeps its secrets in one keychain item it makes
    itself (`SecItemAdd`), trusting that program alone, and the service is
    the one keeper of its secrets; the First run hands it what it made
    (`keychain.take`). Items made with the `security` command line trust
    `/usr/bin/security`, which any program of the user runs, so they gave
    every program the key file, the repository key and the GitHub tokens
    without a prompt. One item per program means one prompt when the
    ad-hoc signed program is updated, not one per secret. The app and
    `tsm` cannot read each other's admin key then, so the service keeps a
    claimed key per admin program: a claim no longer revokes the other
    program's key, and `tsm` claims once with the master password where
    the app started the service.
66. A credential helper's grant names the tool and who started it
    (`exe-from-chain`), and a grant may confirm each use (`confirm`). A
    helper answers whatever runs its tool, as OS credential helpers do; a
    grant of `git => tsm` alone gave every program that runs git the
    password. Naming the launcher too keeps a grant to the terminal's git
    while an editor's or a script's git asks on its own. `confirm` lives
    in the grant's signed `decision`, so removing it breaks the signature,
    and a service that does not know it refuses the grant rather than
    serving it silently.
67. `tsm` hands the values on, so its grants name who receives them: `tsm
    run` its working directory, the command it starts and its arguments
    (`tsm-run`), `tsm get` its caller and who started the caller
    (`tsm-get`). A grant of the command line alone (`tsm-command`) held for
    any executable named `tsm` in any folder: a program of the user could
    copy itself to a file named `tsm`, or start the real `tsm` with the same
    arguments in its own folder so that folder's `./deploy.sh` ran, and a
    grant of `tsm get` (`exe <tsm>`) covered every program calling it,
    `tsm run` with any command included. The command's path comes from
    `tsm`, which finds it as the OS would and starts that very file; the
    service believes it only from its own `tsm`. Such earlier grants match
    nothing any more: the next use asks once.
68. A process started with an injection variable is refused unless the
    device allows that variable, and a pin covers the program's folder
    where the user can write it. Another program of the user could start a
    granted program with `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
    `PYTHONPATH`, `NODE_OPTIONS` and the like, or plant a module beside a
    script: the measured program and its hash were the granted ones while
    the attacker's code ran inside it. Refusing is stricter than binding a
    grant to the variables, and a developer who needs one names it in
    `allowedInjectionVariables` (development secrets on a development
    profile only, decision 83). The folder pin takes every file's
    contents, so an edited sibling module asks again too. The loaded
    libraries are not compared (no expected set exists, and a preloaded
    one is caught by its variable), and no signature is required (most
    developer tools have none).
69. A host whose approvers cannot reach it publishes its waiting requests
    beside the primary vault, and an approver answers them there. A
    server whose desktop is on another network otherwise needed its
    approval codes typed on it, one by one, while its programs start. The
    list is signed with the host's approver key, so a writer of the
    repository cannot list a request the host never made, and encrypted
    to its approvers' slot keys, so the repository's other readers learn
    nothing of it. The answer is the grant and approval record an
    approver already writes, which the host verifies as before; the host
    decides nothing from the list. A host can misstate what waits on
    itself, as it could in `approval_needed`: the approver trusts the
    host it paired with.
70. A share is signed by its sender's member signing key, derived from
    the member key, and its id is bound into the fingerprint people
    compare. An `age` recipient only encrypts: anyone holding a member's
    public key could write a share naming any sender, so the name alone
    proves nothing. Deriving the signing key keeps one secret
    per person (pairing and rotation carry it unchanged) and stores
    nothing new; binding its id into the compared fingerprint means the
    comparison people already make checks the signing key too, with no
    second fingerprint and no change to the member id the inbox folders
    use. A member recorded from an older key file has no signing key and
    their shares are said to be unchecked until the file is taken again. A
    QR code cannot hold a signature (an ML-DSA-65 signature alone is longer
    than the code), so it carries the share unsigned, which the receiver
    is told.
71. A vault of kind `development` relaxes, for its secrets alone, the
    checks a production or personal secret needs and a developer's machine
    finds heavy: injection variables, the folder pin, the default pin, the
    `tsm run` command pin, the prompts' limits and wait, and the folder
    answer preselected. The secret decides, not the device: a developer's
    machine still guards its personal and production secrets strictly,
    and a request that also names one of them is decided strictly. Each
    check is switched per vault in its metadata, which every device reads,
    so a writer of the vault decides them, as it decides the secrets
    themselves. A server serves a development vault only when named, so a
    development secret does not reach a production machine by default.
72. Grants accumulate, so they are kept by selection: one filter model
    (`TomSecretsGrantFilter`), the same in the app, in `tsm` and on the
    wire, selects them by device, address range, label, kind, program,
    secret, decision, approver, age, use and pin, and a selection is
    revoked or changed as one action, written once and audited once. A
    device's addresses live in its own record, written by the device
    itself, so a grant stays as it is and a range selects the devices
    where they are now; labels are the user's, for groups addresses do not
    make. `tsm` shows a selection of more than one grant before it changes
    it unless told `--yes`, and needs command-line approvals for any of
    it, since a program running `tsm` could otherwise learn whom to
    impersonate or revoke what the user relies on.
73. A server's keys are given to it in a key file of its own (6.10),
    not by the primary vault it would otherwise unlock: a server is the
    machine most exposed, so it holds only the vaults it serves, its own
    grants and its approvers' public keys. The file is sealed to the
    server's and its approvers' slot keys, so a writer needs only public
    keys and every approver can read what it last wrote; it is signed by
    an approver the server recorded at pairing, so a writer of the
    repository who is not an approver cannot hand a server keys or grants;
    its path is bound in, so one server's file is not another's; and its
    version, raised by every write, refuses an older file put back. Two
    approvers' writes merge by the version per vault, so neither loses
    the other's vaults or grants.
74. A server in server mode (6.11) unlocks without a master password:
    it is a machine nobody types at, and a password kept for an
    unattended start would open the primary from anywhere. Its device
    settings, and with them its slot key and the approvers it trusts, are
    opened under a key derived from its identity key, so they lie behind
    the strongest boundary each platform gives that key; where that is a
    plain file of a user other than root (Linux without the system
    install) server mode is refused rather than weakened; a service
    running as root keeps it in root's file, since root on the machine
    reads whatever the service holds anyway. What needs the primary or the user's password is
    refused, never approximated, and a refused or missing key file leaves
    the server serving what it took last, since a server that stopped at
    every unreadable file would fail its programs over a mistake a desktop
    corrects in a minute.
75. A server's grants are written by its approvers into its key file
    (6.10), on every path a desktop writes a grant on, so a server
    in server mode keeps the approvals it was given and the user approves
    the same way for every host. What only the server knows, a lasting
    answer given on it and the use of a grant near its end, it asks its
    approvers to write over the approval link: it never writes the file
    itself, so the file stays signed by devices the user holds, and an
    approver checks the server's own signature before it writes such a
    grant. `approval.issue` carries only a code, so for a server the
    approver finds the request in the waiting file the server published;
    without it the token answers that one request, as it would for any
    host.
76. A server paired before server mode is moved by an approver and then by
    itself, never in one step from either side: only an approver may say
    which vaults a server holds and move its grants (the server would
    choose its own), and only the server can re-key its device settings
    and forget the keys in its keychain. The switch refuses until its key
    file opens, so a server never ends between the two modes with neither
    the primary nor its vaults, and the container is replaced only by a
    complete new file. The primary's keys are not rotated by the move: a
    rotation needs the user, and one rotation after the last server moved
    covers them all, so the record keeps the mark and the app offers it.
77. A device's security profile is a statement signed by an approver
    device, not a device setting, so a process of the user or a changed
    file on the device cannot loosen it, and every relaxation is scoped to
    the secrets of development vaults, so a profile can never weaken the
    checks of a production secret: a request mixing kinds is decided
    strictly, and what a device's own settings say may only tighten.
    Missing, unknown and unverifiable statements are `production`.
    Setting a development profile takes the master password typed again,
    as the change that relaxes checks; going back to `production` takes
    nothing, as it only tightens.
78. A long-lived cloud key or GitHub App key is kept as a source the
    service derives short-lived credentials from, so a program never holds
    the key itself and what leaks from it expires by itself. The service,
    not the program, signs with the source (SigV4, RS256); the credential
    is kept per program until 5 minutes before its expiry, so a program
    calling often does not ask STS or GitHub each time. A failure is
    `unavailable` with reason `derive` and never falls back to the source.
    A login reaches a source only in its own vault, so a writer of one
    vault cannot draw on another's keys. Only a development vault on a
    development profile may serve a source directly, and only when the
    entry and a named field ask for it.
79. A device's audit is a hash chain whose head it signs with its approver
    key, shipped to its approvers over the approval link and, without one,
    through the repository sealed to their slot keys; the approvers verify
    and hold it, and alert when it breaks, goes unsigned or falls behind.
    Root on the device can then stop the audit or lie from the moment of
    the compromise, but not change or remove what went before unnoticed.
    The device keeps its own records until an approver acknowledged them.
    Only a development workstation may keep development secrets' records to
    itself, and only when its setting asks for it.
80. A compromised device is answered in one step: revoked with its grants,
    approval links, waiting requests and slots, then a report of what its
    audit shows it served (certain) beside every vault it held keys for
    (the worst case), and the rotations of those vaults and the served
    secrets started. The master password is typed again for it, and
    another trusted device approves it where one exists, so an attacker
    holding one unlocked device cannot use it to throw out the others.
81. Unusual use is alerted by the approvers from the shipped audit, not by
    the host, so a compromised host cannot silence the alerts without its
    audit falling behind. The rules are fixed thresholds a person can read
    (a first use under a grant, a burst against the program's own median,
    repeated refusals), relaxed only for development secrets on a
    development profile and only made stricter by settings; "Expected"
    teaches one program for 7 days and nothing else. The approver keeps
    only ids and decisions on disk and reads the records again from the
    audit it holds, so its state names no secret.
82. The smaller hardening items of the comparison with the big secret
    managers, security before convenience: a system secret has a maximum
    age (365 days unless its vault or entry says otherwise, a device only
    shortening it), reminded of once a week from 30 days before, never for
    development secrets unless asked; a server in server mode on the
    `production` profile refuses to unlock (and stops) while core dumps are
    on or another process of the user could attach, and warns of a memory
    it could not lock and of unencrypted swap, the development profiles
    warning of all four; a grant may name the systemd unit its program
    runs in (`tsm-grant-v3`), preselected at the approval of a program a
    unit started, and the same program outside it is refused (`unit`).
    Root can still place a process in the unit; a user's process cannot.
83. The device setting `allowedInjectionVariables` lets the injection
    variables it names through only for value requests of development
    secrets on a development profile; on `production`, for a personal,
    shared or system secret and for the ssh-agent it counts for nothing
    (status names it ignored). It was the one local setting that loosened
    a check for every secret, which the profiles' rule (a device's own
    settings only tighten) forbids; a program that needs such a variable
    for production secrets is started without it (a wrapper that unsets
    it, or the setting in the program's own configuration). On a
    development device it narrows the development relaxation to the names
    listed when `security.injectionVariables` turns the relaxation off,
    and it never reaches a development vault whose `tsm.development` keeps
    the injection check.
84. A server needs no access to the primary vault's repository. Its key
    file, waiting requests and audit batches live in a control location of
    its own, in one of five layouts offered safest first (one repository
    per server, per server type, vault repositories with a separate
    control repository, one repository for all servers; beside the primary
    only for servers paired before, flagged by `tsm doctor`), and a server
    leaves the primary's repository through a pointer key file without
    stopping. A new server is read-only by default: it writes nothing to
    any repository, refuses saves, and sends its waiting requests and
    audit over the approval link or into its approvers' relay mailboxes,
    sealed to their slot keys; with neither the request waits with its
    code and the audit stays on the server. The answers come back through
    its key file as before. Each server machine has one token of its own,
    typed and checked on an approving device: it reaches the server's
    repositories and never the primary's, and for a read-only server it
    only reads. A stolen server token then reads that server's sealed
    files and nothing else, and cannot delete another server's files or
    the primary's.
85. **[D]** A device holds several primaries as realms, each with its own
    master password, keys, grants, approvals, links and audit, so one
    device serves a person's own vaults, a family's and an employer's
    without one owner's approvers deciding for another's secrets. A
    reference names its realm by the device's own local name (a prefix,
    or a `realm:` binding for tools that only add bindings), never by a
    server's id, so the same program runs unchanged against realms with
    the same name on different servers; an unqualified reference is the
    device's default realm, which keeps every reference written before.
    A realm made with a uid carries it in its signed bytes, so an object
    of one realm never verifies in another; a primary made without a uid
    stays a legacy realm whose bytes do not change.
86. **[D]** A tsm server is the relay server grown into a store, not a
    second server: one `tom_core_server` application, one identity, one
    deployment, the relay's limits and blocks reused. It keeps ciphertext
    it cannot read and decides who may fetch and write it from device
    lists the client's own devices sign: the owner administers tenants
    and capacity with a key of its own and never holds a realm's keys or
    signs its lists, so a compromised owner key can deny service but
    cannot read or redirect a vault. Each realm has its own storage made
    by the server from ids it checked, so two clients never share a
    directory or a repository, and a request for another client's realm is
    the same `not_found` as for none.
87. **[D]** A write to a server is a signed fast-forward with a version
    above the head's, so the server can neither forge a write nor roll a
    vault back; it can withhold or fork, which the signed heads, the
    head log with its tree heads and the gossip between devices detect,
    and a device then stops writing that vault until its user chose.
    Prevention would need a consensus the product's two-device fleets
    cannot provide; detection with a hard stop is what Certificate
    Transparency gives its clients.
88. **[D]** A client's first device is admitted by an invitation: a link
    with a 128-bit secret and the server's fingerprint, and a short code
    sent another way, joined in SPAKE2 with ML-KEM-768 as pairing joins
    its code. Neither alone admits anything, five wrong codes burn the
    invitation, the server proves its identity key inside the channel,
    and the owner sees which device used it. The device makes its keys
    itself, so the owner never sees them.
89. **[D]** An existing GitHub realm moves to a server without copying:
    the server adopts the repository and devices switch one by one, both
    paths keeping the version and fast-forward rules. Parallel access is
    allowed because a fleet cannot switch at once, and documented as
    outside the server's guarantees; server-only mode ends it and alerts on
    any write the server did not make. Moving between storage kinds keeps
    each vault's head and its write record, not the older history.
90. **[D]** Where the server cannot be reached directly, the device still
    talks to the server alone: through a relay (R3) or a tunnel provider
    (R4) it runs a hybrid Noise handshake to a link key the server's
    identity key signed, and the store API runs inside unchanged. The
    relay and the provider see only that a stream to a server was used,
    when and how much. The handshake is `NK` because the device
    authenticates inside with the store's session, exactly as on direct
    HTTPS, so one authentication serves every path. A relay checks a
    tunnel registration's signature, so nobody else registers a server's
    id; a relay that lies about it is caught by the device's pin.
91. **[D]** A device that cannot reach the server is admitted by two
    files carried by a person, bound to the invitation by a proof under a
    key from the link secret and the code, sealed to the server's link key
    and the device's slot key, and signed by the server's identity key:
    the person carrying them learns nothing that admits a device, and a
    wrong code counts as one at the redemption does.
92. **[D]** Object storage is a storage kind like the others, its head
    records replaced only by conditional writes, so several server
    instances may share a bucket without a lock of their own; a store
    without conditional writes is refused rather than run unsafely.
93. **[D]** A backup holds ciphertext and records, never a vault key,
    secret key or GitHub token, so it may lie anywhere. The sealed form
    adds that its place learns nothing but a size and a time: its only
    plain part is a header naming neither server nor client, bound to the
    sealed content by its hash.
94. **[D]** The owner may be one key or several with a threshold, so an
    operator managing a server at a client can neither admit nor remove
    a client alone; reading needs one key, changing the threshold. A
    change waits as a proposal every signer can read before signing. Keys
    wrapped by a cloud KMS keep a copied server from starting elsewhere,
    at the price of trusting the cloud provider with them.
95. **[D]** A workload machine always makes its own keys and is enrolled
    by one of four ways, from a person over SSH to its platform's
    identity, so nothing secret is baked into an image and an image can be
    copied freely. A token proves only what an approver decided for one
    use within an hour; a platform identity is matched against a policy an
    approver signed, and only an agent the policy names may act on it, so
    a group grows unattended without any machine approving itself.
96. **[D]** Machines that run one service form a group with one key file,
    one set of grants and pins, and a member list the approvers sign: a
    caller trusts the group, never a member, so replacing members changes
    no pin, and a fresh member takes the pins and vault versions from the
    file rather than from its first use. Members never approve anything.
97. **[D]** Kubernetes and serverless get four ways each, from the
    strongest (a node service identifying pods through the kubelet, a
    gateway checking each function's platform identity) to the most
    compatible (Kubernetes Secrets, the cloud's secret store), the latter
    named with what they give up. A gateway authenticates once per session
    by platform identity and is itself checked against the group's
    approver keys, so a function holds no secret of its own.
98. **[D]** Updates keep state on a volume or sealed by a cloud KMS, carry
    grants to a new program version only through a release key an
    approver scoped, and never through first use; state formats are
    versioned, migrated forward with a backup and never read backwards;
    groups tolerate two versions during a rolling update.
99. **[D]** Every component reports its versions and serves `/health`,
    `/ready` and loopback `/metrics`, none of which names a secret or a
    program, so operating it needs no access to what it protects.
100. **[D]** An environment profile's lasting grant is a subject of its
     own, `tsm-env`, naming the digest of the profile's plan, not a
     `tsm-run` subject with more members: the signed grant object keeps
     its format, a `tsm-run` grant written before never covers a run with a
     profile, and a profile changed in any variable, reference, delivery or
     dimension asks again. `profile.resolve` is answered without a grant:
     it answers which entries a profile names and never a value, and every
     value it plans is decided by the grants when `getMany` reads it.
101. **[D]** A file's password is found by the file's content, not its
     path: the key is the SHA-256 of its bytes (5.7), kept in the entry's
     URL fields so that the vault format, the merge and the editors need
     nothing new, and never matched against a page. A saved file has new
     bytes, so the helper moves the key (`rekeyFile`) without a prompt but
     only on entries its grants already cover: it learns no password by it
     and cannot reach an entry it could not read. The request is named
     `rekeyFile` because `rekey` is the approval link's key renewal (9.7).
102. **[D]** A generated value is made inside the service and never
     answered (5.10): the program receives the reference and a key pair's
     public half, and reads the value like any other when a tool needs it.
     A read grant does not let a program make or replace a value, a write
     that may break what uses the old one: an approver confirms each
     generation, once, never as a lasting grant. Only a development vault on
     a device whose profile relaxes its checks lets the program's grant
     decide it, so a development setup runs without a prompt. An existing
     entry is refused unless `replace` asks for a new value, and the old
     value stays in the entry's history. An existing entry is `denied`
     reason `exists` rather than a new error kind, so no client library
     needs a kind it does not know.
103. **[D]** A program that needs a secret only the user has requests the
     entry (5.11) rather than asking the user to paste it: the service makes
     the entry with the fields empty and marked, the apps list it with who
     asked and why, and the program learns only whether each field is set.
     Neither request carries or reveals a value, so no approver is asked;
     the grant that would let the program read the entry decides both, so
     a program learns nothing about an entry it could not read, and a
     program without one is refused rather than prompting the user for an
     entry they never heard of. A file is an attachment of the field's
     name, and the standard fields may be requested, so an existing login
     can be asked for its password.
104. **[D]** A value request says why it reads (`purpose`, 5.2), so the
     approver sees it in the prompt and the audit says why each value was
     read, not only which program read it. It never decides anything: a
     program could write any text there, so a decision resting on it would
     rest on the program's word. A tool the workspace builds keeps its
     grants across rebuilds by release statements of a release key kept in
     the vault (6.31), its grants still pinned by hash: a build the key
     signed is carried, any other build is asked about. The key is made
     inside the vault (`release-key`, 5.10) and read for each signing under
     its own grant, and one key for every host of the realm (`*`) spares
     registering it and publishing each build per host.
105. **[D]** A program that copied a value elsewhere learns whether the
     copy still equals the vault's value by a fingerprint (5.12), a keyed
     hash whose key stays in the vault, rather than by reading the value
     or the copy's own hash. A plain hash of a value could be checked
     against guesses by anyone who saw it; a keyed one cannot, and a key
     per context keeps a fingerprint of one deployment from matching
     another's. The key is the vault's, kept in the vault like its other
     metadata, so every device gives the same fingerprint; a comparison
     takes the copy into the service, so the key never leaves it. A
     fingerprint is decided as a read of the value would be: whoever may
     read the value may learn whether a copy equals it, and nobody else.
106. **[D]** Configuration that is not secret but belongs with the
     credentials (a publisher profile) is an entry of its own type
     (`config`, 5.13) that programs read without a prompt, rather than a
     file beside each project or a secret read under a prompt. The type,
     not the caller, says it is not secret: `config.get` reads only
     `config` entries and refuses one that holds a protected value or an
     attachment, so it never answers a secret; the apps keep such fields
     out of it. It is still decided by the program's grant, with no
     prompt, as a requested entry is, so only a program that may read the
     vault reads its configuration.
107. **[D]** A program lists the vaults of the device with their kinds and
     environments (5.14) so a setup offers them instead of asking for
     store names, and so a tool can refuse to put a production
     environment's secrets into a development vault before it reads
     anything. The listing holds names, kinds and dimension values, which
     every program the device grants anything already learns from its
     references and errors; it is given only to a client holding a grant,
     so a program the user never approved learns nothing, and it carries
     no entry and no value.
108. **[D]** A Docker host's containers are named by their Compose
     project and service (6.34), as a cluster's pods by their service
     account: the labels Compose writes are the deployment's own name for
     a service, stable across restarts, new containers and scaling,
     whereas a container's id and name are not. A container outside
     Compose has no such name and is refused rather than named by its id.
     The image is pinned by its image id, present for local builds, which
     carry no registry digest. The service runs as root with the host's
     PID namespace and the Engine's socket; anyone who may reach the
     Engine may already act as root on the host, so separating containers
     from the host's administrators is not attempted.
