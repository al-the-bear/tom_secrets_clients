# Conformance suite

> Part of the **Tom Secrets Manager** by al-the-bear.
> © 2026 Peter Nicolai Alexis Kyaw — BSD-3-Clause, see [LICENSE](../LICENSE).

Every client library of the Tom Secrets Manager runs the same case tables
against the same fake service. The fake service proves that a library keeps
to the [protocol document](../protocol/protocol.md): what it sends, frame by
frame, and what it makes of every answer, error and broken frame. That the
real service keeps to it is proved by `tsm`'s integration suite, which runs
the real [`tom_secrets_service`](https://github.com/al-the-bear/tom_secrets_manager/blob/main/tom_secrets_service/README.md).
The function libraries (protocol.md 6.30: the network gateway's client and
KMS-sealed bundles, for a function where no secrets service runs) run the
gateway table against a fake gateway and fake KMS the same way. A library is
released only when its runner passes every table.

## What it checks

- the connection: finding the service in the runtime directory (the first
  candidate holding it, protocol.md 3.1), `hello` and
  `welcome`, the Windows client token, a service that restarts or drops the
  connection, and a call tried again within the retry window across a
  restart, a service down for a while and a dropped connection (protocol.md
  6.31);
- who answers (protocol.md 3.3): a runtime directory or `client.sock` that
  is open to others, a link, no socket or another user's, and a service
  answering as another user, each refused as `service_untrusted` before
  anything is sent; with `TSM_NODE_SERVICE=1` (a Kubernetes node service)
  root's endpoint accepted, and one of another user, a directory group or
  others may write and a service not answering as root refused;
- `get`, `getMany` and `getFile`: the frames the library sends, the values,
  `progress` while it waits for an unlock or an approval, client tokens,
  rate limits, every error kind;
- the reference grammar: parsing and formatting against the protocol's
  reference vectors, without and with the realm grammar (protocol.md 4.8);
- realms: `hello` takes the feature `realms`, a realm reference is sent as
  written and answered from its realm (`entry.realm`), a realm the service
  does not hold, and a service without the feature refusing a reference
  naming a realm locally as `unsupported`;
- environment profiles (protocol.md 5.9): `hello` takes the feature
  `profiles`, `resolveProfile` reads the plan and never a value,
  `loadProfile` reads every value in one `getMany` naming the plan's
  `profile {ref, dims, digest}`, a profile changed between the two
  (`profile_changed`) resolved once more, the service's refusals passed
  through with no value read, and a service without the feature refusing
  locally as `unsupported`;
- file keys (protocol.md 5.5, 5.7): `hello` takes the feature `fileKeys`,
  `match` and `propose` sent with a file's key in place of a url (with
  `pick`, the file's name and the password to modify), `rekeyFile` and its
  count of entries, a text that is no file key refused locally, a service
  without the feature refusing locally as `unsupported`, and the service's
  refusals passed through; only the libraries whose runners offer the
  actions (the helpers build on the Dart library);
- generated entries (protocol.md 5.10): `hello` takes the feature
  `generate`, `generate` sent with the reference, kind and purpose (and
  the parameters, dimensions, `replace`, `wait` and `timeoutMs` as given),
  answered with the reference and a key pair's public half, progress while
  an approver confirms, the service's refusals passed through, and a
  reference with a field or naming no path, an unknown kind, a purpose
  that is no line and a service without the feature refused locally; only
  the libraries whose runners offer the action (`tsm` builds on the Dart
  library);
- requested entries (protocol.md 5.11): `hello` takes the feature
  `requests`, `entry.request` sent with the reference, the fields and the
  purpose and answered with the `tsm-entry:` link, `entry.state` answered
  set or empty per field with who requested it, the service's refusals
  passed through, and a reference with a field, no fields or a name twice,
  a purpose that is no line and a service without the feature refused
  locally; only the libraries whose runners offer the actions;
- concurrency and sequences on one client;
- what every library must report when the service breaks the protocol;
- the function libraries (the gateway table): a session taken with the
  function's proof, bound to the session's nonce, and checked before
  anything is read (the member statement unsigned or signed by an approver
  not trusted, the member removed, the session signed for another
  certificate, the identity's signature not holding, an expired session,
  each refused with its reason and no request after it); values kept with
  their versions and read again only on refresh; `getMany` with an error in
  its place; a session the gateway forgot opened again; bundles opened with
  AWS KMS, Google Cloud KMS and Azure Key Vault, an expired one, a changed
  one and an unwrap the KMS refuses.

```text
conformance/
  fake_service/          the fake service (Dart): speaks the client endpoint from a script
  fake_gateway/          the fake network gateway and fake KMS (Dart, built with
                         `dart build cli`: it links tom_pqc's native code)
  cases/*.json           the case tables; references.json and
                         references_realms.json are generated from the vectors
  runners/<lang>/        one thin runner per language, with its runner.json:
                         dart, typescript (the npm package from TypeScript),
                         javascript (the same compiled package from plain
                         JavaScript: one package serves both languages),
                         python (tom-secrets-client, blocking client),
                         go (built inside the client's module),
                         rust (a crate with a path dependency on the client),
                         java (compiled with the client's sources),
                         c (a CMake project adding the client's),
                         cpp (the same, for the C++ client);
                         the function libraries' runners, gateway table only:
                         dart_serverless (tom_secrets_provider's gateway.dart
                         and bundle.dart), go_serverless (built inside
                         clients/go/serverless), typescript_serverless (the
                         npm package @al-the-bear/tom-secrets-serverless),
                         python_serverless (in a venv with the locked
                         cryptography), java_serverless (with Bouncy Castle,
                         fetched by mvn)
  tool/conformance.py    the driver: run, gen, coverage, parity, all
  tool/run_all.sh        self-test, reference table, coverage gate, every runner
  tool/parity_gate.sh    breaks an expectation and an input; every runner must go red
  tool/test_conformance.py  the driver's self-test
```

## Running it

```text
conformance/tool/run_all.sh                 # every runner; --strict: missing toolchains fail
conformance/tool/run_all.sh --runner dart -v
conformance/tool/parity_gate.sh
python3 conformance/tool/conformance.py run --table get --case 'error locked becomes its kind'
python3 conformance/tool/conformance.py gen # after a reference vector file changed
python3 conformance/tool/conformance.py all # self-test, gen --check, coverage, run --strict
(cd conformance/fake_service && testkit :test)  # the fake service's own tests
```

Run from the repository root.

It needs Dart (the fake service is Dart), Python 3.9+ with `jsonschema` and
`referencing`, and each runner's toolchain (Node.js 18+ with npm for
`typescript` and `javascript`, whose build runs `npm ci` and the package's
build in `clients/typescript`; Python 3.9+ for `python`, which runs the
library from `clients/python/src`; Go for `go`, whose build runs `go vet`
and `go build` in `clients/go`; Rust with `cargo` for `rust`; a JDK 16+ for
`java`; CMake 3.16+ with a C99 compiler for `c`, and a C++17 one too for
`cpp`; for the function libraries Python 3.11+ with `venv` and `pip` (the
locked `cryptography` is installed into `ztmp/venv/python_serverless`) and
Maven with a JDK 17+ for `java_serverless`). A runner whose toolchain
is missing is reported **NOT MEASURED**, never passed; `--strict` (and the
`:conformance` stage of the product's build in
[`tom_app_secrets_manager`](https://github.com/al-the-bear/tom_app_secrets_manager))
makes that a failure. Scratch goes to `conformance/ztmp/` (the compiled fake
service and gateway and the Dart and Go runners in `ztmp/bin/`, the other
compiled runners' build folders in `ztmp/` (`cargo`, `cbuild`, `cppbuild`,
`java`, `java_serverless`), the Python runner's venv in `ztmp/venv/`,
one runtime directory per case in
`ztmp/rt/`).

## How a case runs

For each case the driver:

1. makes a fresh runtime directory `ztmp/rt/<driver pid>-<n>`, relative to
   `conformance/` (so the drivers of several runners may run at once)
   (a Unix socket path may not be much longer than 100 bytes), the user's
   alone (mode 0700, as the service makes it), and starts the fake service
   in it with the case's `script` (unless `noService`), waiting for its
   `ready` line; the fake service runs under the umask 077, so its socket is
   the user's alone too; then it applies the case's `tamper` steps;
2. writes the case to the runner's standard input as one line,
   `{"case": name, "runtimeDir": "ztmp/rt/<pid>-<n>", "action": {...}}`,
   with `"environment": {...}` when the case names one;
3. reads the runner's result line, `{"case": name, "result": {...}}`;
4. closes the fake service's standard input; it writes every frame it
   received to its record file and exits;
5. compares the result with `expect.result` (exactly, as canonical JSON), the
   recorded frames with `expect.sent`, `expect.notSent` and
   `expect.connections`, and validates every recorded frame against the
   protocol's JSON Schemas (a client message, valid by its `op`'s schema).

A case of the gateway table runs the same way with the fake gateway in
place of the fake service. It seals the script's bundles into the runtime
directory, listens on two loopback ports (the gateway over HTTPS with a
throwaway self-signed demo certificate, the KMS and the identity endpoints
over HTTP) and answers `ready <json>`. The driver hands that JSON to the
runner as `"gateway"`: `url`, `group`, `approvers` (as `tsm groups bundle`
prints them), `kms` (`aws`, `gcp`, `azure` endpoints) and `environment` (the
demo credentials and identity endpoints a function would have). Its record
is every request with its path: at `/v1/session` a `gateway.auth`, at
`/v1/client` a client-endpoint request carried without its frame id, each
validated against its schema.

The driver, not the runner, starts the fake service, so a runner is only a
loop over its standard input: a few hundred lines in any language. The
runners and the fake service run with `conformance/` as the working
directory, so the runtime directory is short.

## Case tables

A table is `{"note": "...", "service": "...", "cases": [case...]}`.
`service` is `client` (the default: the fake service) or `gateway` (the fake
gateway and KMS); a runner runs only the tables of the services its
`runner.json` names. A case:

| Member | Content |
| --- | --- |
| `name` | unique in its table |
| `script` | the fake service's script (below); `{}` is a service that only welcomes |
| `noService` | `true`: no service runs (`not_running`, or a local action) |
| `platforms` | only on these (`linux`, `macos`, `windows`), e.g. the Windows token |
| `transport` | `unix` or `tcp` for the fake service; default `tcp` on Windows, else `unix` |
| `requires` | `["root"]`: only where the driver runs as root on Linux, which has a second user (nobody); `["nonroot"]`: only where it does not run as root (the user's own files are no root's); elsewhere skipped |
| `environment` | variables the runner gives the library for this case beside `TSM_RUNTIME_DIR` (and over it), e.g. `{"TSM_NODE_SERVICE": "1"}` (a node service, protocol.md 3.3); the driver writes `{runtimeDir}` as the case's runtime directory, `{emptyDir}` as a second directory of the user's own that holds nothing, and `{listSep}` as the separator of a `TSM_RUNTIME_DIR` list (`:`, `;` on Windows; protocol.md 3.1) |
| `serviceUser` | `other`: the fake service runs as nobody (root only), writing its record beside the runtime directory |
| `tamper` | steps on the runtime directory once the fake service is ready: `{chmod: {path, mode}}` (an octal string), `{chown: {path, user}}` (`other` or `self`; root only), `{link: true}` (the directory moved to `<n>-real`, a link left in its place), `{write: {path, text}}`, `{remove: path}`; a `path` is relative to the directory, `.` the directory itself |
| `action` | what the runner does (below) |
| `expect.result` | the result line's `result`, exactly |
| `expect.sent` | the frames the client sent, in order and as many: each a pattern (below) |
| `expect.notSent` | ops the client must not have sent (a local refusal, whether or not the library connected first) |
| `expect.connections` | how many connections the fake service accepted |

A pattern matches a recorded message when each of its members matches:
objects by member, lists element by element and of equal length; `"$any"`
matches anything, `"$absent"` requires the member to be missing, and
`{"$includes": [...]}` a list holding at least those elements, in any order.
So a `hello` pattern names `client.name` (every runner uses
`conformance-runner`) and leaves `version` and `language` to the library,
and a `getFile` case asks only that `features` names `binary` and
`getFile`.

### The fake service's script

| Member | Content |
| --- | --- |
| `welcome` | members merged into the default `welcome` (`protocol` 1, `host` `conformance-host`, `platform` `linux`, no features) |
| `hello` | steps sent instead of the `welcome` (an `error`, then `close`) |
| `rules` | `{match: {op, ref?}, times?, holdUntil?, reply: [step]}`; the first rule that matches and has `times` left answers; `holdUntil: n` holds requests until `n` arrived and answers them in reverse order; an unmatched request is answered `error` `internal` (`details.code` `no_rule`) |

A step is one of: `{send: message}`, where `"$id"` becomes the request's id
and `"$ref"` its reference; `{raw: hex}`, bytes as they are; `{delayMs: n}`;
`{close: true}`, this connection; `{restart: true}`, every connection dropped,
a new socket or port and a new client token, as at a service start;
`{restart: {downMs: n}}`, the same after n ms in which nothing listens (no
socket, the old port refused), as while a service is updated; `{file:
{name, contentHex, chunkSize?, sha256?}}`, a `getFile` answer (`file`, binary
chunks when both sides named `binary`, `end` with the SHA-256 of the content
unless `sha256` overrides it). On TCP the client token of start `n` is the
base64 of the 32 bytes `(31·n + 7·i) mod 256`.

### The fake gateway's script

| Member | Content |
| --- | --- |
| `statement` | `approver` (default), `stranger` (signed by an approver the client does not trust), `unsigned` |
| `member` | `active` (default) or `removed` |
| `tls` | `own` (default) or `other`: the session signed for another certificate |
| `signature` | `own` (default) or `other`: the identity signed another token |
| `session` | `valid` (default) or `expired` |
| `forgetAfterCalls` | after that many client calls answered, every session is forgotten |
| `restartAfterCalls` | after that many client calls answered, the gateway stops listening for `downMs` (default 1000), forgets every session and listens again on the same port |
| `bundles` | `[{file, provider (aws, gcp, azure), expiresIn (seconds, negative: expired), tamper}]`, sealed into the runtime directory |
| `kmsRefuse` | `true`: the KMS refuses every unwrap |

It takes a session only for a `kubernetes` proof whose token is
`demo.<binding>` (protocol.md 6.30's binding of group and nonce), serves
`team/Api/Token` and `team/Db/Main#UserName` and refuses everything else
(`denied`, `approval_needed`). Its identity key (composite ML-DSA-65 +
Ed25519) is made at each start; its approver keys are demo keys from fixed
seeds.

### Actions

| `do` | Members | Result |
| --- | --- | --- |
| `connect` | `client?` | `{welcome: {host, platform, features (sorted)}}` |
| `get` | `ref`, `field?`, `dimensions?`, `wait?`, `timeoutMs?`, `wantClientToken?`, `waitOnRateLimit?`, `client?` | `{value: V}` or `{error: E}`, plus `progress` when any came |
| `getMany` | `refs: [{ref, field?, dimensions?}]`, `wait?`, `timeoutMs?` | `{results: [{value: V} or {error: E}]}` or `{error: E}`, plus `progress` |
| `getFile` | `ref`, `field?` | `{file: {name, size, base64}}` or `{error: E}` |
| `resolveProfile` | `profile`, `dims` | `{plan: P}` or `{error: E}` |
| `loadProfile` | `profile`, `dims` | `{plan: P, results: [{value: V} or {error: E}]}` or `{error: E}` |
| `matchFile` | `fileKey`, `userName?`, `pick?` | `{candidates: [{entryId, title, userName, matchedUrl, hasTotp}]}` or `{error: E}`, plus `progress` |
| `proposeFile` | `fileKey`, `title`, `password`, `userName?`, `toModify?` | `{accepted: {known}}` or `{error: E}` |
| `rekeyFile` | `fromKey`, `toKey` | `{entries}` or `{error: E}` |
| `parse` | `ref`, `realms`?, `canonicalOnly`? | `{parsed, canonical}` (the vectors' shape) or `{error: E}`; with `realms: true` parsed with the realm grammar of protocol.md 4.8 and `parsed` has `realm` and `realmGiven`, else by 4.1 alone; with `canonicalOnly: true` only `{canonical}` |
| `format` | `parsed` | `{formatted}`; a `realm` in `parsed` is written as the prefix |
| `concurrent` | `actions` | `{results: [...]}`, the actions started together, results in their order |
| `sequence` | `actions` (and `{do: pause, ms}`) | `{steps: [...]}` on one client |
| `gateway` | `calls: [{get, field?, refresh?} or {getMany: [{ref, field?}], refresh?}]` | `{results: [...]}`: per call **G** or `{values: [G...]}`, on one client from the case's `gateway` with a `kubernetes` proof `demo.<binding>` |
| `bundle` | `file`, `refs` | `{subject, values: [G...]}` or `{error: E}`: the bundle in the runtime directory opened with the KMS endpoints and environment of `gateway` |

**P**, a plan, is `{profile, dimensions, digest, variables: [{name,
reference, delivery}]}`.

`client` is `{clientToken?, retryWindowMs?}`, the client's options (without
`retryWindowMs` the library's default, 10,000). Every runner names its client
`conformance-runner`.

### Results

- **V** (a value): `encoding`; `base64` (the bytes); `text` for a `utf8`
  value; `textRefused: true` for a `base64` value whose text access the
  library refused; `entry` `{store, uuid, source, fetchedAtMs}`, with
  `realm` when the value names one; `bound`;
  `version` `{modifiedMs, revision}`; `expiresMs` and `clientToken` when
  present; `masked`: the value's printable form shows `***` and not the value
  (unless the value occurs in the reference itself). Times are milliseconds
  since the epoch, so no language's date formatting matters.
- **E** (an error): `kind` (the protocol's kinds plus `not_running` and
  `service_untrusted`) and `reason` when `details.reason` has one.
- **G** (a function library's value): `{text, version}`, the version
  `<modified> <revision>`, or `{error: E}`; a refused session is `kind`
  `session` with its reason (`group`, `member`, `signature`, `tls`,
  `expired`), a bundle's error `expired`, `sealed` or `kms`.

What every library reports, beyond what the protocol states: a service that
breaks the protocol (an answer frame over 1 MiB, an unknown frame type, a
malformed payload, an `error` without `id`, a file failing its SHA-256) is
`internal`; a reference that does not parse, two different fields, and a
request over 64 KiB are refused locally as `malformed` with the reasons
`<rule of 4.6>`, `field_twice` and `frame`; a text that is no file key
(protocol.md 5.7) as `malformed` with the reason `fileKey`; a dropped connection is tried
again within the retry window and then `not_running`.

## Gates

- **Coverage** (`conformance.py coverage`): every error kind (the schema's
  `errorKind`, `not_running` and `service_untrusted`) is expected by some
  case; every message of
  the client endpoint is sent by a client or served by a script in some case,
  except the passkey messages (`passkeys`, `passkeyGet`, `passkeyCreate` and
  their answers, phase C): only the browser host asks them, and the Dart
  library's own tests cover them (`match`, `propose` and `rekeyFile` are
  covered by the file-key table); every action is used. The gateway table uses both its actions and expects every reason a
  session is refused for and every way a bundle does not open.
- **Parity** (`parity_gate.sh`): an expected value changed, then the value the
  fake service sends changed, then a refusal's expected reason, then a
  runtime directory left the user's own instead of opened to others; in the
  gateway table an expected value changed, a member not removed, a session
  not forgotten and a bundle not changed: every runner of the table's
  service must go red each time. The gate edits the tables in place: run
  nothing else of the suite meanwhile.
- **Root** (`buildkit :pipeline ci -- :conformance-root` of the product's build): the suite as
  root in a throwaway Linux container, every runner over every table, the
  cases that need a second user included; elsewhere they are skipped.
- **Schemas**: every frame the fake service records is validated against
  `../protocol/schema/`.
- **References**: `cases/references.json` and
  `cases/references_realms.json` are what `gen` writes from
  `../protocol/vectors/references.json` and `references_realms.json`.

## Adding a runner

A new client library joins the suite with a runner of its own:

1. Write the runner in the library's language, in `runners/<lang>/`. It reads
   one case per line on its standard input,
   `{"case": name, "runtimeDir": dir, "action": {...}}`, runs the action with
   the library against the service in `runtimeDir` (by setting
   `TSM_RUNTIME_DIR` for the library, or the library's own option), names its
   client `conformance-runner`, and writes one result line per case,
   `{"case": name, "result": {...}}`, as canonical JSON (keys sorted,
   compact). The actions and result shapes are the tables above; the runners
   of [`dart`](runners/dart/bin/runner.dart),
   [`typescript`](runners/typescript/src/runner.ts),
   [`javascript`](runners/javascript/runner.js),
   [`python`](runners/python/runner.py),
   [`go`](runners/go/main.go),
   [`rust`](runners/rust/src/main.rs),
   [`java`](runners/java/Runner.java),
   [`c`](runners/c/runner.c) and
   [`cpp`](runners/cpp/runner.cpp) are the models.
2. Describe it in `runners/<lang>/runner.json`:

   ```json
   {
     "language": "<lang>",
     "toolchain": ["<cmd>", "--version"],
     "build": [["<cmd>", "..."]],
     "run": ["<cmd>", "..."],
     "actions": ["connect", "get", "getMany", "parse", "format", "concurrent", "sequence"]
   }
   ```

   A function library's runner adds `"services": ["gateway"]` and offers
   `["gateway", "bundle"]`; it reads the case's `gateway` member as well.

   `toolchain` is the command whose failure makes the runner NOT MEASURED;
   `build` the commands that build the library and the runner; `run` the
   command that starts it; `actions` the actions the library offers. Commands
   run in `conformance/`; `{exe}` becomes `.exe` on Windows,
   `{python}` the interpreter running the driver, `{venv:<name>}` the
   interpreter of `ztmp/venv/<name>` (which the build makes with
   `{python} -m venv`), `{pathsep}` the class-path separator. Build output goes
   under `ztmp/` (`ztmp/bin/` for a single executable).
3. Run `conformance/tool/run_all.sh --runner <lang> -v` until every table
   passes, then `conformance/tool/parity_gate.sh --runner <lang>`, which must
   turn it red.

The driver finds every `runners/*/runner.json` by itself; nothing else is
registered. A case whose action the library does not offer (`getFile` before
phase B) is reported as not offered, apart from passes and failures.

## Licence

BSD-3-Clause, see the repository's [LICENSE](../LICENSE).
