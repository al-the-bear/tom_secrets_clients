# tom_secrets_tsm

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.

`tsm`, the Tom Secrets Manager on the command line: reads secrets from the
local secrets service (`get`, `run`) and starts, unlocks and administers it.

## Overview

The Tom Secrets Manager keeps secrets in KDBX vaults and serves them to the
programs of one machine through a local **secrets service**. A program asks
the service for a secret by a **reference** (`telegram.bot_token`,
`fleet/Db/Main#UserName`); the service resolves it, asks for an approval when
no grant answers the request, and returns the value. `tsm` is the command line
for both sides of that:

- **Reading.** `tsm get` prints one value, `tsm run` starts a command with
  secrets in its environment. Shell scripts, deployment scripts and programs
  without a client library read their secrets this way; `tsm generate` has
  the service make a new secret (a password, a key pair, a signing key, a
  certificate) and prints only its reference and public half.
- **Administering.** `tsm pair` sets a new machine up, `tsm start` and
  `tsm unlock` bring the service up, `tsm status`, `tsm keys`, `tsm audit`
  show what it does, and `tsm approve` answers approvals by approval code;
  on a trusted device, `tsm approvals --watch --host <server>` answers a
  server's waiting requests through the vault. On a headless machine,
  without the desktop app, `tsm` is the only way in.

`tsm` never opens a vault itself and links neither the core nor the KDBX
layer: it speaks the client protocol to the service, and the admin protocol
for the administering commands. It is a native executable, because the
service identifies a client by its executable: a `tsm` run by `dart run`
shows up as the Dart VM. Run from its source, `tsm` has no folder of its
own: it looks for no service beside the Dart VM (`--service` or
`TSM_SERVICE` names one) and makes no helper links there
(`integrations install git` and `docker` need the built `tsm`).

## Installation

### From a release

Each release of the Tom Secrets Manager is a release of the GitHub repository
`al-the-bear/tom_binaries` (tag `tom_secrets_manager-v<version>`):

| Archive | Use | Where `tsm` is |
| --- | --- | --- |
| `tom_secrets_manager-<version>-<platform>` | a desktop: the manager app with the service and `tsm` inside it | the app's `tsm/bin` folder (on macOS `Tom Secrets Manager.app/Contents/Resources/tsm/bin`) |
| `tom_secrets_tsm-<version>-<platform>` | a server without a desktop: `tsm` and the service alone | `bin/`, beside `tom_secrets_service` |

To use `tsm` from a shell, link it onto your `PATH`, for example on macOS:

```sh
ln -s "/Applications/Tom Secrets Manager.app/Contents/Resources/tsm/bin/tsm" /usr/local/bin/tsm
```

The service takes admin commands only from the `tsm` (and the manager app) in
its own folder, or from an executable its bootstrap file names in
`admin_executables`. Use the `tsm` of the release for administering.

### From pub.dev

```sh
dart pub global activate tom_secrets_tsm
```

This `tsm` runs in the Dart VM (Dart SDK 3.10 or later). It reads secrets
(`get`, `run`, `ref`) and is approved like any other interpreted client, but
the service refuses its admin commands (`denied`, reason
`wrong_executable`).

### Building it

```sh
dart compile exe bin/tsm.dart -o build/tsm
```

The result is one file with no native library beside it: `tsm` links neither
the core nor `tom_pqc`, so it has no build hook. Place it beside the service
executable, or name it in the bootstrap's `admin_executables`.

## Quick start

On a machine that is set up (by the desktop app's First run, or by
`tsm pair`, see the [user guide](doc/tsm_user_guide.md)):

```sh
tsm start --unlock          # asks "Master password:"; prints started, unlocked
tsm get telegram.bot_token -n
tsm run --map BOT_TOKEN=telegram.bot_token -- ./bot
tsm status
```

- `tsm get` prints the value to standard output; `-n` adds a line break.
- `tsm run` fetches the reference, starts `./bot` with `BOT_TOKEN` in its
  environment and exits with the bot's exit code.
- If the request needs an approval and an approver is connected (the desktop
  app, or a trusted device over the approval link), the approver is asked.
  Otherwise `tsm` prints an approval code on standard error; see
  [Approvals](doc/tsm_user_guide.md#approvals-from-the-command-line).

## Commands

`tsm <command> [arguments] [options]`; `tsm --help` and
`tsm help <command>` describe each one, `tsm --version` prints the version.

### Reading

| Command | What it does |
| --- | --- |
| `get <ref> [--field F] [--dim name=value]… [--no-wait] [--timeout S] [--base64] [-n] [--purpose TEXT]` | Prints the value of the reference's field to standard output, as it is, without a trailing line break unless `-n` (`--newline`). A binary value is printed only with `--base64`. `--no-wait` answers at once instead of waiting for an unlock or an approval (exit 4 when locked, exit 5 `approval_needed` when no grant covers it, its prompt left in the app); `--timeout` waits at most that many whole seconds. |
| `generate <ref> --kind K --purpose TEXT [--param name=value]… [--dim name=value]… [--replace] [--public-out FILE] [--no-wait] [--timeout S] [--json]` | Has the service make the entry's value (`password`, `random`, `ed25519`, `rsa`, `ec`, `ssh`, `pgp`, `android-keystore`, `x509-self-signed`, `release-key`) and prints its reference and, for a key pair, its public half; never the value, which `get` and `run` read later. An approver confirms it (`--no-wait`: exit 5 `approval_needed` at once); an existing entry is `denied` `exists` unless `--replace`. |
| `request <ref> --field SPEC… --purpose TEXT [--dim name=value]… [--state] [--json]` | Asks the user to fill an entry (a token, a signing identity): the service makes it with the fields empty, the app lists it on its Proposals screen; prints its reference and the `tsm-entry:` link that opens it. `--state` prints which fields are set, never a value, and exits 1 while one is empty. |
| `config <ref> [--field F [-n]] [--dim name=value]… [--purpose TEXT] [--json]` | Prints the fields of a configuration entry (type `config`: shared configuration that is not secret, such as a publisher profile) as `name=value` lines, or one field, with no prompt; any other type is refused. |
| `fingerprint <ref>… --context TEXT [--field F] [--dim name=value]… [--compare-stdin \| --compare-file PATH] [--purpose TEXT] [--no-wait] [--json]` | Prints each value's fingerprint in the context (a keyed hash only the service can compute) with its version, never the value; with `--compare-stdin` or `--compare-file` whether a copy of the one value is the same (`same`, exit 0) or not (`different`, exit 1). |
| `run [--map VAR=ref]… [--file VAR=ref]… [--pipe VAR=ref]… [--env-file FILE] [--dim name=value]… [--purpose TEXT] -- <command> [args…]` | Fetches every reference with one `getMany`, so one approval prompt lists them all, then starts the command with the variables added to its environment; each `--file` value is written to a temporary file whose path is the variable; each `--pipe` value is served once through a named pipe whose path is the variable (Linux, macOS). |
| `ref parse <ref>` | Prints the parse result as JSON (`canonical`, `target`, `field`, `fieldGiven`, `qualifiers`). |
| `ref format (--key K \| --store S --path SEG… \| --store S --uuid HEX) [--field F] [--qualifier name:value]…` | Prints the canonical form of a reference built from its parts; `--path` is repeated per segment, `--uuid` takes the entry UUID's 32 hex digits without the `~`. |

About `run`:

- Standard input, output and error are passed through; SIGINT and SIGTERM
  are forwarded (on Windows, Ctrl-C and Ctrl-Break); `tsm` exits with the
  command's exit code.
- If any reference fails, the command is not started and `tsm` exits with the
  first failure's code. A binary value cannot be an environment variable and
  fails as `malformed`.
- An `--env-file` holds lines `VAR=<reference>`; empty lines and lines
  starting with `#` are skipped. It contains no secrets, so it may be
  committed beside a project.
- `--dim` applies to every reference of the run.
- `--file VAR=ref` fetches the value with `getFile` and writes it to a
  temporary file only the user can read (mode 600, in a directory of mode
  700; on Windows under the user's own temporary folder), named after the
  field; `VAR` holds its path. Without a `#field`, a certificate entry
  gives its private key (`private-key.pem`, or its PKCS#12 bundle), a PGP
  key entry its secret key (`private-key.asc`), any other entry its
  Password. The files are overwritten with zeros and deleted when the
  command ends, also when it fails.
- `--pipe VAR=ref` (Linux, macOS; refused on Windows) fetches the same
  value and serves it once through a named pipe (mode 600) in that
  directory: removed as soon as the command opens it, so no other program
  of the user opens it later; removed unread when the command ends.
- A `--map` value is in the command's environment, which every process
  of the same user can read while the command runs and every child
  inherits: see the user guide's `tsm run` for which option to choose.

### Setting up and running the service

| Command | What it does |
| --- | --- |
| `pair [<host:port>] <code> [--relay RELAY [--token-env VAR] [--relay-api URL]] [--device NAME] [--device-key MODE] [--link ADDRESS:PORT] [--service EXE]` | Sets this machine up by pairing with a machine whose Pairing screen shows the address and the code; then asks for the master password, starts the service and unlocks it. With `--relay` the pairing goes through that relay (after the address, or alone): a GitHub repository (`github:OWNER/REPO`, with this machine's own token read from the variable `--token-env` names), a relay server (`tsm:URL`, its instance token optional) or a magic-wormhole server (`wormhole:URL`, no token). |
| `start [--unlock] [--bootstrap FILE] [--service EXE] [--key-file F]` | Starts the service (prints `started`, or `already running`); with `--unlock` it unlocks it too. |
| `unlock [--key-file F]` | Unlocks with the master password; `--key-file` gives the primary vault's key file when this machine's keychain does not hold it. Without GitHub and without a copy of the primary vault on this machine the unlock is refused (`offline` or `token_expired`, reason `no_copy`). |
| `trust [<words> \| --list \| --remove [--host H]]` | Shows the identity the service presents; with its eight words (or its fingerprint, or a file holding its key) pins it; `--list` lists the pins, `--remove` removes this machine's (with `--host` every pin of that host). |
| `lock` | Locks: drops every secret from memory. |
| `stop` | Locks and stops the service, waits until it is gone (its `service.json` removed, at most 10 seconds), and removes its admin key from the keychain. |
| `reload` | Fetches every store now. |

- `pair` runs the service executable in its pairing mode, which receives the
  pairing; `tsm` prints what the other machine gave (the vaults, the shared
  configuration, the GitHub tokens pasted for this machine), then asks for
  the master password (three tries; one with `--password-stdin`). The address
  is always given: `tsm` does not browse the network for the pairing window.
  `--device` names this machine (default: its host name). `--device-key`
  says where the device settings container's key is kept: `auto` (the
  keychain where one is available, else the primary vault; the default),
  `keychain`, `vault` or `keyfile`. A machine that is set up already (a
  `bootstrap.yaml` in its data directory) is refused.
- `start` reads the bootstrap file `bootstrap.yaml` in the data directory
  (see [Environment variables](#environment-variables)) unless
  `--bootstrap` names another. The service executable is `--service`, else
  `TSM_SERVICE`, else `tom_secrets_service` beside `tsm`.
- The admin key the service hands over at start goes into the OS keychain
  (under `tsm.admin.<start>`, recorded in `tsm.admin.index`). Keeping or using
  a key removes those of services that are gone; `stop` removes the stopped
  service's. Where no keychain answers (an SSH session on Linux), it goes
  into `admin-key` in the runtime directory (0600, removed by `stop`).

### Status and audit

| Command | What it does |
| --- | --- |
| `status [--json]` | The service (locked or unlocked, lock mode, version, this device's key by its id), each store with its state, source and the age of its copy, and the keys a reminder is due for. Prints `not running` and exits 3 when no service runs. |
| `status --device-key` | This device's key (its slot public key) alone, to paste into another device's Pairing screen ("Set its device key…"). |
| `status --ready` | Exit 0 when the service serves (unlocked and, in server mode, its key file current), else exit 4 with why: a probe. |
| `keys [--json]` | Every key with its due date; `*` marks those a reminder is due for. |
| `audit [--since T] [--until T] [--subject S] [--ref R] [--json]` | The audit log: time, outcome, references and the client. Default: the last 7 days; times in ISO 8601. |

`status` explains why a store runs on the copy held (`GitHub not
reachable`, `token expired: enter a new one`) and flags a copy older than
7 days.

### Installing the service

| Command | What it does |
| --- | --- |
| `install [--app EXE] [--no-login] [--service EXE] [--plan]` | Installs the service on its own for you (macOS, Linux, Windows): the tools copied into your install folder, started there at login (a LaunchAgent, a systemd user unit, the Run key), so it keeps running when the app quits, is ended or is updated; `--app` names a manager app it admits. |
| `uninstall [--plan]` | Removes your install and its start at login (on Windows stop the service first). |
| `install --system [--user NAME] [--service EXE] [--plan]` | On Linux, as root (`sudo tsm install --system`): installs the service for every user, root's and set-group-ID to `tsm-identity`, which alone reaches each user's identity key (`/var/lib/tom-secrets-manager/identity`). On Windows, as an administrator: installs one user's service (`--user`, default you) as a Windows service under its own account `NT SERVICE\TomSecrets-<user SID>`, whose data folder only that account and SYSTEM reach. `--plan` lists the commands and changes nothing. |
| `uninstall --system [--user NAME] [--purge] [--plan]` | As root (Windows: an administrator, for one user): removes it; the identity keys stay unless `--purge`. |
| `pair --system [--user NAME] <host:port> <code>` | Windows, as an administrator, with the installed `tsm`: sets the system-installed service up by pairing and prints its identity words. |

The system-installed service runs as the user who starts it, drops the group
once it has read that user's key, and uses the user's default directories.
The user's other programs cannot read the key or the service's memory.

### Approvals and grants

| Command | What it does |
| --- | --- |
| `approvals [--json]` | The requests waiting on this host, with their approval codes. `tsm` cannot answer a prompt. |
| `approvals --watch --host H [--interval 15s] [--json]` | The requests waiting on the paired host `H`, published beside the primary vault, listed as they come and answered by typing; `--once` lists them once, `--answer ID --decision D` answers one. |
| `approve <token>` | Redeems the one-time approval token (26 base32 characters) that a trusted device issued for a waiting request. Spaces and dashes are ignored, lower case is accepted. |
| `approve -` | The same, the token read from standard input. |
| `approve` | Has the service reload the primary vault and take the approval records written there for waiting codes. |
| `approve-code <code> --host H [--decision once\|always\|never] [--secret ref\|store\|all]` | On a trusted device: prints the token for an approval code shown on host `H` (defaults `once`, `ref`). |
| `grants [list] [--host H] [--json]` | The grants of the allow list. |
| `grants revoke <host> <grantId>` | Revokes a grant. |
| `allow <host> <subject> <ref\|all> [--never] [--pin P] [--expires E]` | Pre-approves: a grant for `<host>`; `--never` makes it a never grant, `--pin` sets its pin (`hash` or `off`), `--expires` its end (`30d` or a time); a sync exception's subject is `k8s-sync <cluster>/<namespace>` or `cloud-sync <store>/<name>`. |
| `sync --to kubernetes --namespace NS [--cluster C] [--interval S] [--once]` | The sync controller (K-D) in a Kubernetes pod: writes the Secrets the service plans (entries with `tsm.sync.kubernetes`; a production secret only under the approvers' exception), labelled, and removes those no entry asks for any more. |
| `sync --to aws-secrets-manager\|aws-ssm\|gcp-secret-manager\|azure-key-vault --name N [--region R] [--project P] [--vault URL] [--endpoint URL]` | The same into a cloud's secret store (L-D): entries with `tsm.sync.<store>`, a production secret only under the approvers' `cloud-sync <store>/<name>` exception, tagged as tom-secrets-manager's. |
| `bundle --refs FILE --kms aws:\|gcp:\|azure:KEY [--out F] [--expires E] [--subject S]` | Seals the values into a KMS-sealed deploy bundle (L-C) a serverless function opens at cold start with its own cloud identity. |

`approve-code` and `allow` run only on a device whose manager app has
switched command-line approvals on.

### Device settings and vault repositories

| Command | What it does |
| --- | --- |
| `settings [get [key]] [--json]`, `settings set key=value ...` | Prints this machine's device settings; changes them after asking for the master password (for example `offlineCache=true`, which keeps the last fetched file of each `github:` vault on this machine; off by default: the vaults are held in memory only). |
| `compact <owner/name>` | Cuts the history of a `github:` vault repository now, keeping the repository's own retention. |

### GitHub sign-in

| Command | What it does |
| --- | --- |
| `login [--client-id ID]` | Signs this machine in with the GitHub App: prints the code to enter at github.com/login/device (on any device) and waits; the service keeps the App's tokens and renews them. `--client-id` only while the primary vault (which names the App) cannot be read yet. Without an App named there (and no `--client-id`) it fails with `no_github_app`, exit 6. |
| `logout` | Signs this machine out of the GitHub App; its pasted tokens are used again. |

### ssh and git

| Command | What it does |
| --- | --- |
| `integrations [status \| install <kind> \| uninstall <kind>] [--hosts PATTERNS] [--profile NAME --ref REF] [--registry HOST]… [--every-registry] [--json]` | Shows, writes or removes the ssh block (`IdentityAgent` of the service's agent in `~/.ssh/config`, for `Host *` or the `--hosts` patterns), the git block (`credential.helper tsm` in `~/.gitconfig`, with `git-credential-tsm` beside tsm), the aws block (`credential_process = tsm aws-credentials <ref>` per `--profile` in `~/.aws/config`) and Docker's `credHelpers` per `--registry` or `credsStore` (`--every-registry`) in `~/.docker/config.json`, with `docker-credential-tsm` beside tsm, and **[D]** `office-credential-tsm` beside tsm (`install office`); each is a marked block (for Docker the product's own keys), nothing outside it changes. `uninstall aws --profile` and `uninstall docker --registry` remove one. |
| `git-credential-tsm get\|store\|erase` | tsm under its second name, run by git: `get` answers the login of git's host (picked once in the manager app), `store` proposes a new credential to the app, `erase` is ignored; nothing is answered when nothing matches or no service runs. |
| `docker-credential-tsm get\|list\|store\|erase\|version` | tsm under its third name, run by Docker: `get` answers the login of the registry (picked once in the manager app) as `{"ServerURL","Username","Secret"}`, else Docker's "credentials not found" (exit 1); `list` names the registries of `credHelpers` with their user names, never a secret; `store` proposes a new credential; `erase` is ignored. |
| `office-credential-tsm get\|store\|update\|erase\|version` | **[D]** tsm under its fourth name, run by an office application for a protected file, JSON on standard input: `get {key, name, toModify?, timeoutMs?}` answers `{"password"}` (the login naming the file by its key, picked once in the manager app; `OfficeModifyPassword` with `toModify`) or nothing (no service, no login, a refusal, `timeoutMs` over, default 20 s); `store` proposes the password, named after the file; `update {from, to}` moves the file's key after a save and answers `{"entries"}`; `erase` is ignored. |
| `aws-credentials <ref>` | AWS's `credential_process`: prints an API token entry's access key id (UserName), secret (Password), SessionToken and Expires as `{"Version":1,"AccessKeyId",…}`, one approval. |
| `kube-credential <ref>` | kubectl's exec plugin: prints an `ExecCredential` (the `apiVersion` kubectl names in `KUBERNETES_EXEC_INFO`) with the entry's Password as the token, or a certificate entry's certificate and key, and its Expires. |

### Global options

| Option | What it does |
| --- | --- |
| `--password-stdin` | Reads the master password from the first line of standard input instead of the terminal. For automation: the password then passes through whatever feeds standard input, so keep that as safe as the password. |
| `--help`, `-h` | The help, also per command. |
| `--version` | The version. |
| `--completion=<shell>` | Prints a shell completion script (`bash`, `zsh` or `fish`). |

Passwords are read from the terminal without echo, never from an argument.
Without a terminal, the first line of standard input is read. Between
invocations the admin key stays in the OS keychain; where no keychain answers,
in the file `admin-key` in the runtime directory (the user's alone, 0600),
so a server in server mode, which refuses a claim, is administered over SSH.
Without either, an admin command asks for the master password and claims the
service, which issues a new admin key.

Before an admin command sends anything, and before it asks for the master
password, it checks who answers on the admin endpoint: the runtime
directory and the socket are the user's alone, the process answering runs
as the user and is the service beside `tsm` (or the one `TSM_SERVICE` or
`--service` names). When that fails the command ends with
`service_untrusted` (exit code 12), saying what is wrong and what to do.

It also checks which service it is. Every service has an identity key;
`tsm start` pins it (the service says it to the `tsm` that started it), and
from then on an admin command sends its key proof or a master password
only to the service that proves it holds that key. The master password of
a claim is encrypted to that service. `tsm unlock` and `tsm status` print
the key's fingerprint as eight words, the same words the app's device list
shows on your other devices. `tsm trust` shows the identity, pins a
service `tsm` did not start once you compared its words (`tsm trust
<words>`), and lists and removes pins. A service that presents another key
than the pinned one ends the command with `service_key_changed` (exit
code 13). The checks are run by the service executable beside `tsm`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success (for `run`, the command's own code) |
| 1 | `tsm request --state`: a field is still empty |
| 2 | usage |
| 3 | `not_running` |
| 4 | `locked` |
| 5 | `denied` |
| 6 | `not_found` |
| 7 | `ambiguous` |
| 8 | `malformed` |
| 9 | `timeout` or `rate_limited` |
| 10 | `unsupported` |
| 11 | `internal`, `needs_unlock`, `unavailable`, `offline`, `token_expired` |
| 12 | `service_untrusted`: the admin endpoint is not this user's service, or its identity key is unpinned; nothing was sent |
| 13 | `service_key_changed`: the service presents another identity key than the one pinned; nothing was sent |

Values and listings go to standard output only. Messages, prompts and progress
go to standard error, as `tsm: <kind>: <message>` with the reason, store or
stores the service named.

## Environment variables

| Variable | Used for |
| --- | --- |
| `TSM_RUNTIME_DIR` | The runtime directory, where the service's endpoints are (containers, tests). Default: `$XDG_RUNTIME_DIR/tsm/` on Linux, `$TMPDIR/tsm/` on macOS, else `/tmp/tsm-<uid>/`; on Windows `%LOCALAPPDATA%\TomSecretsManager\run\`. |
| `TSM_DATA_DIR` | The data directory, which holds `bootstrap.yaml`. Default: `~/Library/Application Support/TomSecretsManager` on macOS, `%LOCALAPPDATA%\TomSecretsManager` on Windows, `$XDG_DATA_HOME/tom-secrets-manager` (else `~/.local/share/tom-secrets-manager`) elsewhere. |
| `TSM_CONFIG_DIR` | The folder of the pin file `services`, the service identities `tsm` trusts. Default: `$XDG_CONFIG_HOME/tsm` (else `~/.config/tsm`); on Windows `%APPDATA%\tsm`. |
| `TSM_SERVICE` | The service executable `start` and `pair` run, unless `--service` names one. Default: `tom_secrets_service` beside `tsm`. |

`tsm` and the service must agree on the runtime directory: set
`TSM_RUNTIME_DIR` for both or for neither. The data directory is the
user's alone (mode 0700; on Windows an ACL for the user and SYSTEM): a
looser one is tightened, one another user owns is refused.

Every variable, file and setting of the product is in the
[configuration reference](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/configuration.md).

## Limits

- **No keychain over SSH.** Where no OS keychain answers (an SSH session on
  Linux without a desktop session), the admin key cannot be kept: every admin
  command asks for the master password and claims the service anew. Use
  `--password-stdin` in automation, with the care it needs.
- **Admin commands need the native `tsm` beside the service** (or named in
  `admin_executables`). The `tsm` of `dart pub global activate` reads secrets
  only.
- **`tsm` cannot answer an approval prompt.** It redeems approval tokens
  issued by a trusted device, or approval records written to the primary
  vault.
- **`pair` needs the address.** It does not browse by mDNS, so it works
  across a VPN; the other machine's Pairing screen shows the address.
- **No GitHub token command.** A store whose token expired keeps serving the
  copy it holds; the new token is entered in the manager app.
- A `run` carries at most 256 references; a reference is at most 1,024 bytes.

## Further documentation

| Document | What is there |
| --- | --- |
| [tsm user guide](doc/tsm_user_guide.md) | Task by task: pairing a headless machine, starting and unlocking, secrets in scripts, references, approvals, status, compaction, troubleshooting |
| [The protocol](../../../protocol/protocol.md) | The reference grammar (section 4), approvals and grants (section 7), the error kinds (section 10) |
| [Tom Secrets Client](../tom_secrets_client/README.md) | The Dart client library `tsm` is built on |
| [TypeScript and JavaScript client](../../typescript/README.md) | The npm package for Node.js |
| [CHANGELOG](CHANGELOG.md) | The changes per version |

The manager app's install and first-run guide is the README of the GitHub
repository `al-the-bear/tom_app_secrets_manager`.

## Developing

The command line is a `tom_build_base` tool (prefixless commands, `--` for
`run`'s command).

```sh
testkit :test                  # tsm against the service in-process
dart test --tags integration   # the integration suite
```

The integration suite builds the service binary (`dart build cli`) and starts
it through `tsm start` on demo vaults in a scratch data directory, with the
default approvals in force. It reads with `tsm` and the Dart client, waits on
a locked service, runs a real child process, stops the service and starts it
again, and sets a machine up with `tsm pair` against a pairing window on
loopback. The tests take the service and the core as dev dependencies, which
are not linked into `tsm`.

The user guide's transcripts (`doc/tsm_user_guide.md`, blocks marked
`<!-- transcript <name> -->`) are sessions against a demo installation,
checked by `test/transcripts_test.dart`. The guide shows a Linux
installation; the test writes what is the platform's as there (a path's
separators, the ssh-agent's Windows pipe as `agent.sock`), so the same
guide passes on macOS, Linux and Windows. After a change to what `tsm`
prints, write them again:

```sh
TSM_UPDATE_TRANSCRIPTS=1 dart test test/transcripts_test.dart
```

## Status

Version 0.2.23. The unit suite runs `tsm` against the service in-process; the
integration suite (tag `integration`) runs the built service binary and is
left out of the default test run.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
