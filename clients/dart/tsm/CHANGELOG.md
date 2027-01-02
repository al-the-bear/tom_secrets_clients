# Changelog

## 0.3.9

- **[D]** A Docker host's containers (protocol.md 6.34; tom_deploy's
  `dptsm7`): `tsm allow` names the subject `docker
  <host>/<project>/<service>[ image <id>]`, and a refusal `denied`
  `container` says which grant the approver pre-approves.

## 0.3.8

- **[D]** `tsm config` (protocol.md 5.13; tom_deploy's `dptsm5`): a
  configuration entry's fields as `name=value` lines, one field with
  `--field`, or `--json`, with no prompt; any other type is refused.
- On tom_secrets_client 0.4.22 and tom_secrets_service 0.142.0.

## 0.3.7

- **[D]** `tsm fingerprint` (protocol.md 5.12; tom_deploy's `dptsm4`): each
  value's fingerprint in a `--context` with its version, never a value;
  with `--compare-stdin` or `--compare-file` whether a copy is the value
  (`same` exit 0, `different` exit 1), compared inside the service.
- On tom_secrets_client 0.4.21 and tom_secrets_service 0.141.0.

## 0.3.6

- **[D]** `--purpose` on `tsm get`, `tsm run` and `tsm env` (protocol.md
  5.2; tom_deploy's `dptsm3`): why the values are read, shown in the
  approval prompt and written to the audit with each reference; it never
  decides anything.
- **[D]** The recommended pin of a tool the workspace builds (protocol.md
  6.31, decision 104): `tsm generate --kind release-key` makes the release
  key inside the vault, `tsm release sign --key-ref <reference>` signs with
  it (read under this `tsm`'s grant, audited with the purpose `tsm release
  sign <version>`, never written to a file), and `--all-hosts` on `tsm
  release keys` and `tsm release publish` registers the key and publishes
  the statement for every host whose keys live in the primary.
- On tom_secrets_client 0.4.20, tom_secrets_core 0.6.37 and
  tom_secrets_service 0.140.0.

## 0.3.5

- **[D]** `tsm request <ref> --field name[:text|secret|file][=label]…
  --purpose TEXT` (protocol.md 5.11, tom_deploy's `dptsm2`): the service
  makes the entry with the fields empty and the app lists it; `tsm` prints
  its reference and the `tsm-entry:` link that opens it. `--state` prints
  which fields are set, never a value, and exits 1 while one is empty
  (the new exit code 1). On tom_secrets_client 0.4.19.

## 0.3.4

- **[D]** `tsm generate <ref> --kind K --purpose TEXT` (protocol.md 5.10,
  tom_deploy's `dptsm1`): the service makes the entry's value (a password,
  random bytes, an Ed25519, RSA or EC key pair, an SSH, PGP or Android
  signing key, a self-signed certificate) and `tsm` prints its reference
  and a key pair's public half, never the value; `--param name=value`,
  `--dim`, `--replace`, `--public-out`, `--no-wait`, `--timeout`, `--json`.
  `tsm approvals` names a waiting generation by its entry, kind and
  purpose. On tom_secrets_client 0.4.18.

## 0.3.3

- **[F]** `tsm install --system` no longer stops with an unhandled
  `ProcessException` on a machine without `setfacl` (the acl package, not
  in Ubuntu's cloud images): giving the group the TPM is an optional step,
  so the install says it was not done and goes on (the identity keys then
  stay out of the TPM). A required step whose program is missing stops the
  install with its name. The guide says to install `acl` with `tpm2-tools`.

## 0.3.2

- **[D]** `tsm sync --to kubernetes` writes through tom_core's provider:
  `putSecret` with the reference and version as annotations, `listSecrets`
  reading them back and finding a name another writer holds,
  `deleteSecret` removing an orphan (tom_core_secrets_providers 1.8,
  tom_core_secrets 1.3). A Secret holding a value that is no UTF-8 text
  keeps the provider's own request, the port taking text values only.

## 0.3.1

- **[D]** `tsm groups profile <group> production|dev-server|dev-workstation`:
  the security profile every member of a server group takes (protocol.md
  6.12, 6.28; a development profile with the master password); `tsm groups
  list` names each group's profile. On tom_secrets_service 0.137.0.

## 0.3.0

- **[D]** `office-credential-tsm get|store|update|erase|version`, tsm under
  a fourth name, the office applications' password helper (Webwork, the
  Forge's office editor), JSON on standard input: `get {key, name,
  toModify?, timeoutMs?}` answers `{"password"}` for the file the key names
  (`OfficeModifyPassword` with `toModify`), or nothing (no service, no
  login, a refusal, `timeoutMs` over, default 20 s); `store` proposes a
  password, named after the file; `update {from, to}` moves the file's key
  after a save; `erase` is ignored. `tsm integrations install office` links
  it beside tsm.

## 0.2.102

- **[D]** `tsm env <profile>[@name=value,…] [--dim name=value]… --
  <command>`: a command run with an environment profile kept in a vault,
  every variable in one request (one approval for the command, the
  profile and its dimensions), each delivered as the profile says (`env`,
  `file`, `pipe`), the command started only when all were answered, its
  exit code tsm's; `--check` (and `--json`) lists the plan without a
  value and fails where the run would. `tsm run --profile` and
  `tsm run --env-file 'env://<profile>?env=prod'` are the same.

## 0.2.101

- **[D]** `tsm server confidential <host> --release-server <url>
  --release-client <client> --release-realm <realm>` names a tsm server
  that releases the confidential server's slot key when no approver
  answers, the escrow kept in that realm (its words compared, or
  `--release-identity` / `--release-words`); `--release-server none`
  takes it off. The words' hint names the option they go with
  (`--store-words`, `--release-words`).

## 0.2.100

- **`tsm release sign --cvm-measurement`** signs an Azure confidential VM
  image's statement: a state of the vTPM's PCRs (`pcr<n>:<hex> ...`, with
  or without the paravisor's measurement) with `--platform azure-snp` or
  `azure-tdx`; a `--platform` that does not fit the state is a usage
  error. `tsm server confidential --platform` takes the Azure platforms.
  (Tests: service 0.130.0, core 0.6.26.)

## 0.2.99

- **`tsm server confidential <host>`** sets what its approvers accept of a
  confidential VM's platform: `--minimum-tcb bl=4,snp=22` (the least
  SEV-SNP TCB), `--accept-tcb-status UpToDate,...` (the TDX statuses
  accepted) and `--require-collateral yes|no` (whether collateral that
  cannot be had refuses the release); the expectation's `tcb` line shows
  them. A pair or answer it cannot read is a usage error, sent nowhere.
  (Tests: service 0.129.0, core 0.6.25.)

## 0.2.98

- **`tsm server confidential <host>`** sets, escrows, updates and removes a
  server's confidential VM expectation (`--platform sev-snp|tdx`,
  `--release <statement>`, `--escrow`, `--finish`, `--cancel-next`,
  `--host-data`, `--remove`, `--json`), through the service's
  `host.confidential.get` / `.set`.
- **`tsm release sign --cvm-measurement <state>`** signs a release
  statement of a confidential VM image (platform `sev-snp` or `tdx`, the
  launch measurement as its hash); `--previous-measurement` names the
  image it follows.
- The admin-breach warning and `tsm status` name the level
  `confidential`.
- Built on `tom_secrets_client` 0.4.15 (tests: service 0.128.0, core
  0.6.24).

## 0.2.97

- **`tsm enclave parent <config.json>`** starts a Nitro enclave's parent
  (the service executable's `--enclave-parent`) and waits for its ready
  line; `--foreground` runs it attached (a systemd unit), `--log` names the
  log file of a background start.
- **`tsm status` on a parent instance** reads the enclave's status through
  the parent's status socket: its lock state, `identity protection
  measured`, its image and whether the group expects it, the number of
  vaults it serves; `--ready` and `--json` as for a service.
- **`tsm doctor`** names `enclave_not_running` (Nitro Enclaves enabled and
  no enclave running) and `enclave_unexpected` (an enclave whose image the
  group's key file does not expect).
- The admin-breach warning of a server at `measured` is the reduced one
  (tom_secrets_client 0.4.14), acknowledged at that level; `tsm status`
  says its keys are released only to the measured enclave image.

## 0.2.96

- **`tsm server enclave-policy <group>`** (protocol.md 6.11): the group's
  expected Nitro enclave written into its key file (`--kms-key`,
  `--region`, `--principal`, `--release <enclave release statement>`,
  `--finish`, `--cancel-next`; the master password asked), then the KMS
  key policy read with this machine's AWS identity, shown with a statement
  per expected image and what it warns of, and written once you typed yes
  (`--yes`, `--dry-run`, `--kms-endpoint`).
- **`tsm release sign --enclave-pcrs <file>`**: an enclave release
  statement (platform `nitro`, the image's measurements as its hash, from
  the build's `enclave.pcrs.json` or nitro-cli's answer;
  `--previous-pcrs`).

## 0.2.95

- `tsm install --system` (Linux) gives the group `tsm-identity` the TPM
  device (`/dev/tpmrm0`, an ACL entry and the udev rule
  `/etc/udev/rules.d/70-tom-secrets-manager-tpm.rules`), so the service
  seals the identity keys to the TPM; `tsm uninstall --system` takes it
  back.

## 0.2.94

- **The admin-breach warning at every server setup (protocol.md 6.11):**
  `tsm pair --server`, `tsm server make`, `tsm server switch` and `tsm
  install --system` show what anyone with root or administrator rights on
  the server reads (its vaults by name, what stays safe, what limits the
  damage; stronger when only the user's account protects the identity key,
  the macOS service is ad-hoc signed, or core dumps, attaching or
  unencrypted swap weaken it) and go on only with `--accept-admin-risk` or
  a typed `yes`. `make` records the acknowledgement in the server's device
  record (`host.adminRisk`); `pair --server` and `switch` keep it in the
  data directory (`admin-risk.json`) for the server's audit. `tsm server
  acknowledge-risk` acknowledges again when the server serves more vaults
  or its protection dropped.
- `tsm status` prints the identity key's protection level (`identity
  protection system`) and an acknowledgement due; `tsm doctor` flags a
  server whose key only the user's account protects (`identity_store`),
  one whose warning is due (`admin_risk`), and on a desktop the servers it
  approves for (`server_admin_risk`).

## 0.2.93

- **The runtime directory by protocol.md 3.1's candidates:** tsm takes the
  first candidate holding the admin endpoint, else the first (where the
  service it starts binds). On Linux `/run/user/<uid>/tsm` is a candidate
  also without `XDG_RUNTIME_DIR`, so tsm in an SSH session finds a
  system-installed service there (`tom_secrets_client` 0.4.8).
- `tsm status` (and every command that finds no service) names a service of
  the user's that runs in another runtime directory: "not running here: the
  service runs (pid N) in `<dir>`, but this tsm looks in `<dir>`: set …"; with
  `--json`, `elsewhere {pid, directory}`. Not when `TSM_RUNTIME_DIR` is set.

## 0.2.92

- Documentation: `tsm get --no-wait` ends at once also when no grant covers
  the request (exit 5, reason `approval_needed`; service 0.117.0), its
  prompt left in the app; `-n` is `--newline`, not `--no-wait`.

## 0.2.91

- `tsm pair` on a machine without a keychain: the service's refusal
  (`keychain`, before anything is sent) exits 10 with its hint to pair a
  headless server with `--server`.

## 0.2.90

- On `tom_secrets_client` 0.4.4.

## 0.2.89

- **[D]** The device's realms (protocol.md 6.15): `tsm realms [list]` with
  their lock state, `tsm realms add|create|remove|rename|default|leave`
  over the service's realm requests (the server's realms keep `--server`).
- **[D]** `--realm` (and `TSM_REALM`) names the realm of every admin
  request too: `tsm --realm NAME unlock` unlocks that realm alone, `tsm
  --realm NAME status` is its status; `tsm status` lists every realm.
- **[D]** `tsm invite` on a device that has a primary adds the invited
  realm beside it through the running service under `--name`
  (`invite.redeem`, `--offline` as `invite.admission`, `--import` as
  `invite.import`).

## 0.2.88

- **[D]** `tsm pair --realm <name>` (protocol.md 6.15, 9.8): on a machine
  set up already, the running service receives the pairing into a further
  realm under that name (`realm.pair`); the realm's master password is
  asked (none with `--server`, whose realm is unlocked once the other
  machine wrote its key file). Takes `tom_secrets_client` 0.4.2.

## 0.2.87

- **[D]** Realms (protocol.md 4.8): on `tom_secrets_client` 0.4.0, every
  reference may name a realm (`acme:db.main`, `[realm:acme]db.main`);
  `--realm NAME` (global) and `TSM_REALM` read every reference of one call
  in that realm (a reference naming another realm is refused,
  `duplicate_realm`); `tsm ref parse` prints `realm` and `realmGiven`,
  `tsm ref format` writes the call's realm as the prefix. A reference
  naming a realm sent to a service without the feature is refused as
  `unsupported` (exit 10) before anything is sent.
- **[D]** `tsm status --ready` answers by the service's `status.notReady`
  where it reports one (protocol.md 6.31, 6.32: draining, locked, the key
  file not current, no route for a waiting request), the rule `/ready`
  answers by too.

## 0.2.86

- **[D]** Service upgrades (protocol.md 6.31): `tsm state versions` and
  `tsm state rollback`; `tsm doctor` says what each sealed systemd
  credential is bound to (`--credential`, default `/etc/tsm/*.cred`) and
  reports one bound to PCR values; `tsm doctor --update [--to SERVICE]`
  (an ad-hoc signed service on macOS, a seal bound to PCR values, a state
  newer than the release reads); `tsm status` names a migration not yet
  confirmed; `tsm start` exits `unsupported` on a newer state.

## 0.2.85

- `tsm grants prepare` (the next version approved ahead); `tsm release
  keys` and `tsm release publish` with `--host` (a host outside a group);
  `tsm release sign --digest` (an image release).

## 0.2.84

- `tsm groups pins <group>` and `tsm groups pin <group> <grant> <state> |
  --remove` (protocol.md 6.31); an answer for every member of a server
  group in the approval watch (`group`) and with `--answer --for-group`.

## 0.2.83

- State that survives a new image (protocol.md 6.31): `TSM_STATE_DIR` (the
  data directory and the pins below one folder); `tsm doctor --state
  [--ephemeral]` (a state on a container's own layer or in memory is a
  finding); `tsm state seal|status`; `tsm start --state-from <store>`
  (`TSM_STATE_FROM`, `--kms-endpoint`) restores a replaced instance's
  sealed state through the service executable; `tsm groups policy
  --sealed-state`.

## 0.2.82

- `tsm release` (protocol.md 6.31): `keygen` and `sign` in a program's
  pipeline (the key made, the build hashed and the statement signed by the
  service executable's helper mode), `keys add|remove|list` and `publish`
  on an approver.

## 0.2.81

- `tsm sync --to aws-secrets-manager | aws-ssm | gcp-secret-manager |
  azure-key-vault --name N` (L-D, protocol.md 6.30): the sync controller
  into a cloud's secret store, through tom_core's writable providers with
  the identity the environment describes (`--region`, `--project`,
  `--vault`, `--endpoint`); each secret tagged `tom-writer:
  tom-secrets-manager`, `tsm-version` and `tsm-reference` where the store
  takes it; deletes what it tagged that no entry asks for, never another
  writer's secret ([TsmCloudSync]).
- `tsm bundle --refs FILE --kms aws:|gcp:|azure:KEY` (L-C, protocol.md
  6.30): the values read in one request and sealed into a KMS-sealed deploy
  bundle (`tom_secrets_provider`'s `bundle.dart`), `--expires` (default 30
  days, at most a year), `--subject`, `--kms-endpoint`, `--kms-region`.
- Depends on `tom_secrets_provider` ^0.4.0 and `tom_core_cloud_credentials`
  ^1.5.0.

## 0.2.80

- `tsm sync --to kubernetes --namespace NS` (K-D, protocol.md 6.29): the
  sync controller beside the service in a Kubernetes pod. Each pass reads
  the Secrets it labelled, asks the service's plan (`sync.plan`), writes
  the changed ones through tom_core's Kubernetes secrets provider (labelled
  `app.kubernetes.io/managed-by: tom-secrets-manager`, annotated with the
  reference and version) and removes those no entry asks for any more; a
  Secret of that name it did not write is never touched
  (`TsmKubernetesSync`).
- `tsm allow --expires` (`30d` or a time): a grant's end, for a sync
  exception (`k8s-sync <cluster>/<namespace>`).

## 0.2.79

- `tsm status --ready`: exit 0 only when the service is unlocked and, in
  server mode, its key file is current (it serves); else exit 4 with why
  (`tsmNotReady`). The node service's and the sidecar's probes use it, so a
  machine still enrolling is not ready.

## 0.2.78

- **[D]** In a pod, `tsm get` with `TSM_NODE_SERVICE=1` reaches the node
  service in the node's PID namespace (tom_secrets_client 0.3.8).

## 0.2.77

- **[D]** `tsm tenant-keys` (protocol.md 6.33): a tsm server client's
  tenant key service as its client admin: `list`, `create`, `disable`,
  `enable`, `rotate`, `delete --yes` of a key, `trust` an OIDC issuer,
  subject and audience (or an AWS account and role) and `untrust`, `grant`
  and `revoke` operations on a key, and `audit` (the key records of the
  realms' audits this device keeps, with the callers' request ids).

## 0.2.76

- **[D]** In a pod of a Kubernetes node service (K-A, protocol.md 6.29):
  `TSM_NODE_SERVICE=1` with `TSM_RUNTIME_DIR` reaches the node's service
  (tom_secrets_client 0.3.5); `denied` for `pod` and `image` says what
  the approver grants; `tsm approvals --watch` names a request's pod,
  service account, container and image; `tsm allow` takes a pod's
  `k8s <cluster>/<namespace>/<serviceAccount>[ image <digest>]` subject.

## 0.2.75

- **[D]** `tsm groups policy <group> [--rule ... --max N] [--expires]
  [--confirm | --no-confirm] [--autoscaling] [--stale-after]
  [--tokens] [--agent] [--aws-certificate] [--jwks] [--remove]`: the
  group's enrollment policy for machines that join by their platform
  identity (E4, protocol.md 6.27).
- **[D]** `tsm start` with `TSM_ENROLL_PROOF` (`aws-sts`, `aws-iid`,
  `gcp`, `azure`, `kubernetes`) and the bundle asks to join with a proof
  made from the platform: no secret in the deployment.

## 0.2.74

- **[D]** `tsm groups member-token <group> <device> [--token-env VAR]
  [--allow-write] [--clear]`: what a member's own token must be, or the
  token checked and sealed to that member in the group key file
  (protocol.md 6.28); `tsm groups members` shows each member's token
  reach.
- **[D]** `tsm groups move <group> --control LOCATOR [--layout L]`: the
  group key file moved, its members following without enrolling again.

## 0.2.73

- **[D]** `tsm groups create --store-server <address> --store-client C
  --store-realm R [--store-identity KEY | --store-words W]`: machines post
  their enrollment requests to that tsm server; `tsm groups requests`
  names the way each came.

## 0.2.72

- **[D]** Server groups and enrollment (protocol.md 6.27, 6.28): `tsm
  groups` (list, create, vaults, members, remove, token, bundle, requests,
  answer, admit), `tsm enroll --request` and `--import` (E2), `tsm start`
  joining a group with `TSM_ENROLL_TOKEN` or `TSM_ENROLL_TOKEN_FILE` and
  the bundle (E3; the token reaches the service only on its standard input
  and is removed from the environment it inherits), `tsm pair --server
  --group` (E1), and `tsm doctor --image <folder | image>`: no key, key
  file, token or bundle baked into an image.

## 0.2.71

- **[D]** `tsm status` names a server vault's mirror on GitHub
  (protocol.md 6.17): `mirrored v<n>`, `mirror push waiting`, `mirror
  refused`, `mirror not readable`, and `served read-only from its mirror`
  while the server cannot be reached (source `mirror`).

## 0.2.70

- **[D]** `tsm status` lists the subscriptions to tsm server realms
  (`push`) and their alerts (`alert`: `outside_write`, `revoked`,
  `audit_broken`); `tsm alerts` takes the alerts of server vaults
  (`tom_secrets_client` 0.3.2).

## 0.2.69

- A tsm server behind a third-party tunnel (R4, protocol.md 6.22): `tsm
  invite` redeems `tsm-invite:e2e+https://…` links through the service's
  invitation mode, end to end through `/v1/e2e`; `tsm vaults move` and
  `tsm realms --server` take `e2e+https://<host>` servers, their identity
  read through the tunnel and its words compared.

## 0.2.68

- On `tom_secrets_client` 0.3.0: `tsm`'s macOS keychain item is
  `tom_core_storage`'s `TomMacKeychainItemStore` over a
  `TomMacKeychainItem` (the same item, `tsm.keys.tsm`, and the same move of
  an older version's admin keys); tsm's own adapter is gone.

## 0.2.67

- `tsm realms list|create|adopt|use-server|server-only|migrate` (protocol.md
  6.20): realms on a tsm server as the client's admin, a repository on
  GitHub adopted without copying, this device switched to the server,
  parallel access ended (the devices to revoke on GitHub listed), a realm
  moved between `github` and `local` after stating what is left behind;
  behind the master password, the server's words compared first.
- `tsm status` says when a store comes through a tsm server and while
  devices may still write its repository directly (parallel access).

## 0.2.66

- `tsm vaults` lists the stores with their backend; `tsm vaults move <store>
  <locator>` moves a further vault between `file:`, `github:` and `tsm:`
  (`vault.relocate`, protocol.md 6.4) behind the master password, a `tsm:`
  server's words compared (`--words`, or at the terminal) before anything
  is sent, and offers to remove the old copy; `tsm vaults drop-copy`
  removes it later.
- `tsm status` names each store's backend.

## 0.2.65

- `tsm invite --storage object`: the first realm in the tsm server's
  S3-compatible bucket (protocol.md 6.24), where its owner configured one.

## 0.2.64

- `tsm invite` through a server's tunnel (protocol.md 6.22, R3): a link
  `tsm-invite:tunnel+https://<relay>/…` is redeemed through the relay, end
  to end to the server; the server pin names the tunnel.
- Offline admission (6.23, R5): `tsm invite --offline
  <invitation>.tsm-invite [--out FOLDER]` writes the admission request;
  `tsm invite --import <invitation>.tsm-admitted` imports the answer and
  writes the realm.

## 0.2.63

- `tsm invite <link>` (protocol.md 6.19): admits this device to a tsm
  server by an invitation through the service executable's invitation
  mode: the server's words shown to compare, the verification code typed
  when asked (never an argument), the first realm created (`--storage`,
  `--repository`, `--token-env`, `--realm`) or the owner's taken
  (`--existing-realm`), its primary written under a new master password,
  and the server's identity key pinned in the server pin file. Refused on a
  device that has a primary already.

## 0.2.62

- `tsm server token <host>` (protocol.md 6.14): what the server machine's
  own fine-grained token must be (`tsm-<host>`, exactly its layout's
  repositories, Contents read-only for a read-only server) and GitHub's
  page prefilled; with `--token-env VAR` the token is checked by the
  service and kept in the server's key file (`--allow-write` takes one
  that writes for a read-only server), its problems worded
  (`token_missing_repository`, `token_reaches_primary`, `token_writes`,
  `token_cannot_write`).
- `tsm status` on a server shows its control location, routes, its own
  token's reach (never the token) and the warnings.

## 0.2.61

- `tsm server read-only <host> on|off [--relay tsm:<url> ...]` (protocol.md
  6.14): a server writes to no repository and sends its waiting requests
  and audit over the approval link or its approvers' relay mailboxes
  (`host.keys.set {readOnly, relays}` with the master password).

## 0.2.60

- `tsm server make … --control <locator> --layout <layout>` puts a new
  server's control files in a control location of their own (protocol.md
  6.14); `tsm server move-control <host> --to <locator> [--layout]` moves
  a server's control files off the primary's repository
  (`host.control.move`).
- `tsm doctor` says what to fix: a server on L0, a control location shared
  with a writable server, and a server's own status warnings; exit 1 with
  findings, `--json`.

## 0.2.59

- `tsm --version` on Windows prints the binary's path with its
  backslashes (`binary: C:\Code\...\tsm.exe`): tom_build_base 2.63.1
  writes the origin line past the console markdown, and 2.64.0 prints
  code spans as written. Needs `tom_build_base` 2.64.0.

## 0.2.58

- `tsm unlock` on a device that lost the primary's repository key (the
  service answers `denied`, reason `needs_key`): at a terminal it asks for
  the emergency sheet's repository key (or recovery key) without echo and
  unlocks again; `--repository-key-stdin` reads it as the line after the
  master password. The service keeps a repository key that opened the
  primary for the next unlock. A refusal says what to give; a wrong
  password while the device holds no key file points to `--key-file`.
  Needs `tom_secrets_client` 0.2.56.
- The guide's global options name `-V`, `-l` / `--list` and `--nested`,
  which `tom_build_base` 2.61 lists for every tool (and accepts only
  those it lists).

## 0.2.57

- On Windows and Linux `tsm`'s OS keychain is the user's own
  (`tom-secrets-manager`) only for the user's own data directory; with
  another `TSM_DATA_DIR` (a test, the release smoke run's demo
  installation) it is a name of its own, so it never reads, writes or
  deletes the user's own items.

## 0.2.56

- A server's key file that is `offline` without a cached copy (taken
  before GitHub stopped answering) says so: "the key file taken before".

## 0.2.55

- `tsm status` and `tsm unlock` on a server say when its key file came
  from the offline cache (`offline`): why (GitHub not reachable, or the
  token refused), when the copy was read and how old it is
  (`tsmHostKeysLine`).

## 0.2.54

- Without a keychain (an SSH session on Linux, a server in server mode),
  `tsm` keeps the admin key of the service it started or claimed in the
  runtime directory (`admin-key`, 0600; `tsmWriteRuntimeAdminKey`,
  `tsmReadRuntimeAdminKey`), and holds it for the rest of the command: `tsm
  pair --server` and `tsm start --unlock` no longer ask for the master
  password right after starting the service (which a server refuses), and
  later commands (`status`, `reload`, `grants`) administer it without a
  claim. `stop` removes the file. Before, every admin command without a
  keychain claimed the service again.

## 0.2.53

- A pipe whose reader went (`tsm status | head -1`, tsm 0.2.52 printed an
  unhandled `FileSystemException: ... Broken pipe` with a stack trace):
  tsm stops writing and ends quietly with exit code 141 (128 + SIGPIPE, as
  a shell tool does), on standard output and standard error alike
  (`tsmIsBrokenPipe`, `tsmGuardedWrite`, `tsmWatchOutput`); every other
  write error stays loud.

## 0.2.52

- `tsm integrations install git` and `install docker` work for a `tsm`
  installed by the Debian package `tom-secrets-service`: the helpers the
  package puts into `/usr/bin` are taken as they are (`tom_secrets_client`
  0.2.54).
- The user guide says how to install `tsm` on Ubuntu and Debian from the
  APT repository.

## 0.2.51

- A request refused for an injection variable says to start the program
  without it, and names `allowedInjectionVariables` for development
  secrets on a development device only (protocol.md decision 83).
- On `tom_secrets_service` 0.62.0 and `tom_secrets_core` 0.2.74.

## 0.2.50

- `tsm status` prints a server's hardening warnings and the system
  secrets near their maximum age (`secret_age`).
- `tsm allow --unit`, `tsm approvals --answer … --unit on|off`, the
  watch's `nounit`: grants pinned to the systemd unit (protocol.md 7.3);
  `tsm grants` names a grant's unit; a `unit` refusal says what to do.
- `tsm settings` knows `secretMaxAgeDays`.

## 0.2.49

- `tsm alerts [--watch] [--expected ID | --revoke ID] [--all] [--json]`:
  the alerts on unusual use this device computes from the audit its
  paired hosts ship (protocol.md 7.8; a secret served to a program for
  the first time, unusual volume, repeated refusals), the same as the
  app's Clients › Alerts and with the same state file; answered with
  `N expected` / `N revoke` in the watch; only where command-line
  approvals are on. `tsm settings` takes `security.alerts.*`, each only
  stricter than its default (`tom_secrets_client` 0.2.51).

## 0.2.48

- `tsm devices compromised <device> [--no-rotate] [--no-mark] [--report
  <file>]` (protocol.md 6.13): the master password typed again; the device
  revoked at once with its grants, approval links and waiting requests,
  the report printed as Markdown (served, reachable, whether the served
  list may be incomplete, what was done) and written with `--report`; the
  guided rotation of every reachable vault and the served secrets tagged
  `rotate` unless left out. `tsm devices` names a compromised device.
  Where command-line approvals are on.

## 0.2.47

- Derived credentials (protocol.md 5.2): `tsm aws-credentials` of an AWS
  source prints the temporary keys the service derived (STS), never the
  long-lived key; `git-credential-tsm get` answers a login derived from a
  GitHub App source with the installation token and the user name
  `x-access-token`.

## 0.2.46

- `tsm devices profile <device> <production|dev-server|dev-workstation>`
  sets a device's security profile (protocol.md 6.12; a development
  profile asks for the master password again; where command-line approvals
  are on); `tsm devices` and `tsm status` name the profile, `tsm status`
  also the `security.*` settings it ignores. `tsm settings` takes the
  `security.*` switches (client 0.2.49).

## 0.2.45

- A master password asked where no terminal can hide it (a standard input
  that is a terminal without echo control, as under `su -c` in a service)
  no longer ends in an unhandled `StdinException`: nothing is asked, and
  the usage error names `--password-stdin`.
- The guide's unattended start is a complete, verified system unit
  (`Type=oneshot` with `RemainAfterExit=yes`, the user's runtime directory
  with lingering, `$CREDENTIALS_DIRECTORY`).

## 0.2.44

- `tsm server make <host> --vault NAME ...` (on a desktop that approves
  for the server) and `tsm server switch` (on the server) move a server
  paired before server mode into it (protocol.md 6.11): its key file
  written and its grants moved there, then its device settings put under
  its identity key, `bootstrap.yaml` naming the key file, the primary's
  keys forgotten and the service started and unlocked again without a
  password. Both ask for the master password.

## 0.2.43

- `tsm pair --server` (protocol.md 9.8): the machine pairs as a server in
  server mode, gets its key file's location instead of any vault, is set
  up without a master password, and the service is started and unlocked
  without one; `tsm` then waits for the key file the giving desktop writes
  and prints its state.
- Needs `tom_secrets_client` 0.2.48.

## 0.2.42

- Server mode (protocol.md 6.11): `tsm unlock` and `tsm start --unlock`
  unlock a service whose bootstrap names its key file without asking for a
  master password and print the key file's state; `tsm status` names the
  mode and the key file (`keyfile` line).
- Needs `tom_secrets_client` 0.2.47.

## 0.2.41

- Grant maintenance (protocol.md 7.3): `tsm grants [list]` takes filters
  (`--host`, `--hosts-in <cidr>`, `--label`, `--kind`, `--program`,
  `--secret`, `--store`, `--decision`, `--approver`, `--unused-since`,
  `--never-used`, `--created-before`, `--expiring-within`, `--pinned`,
  `--not-pinned`, `--pin-broken`, `--search`) and prints each grant's
  kind, last use and end; `tsm grants revoke`, `confirm` and `expire
  --days N` change the grants selected in one go, more than one only with
  `--yes` (else a dry run; `--dry-run` always). `tsm devices [list]` and
  `tsm devices label <device> [label ...]`. All of them need command-line
  approvals on, as `tsm allow` does.

## 0.2.40

- `tsm settings` takes `servePrimary` (`true`, `false`): whether the machine
  serves the primary vault's own entries (a server sets it to `false`).
  Needs `tom_secrets_client` 0.2.45.

## 0.2.39

- `tsm run --pipe VAR=ref` (Linux, macOS): the value served once through a
  named pipe (mode 600) in the private directory of `--file`, its path in
  `VAR`; removed as soon as the command opens it, so no other program of
  the user opens it later, and removed unread when the command ends. On
  Windows it is refused (exit 2). A private directory holding a pipe is
  removed without opening it.
- The guide says who can read a value `--map` puts into a command's
  environment (every process of the same user, every child) and which
  option to choose.

## 0.2.38

- `tsm approvals --watch` names each program's SHA-256 (its first 12 hex
  digits) beside its path.

## 0.2.37

- `tsm approvals --watch --host <host>` (protocol.md 7.5): the requests a
  paired host publishes beside the primary vault while they wait with an
  approval code, polled every `--interval` (15 s by default, 5 s to 5 m),
  printed as they come, each once, numbered and grouped by program (its
  path, the command it starts, who started it); answered by typing
  `N once|always|confirm|never [ref|store|all] [nopin]` or `N folder
  PATH`, pinned by default, folder and store only when typed; `q` ends.
  `--once` lists and ends, `--json` prints one object a line; `--answer ID
  --decision D [--secret] [--folder] [--pin]` answers one request.
  Needs a service of 0.46.0 or later.

## 0.2.36

- A request refused because the program was started with an injection
  variable (`denied`, reason `injected`) names the variables and the
  setting that allows them; `tsm settings` takes `allowedInjectionVariables`
  (protocol.md 7.1). Needs `tom_secrets_client` 0.2.44.

## 0.2.35

- `tsm run` finds the command as the OS would (`tsmResolveCommand`), names
  its real path in the request (`command`, protocol.md 5.2) and starts that
  very file, so a lasting grant holds for that command alone (protocol.md
  7.3). A command that cannot be found is a usage error before anything is
  asked. Needs `tom_secrets_client` 0.2.43.

## 0.2.34

- macOS: with `TSM_KEYCHAIN` and a scratch `TSM_DATA_DIR`, `tsm` keeps its
  item in that keychain file, not the login keychain (the release's smoke
  test).

## 0.2.33

- `tsm run --file` (tsm_vuln6): SIGHUP is passed on to the command with
  SIGINT and SIGTERM, so `tsm` outlives it and removes its files; each
  private folder names its `tsm` (`.owner`), and the next `tsm run`
  removes the folders of a `tsm` that is gone (killed with SIGKILL); on
  Linux the folders are in `/dev/shm` (memory).
- On `tom_secrets_client` 0.2.41 (the integrations writer refuses symbolic
  links and writes atomically).

## 0.2.32

- macOS: `tsm` keeps its admin keys in its own keychain item
  (`tsm.keys.tsm`, made with `SecItemAdd`), which only `tsm` reads without
  a prompt; the admin keys an older version kept with the `security`
  command line move into it once (tsm_vuln3). Where the manager app
  started the service, `tsm` claims its own key once with the master
  password.

## 0.2.31

- `tsm settings` knows the device setting `browserDevelopmentExtension`
  (`tom_secrets_client` 0.2.36): a release build of the service refuses to
  turn it on (`release_build`).

## 0.2.30

- `tsm resolve <store> --keep | --take-remote`: a machine without the
  manager app answers a rolled-back store (keep this machine's copy, or
  take the older file) or a branch rewritten without a compaction (merge
  over it, or take the remote), with the master password (protocol.md 6.4,
  6.8). `tsm status` names the command beside such a store.

## 0.2.29

- `tsm remote enable --listen <address:port>`, `disable`, `pair`, `list`,
  `revoke <device>`: remote admin of this machine's service by paired
  manager apps (protocol.md 6.9). `tsm status` shows where it listens and
  how many devices are paired; `tsm settings` knows `remoteAdmin`.

## 0.2.28

- `tsm status` names a `rolled_back` store's versions (protocol.md 6.8):
  an older file was put back, answered in the manager app.

## 0.2.27

- The manager app's own service (protocol.md 6.7), which opens no endpoint:
  `tsm status` answers `runs inside the manager app` (`--json`:
  `inApp: true`), and the admin commands say that the service runs inside
  the manager app and that programs need `tsm install`.

## 0.2.26

- `tsm status` shows this device's key by its id (`device   key <id>`);
  `tsm status --device-key` prints the whole key alone, to paste into
  another device's Pairing screen ("Set its device key…").

## 0.2.25

- `tsm uninstall --system` on Windows removes `%ProgramData%\Tom Secrets
  Manager` with the last user when nothing is left in it (a data folder or
  log kept without `--purge` stays).

## 0.2.24

- The Windows system install: `tsm install --system [--user NAME]` and
  `tsm uninstall --system [--user NAME] [--purge]` (as an administrator)
  install and remove a user's service as a Windows service of its own under
  `NT SERVICE\TomSecrets-<user SID>`, its programs in
  `%ProgramFiles%\Tom Secrets Manager`, its data folder in
  `%ProgramData%\Tom Secrets Manager\<user SID>` (the account's and
  SYSTEM's alone), its record `system.json` beside; `--plan` lists the
  steps. The uninstall also removes the account's profile where Windows
  lets it.
- `tsm pair --system [--user NAME]` sets that service up from the installed
  `tsm` and prints its identity words; `tsm start` starts it through the
  service control manager.
- `tom_secrets_client` 0.2.32.

## 0.2.23

- `tsm get` and `tsm run` take `tom_secrets_client` 0.2.30, which checks
  who answers before it sends anything (protocol.md 3.3): a runtime
  directory or `client.sock` that is not the user's alone, or a process of
  another user answering, is `service_untrusted` (exit 12) with what is
  wrong and what to do; nothing is asked for.

## 0.2.22

- `tsm --help` lists the exit codes 12 (`service_untrusted` or
  `service_impostor`) and 13 (`service_key_changed`).
- The user guide and the README describe tsm after the identity key, the
  installs, the device settings and the device changes.

## 0.2.21

- Run from its source under the Dart VM (`dart run bin/tsm.dart`), tsm has
  no folder of its own (`tsmExecutableDirectoryOf`): it no longer takes
  the Dart SDK's `bin/` for the folder beside tsm, so `integrations install
  git|docker` makes no link there and `start`, `install` and `pair` look
  for no service there (`--service` or `TSM_SERVICE` names it).
- The integration tests give the `tsm` that links the test's own Dart VM a
  folder nothing is written into, and replace a link without writing
  through it: a link to the VM once had a built `tsm` copied over the SDK's
  `dartvm`. They check the SDK's `bin/` and the VM's signature before and
  after.

## 0.2.20

- `tsm settings` prints this machine's device settings (`get [key]`,
  `--json`) and `tsm settings set key=value ...` changes them: an unknown
  key or a wrong value is refused before anything is sent, with the keys
  listed; the master password is asked on the terminal (or
  `--password-stdin`) and sent sealed, and the service checks it before it
  writes.

## 0.2.19

- `tsm install` records the `tsm` that runs it among the programs the
  installed service admits, so `./bin/tsm start --unlock` from the release
  that installed it works; another copy of `tsm` the installed service
  refuses is told which `tsm` to run. On Windows `tsm uninstall` removes
  the folder before the Run value, so a removal refused for a running
  service changes nothing.

## 0.2.18

- `tsm install` and `tsm uninstall` for one user (tsm_d12, macOS, Linux,
  Windows): the tools copied into the user's install folder and the
  service started from there at login (a LaunchAgent, a systemd user unit,
  the Run key), so it keeps running when the app quits, is ended or is
  updated; `--app` names a manager app the installed service admits,
  `--no-login` skips the start at login, `--plan` lists the steps.
  `tsm start` starts the installed service first.

## 0.2.17

- `tsm install --system` and `tsm uninstall --system [--purge]` (tsm_d11,
  Linux, as root): the service installed for every user of a shared server,
  root's and set-group-ID to `tsm-identity`, which alone reaches the users'
  identity keys; `--plan` lists the commands. The identity keys stay across
  updates and an uninstall unless `--purge`.
- `tsm start` and `tsm pair` start the system install's service when there
  is one (after `--service` and `TSM_SERVICE`), and every admin command
  expects it.

## 0.2.16

- The service's identity key (`tom_secrets_client` 0.2.25, protocol.md
  6.1): every admin command checks that the service answering holds the
  key pinned for it, before it sends the admin key's proof or a master
  password, and a claim's password is sealed to that service. The pins are
  in the file `tsm` shares with the app (`~/.config/tsm/services`;
  `TSM_CONFIG_DIR`).
- `tsm start` pins the key the started service says and prints its words
  (`identity …`); `tsm unlock` and `tsm status` print them; an unlock pins
  the keys of the other devices' services from the primary's device
  records.
- `tsm trust [<words | fingerprint | key file>]`, `--list`, `--remove
  [--host]`: shows what the service presents, pins it when it presents the
  identity given, lists and removes pins.
- A service not pinned ends the command with `service_untrusted`, reason
  `unpinned` (exit code 12), showing its words; another key than the
  pinned one with `service_key_changed` (exit code 13). Neither is asked a
  password.
- The signature check and the encapsulation run in the service
  executable's helper mode (`tom_secrets_service` 0.26.0), so tsm links no
  post-quantum code; without a service executable (beside tsm, or
  `TSM_SERVICE`) an admin command says so.

## 0.2.15

- Admin commands check who answers before they send anything
  (`tom_secrets_client` 0.2.22, protocol.md 6.0): the runtime directory and
  the admin socket are the user's alone, the process answering runs as the
  user and is the service beside `tsm` (or the one `TSM_SERVICE` or
  `--service` names). Otherwise the command ends with `service_untrusted`
  (exit code 12), says what is wrong and what to do, and never asks for the
  master password: a claim no longer hands it to whatever answers.

## 0.2.14

- `tsm stop` returns once the service is gone (its `service.json`
  removed, at most 10 seconds), so a `tsm status` right after it prints
  `not running` instead of asking for the master password.
- `tsm login` without a registered GitHub App ends with `not_found`
  (`no_github_app`, exit 6) instead of an uncaught error.
- The user guide (`doc/tsm_user_guide.md`) has every command with its
  synopsis, options, a session transcript and its errors; the transcripts
  are regenerated by `test/transcripts_test.dart`, and
  `test/guide_help_test.dart` checks that every command and option of
  `tsm --help` is in it.

## 0.2.13

- The phase-C developer-tool helpers (part-os-integration):
  `tsm aws-credentials <ref>` as AWS's `credential_process` (an API token
  entry's UserName, Password, SessionToken and Expires as
  `{"Version":1,"AccessKeyId",…}`, one approval); `tsm kube-credential
  <ref>` as kubectl's exec plugin (the Password as the token, or a
  certificate entry's certificate and key, the `apiVersion` kubectl names,
  Expires as `expirationTimestamp`); `docker-credential-tsm`, a third name
  of tsm (`get` the registry's login picked once in the app, `list`
  without secrets, `store` proposing an unknown credential, `erase`
  ignored, Docker's "credentials not found" when none).
- `tsm integrations install aws --profile NAME --ref REF` and
  `install docker --registry HOST… | --every-registry` (with `uninstall`
  of one profile or registry), on `tom_secrets_client` 0.2.16.

## 0.2.12

- `tsm pair --relay wormhole:ws(s)://…`: a pairing through a magic-wormhole
  mailbox server (the public one or a self-hosted one), which takes no token
  (`--token-env` and `--relay-api` are refused with it).

## 0.2.11

- `tsm pair --relay tsm:<url> --token-env <VAR>`: the relay server's
  instance token, handed to the service, which keeps it in the keychain for
  the approval link through the relay (part-relay); still optional.

## 0.2.10

- `tsm --version` names the package's version again; 0.2.9 named 0.2.8.

## 0.2.9

- `tsm pair --relay tsm:<url>` pairs through a relay server
  (`tom_secrets_relay`), with no token.

## 0.2.8

- `tsm pair` through a GitHub relay (part-relay): `--relay
  github:<owner>/<repo>` with `--token-env <VAR>` (this machine's own token
  for the repository, read from that variable, handed to the service on its
  standard input, never an argument) and `--relay-api <URL>`; the code
  alone, or after an address (tried first). Needs `tom_secrets_service`
  0.23.0 and `tom_secrets_client` 0.2.12.

## 0.2.7

- `tsm run --file VAR=ref`: the value fetched with `getFile` is written to a
  temporary file only the user reads (600 in a 700 directory), `VAR` its
  path; overwritten and deleted when the command ends. Without a field a
  certificate entry gives its private key and a PGP key entry its secret
  key (BP-33). `tsm status` and `tsm keys` list the certificates' and PGP
  keys' expiry. Tested with `tom_secrets_service` 0.21.0.

## 0.2.6

- `tsm login [--client-id ID]`: "Sign in with GitHub" on a headless
  machine; prints the GitHub App's device code and the page to enter it on,
  waits, and says who is signed in (the service keeps and renews the
  tokens). `tsm logout` signs the machine out; its pasted tokens are used
  again (part-key-rotation §3, DP-83). Needs `tom_secrets_service` 0.14.0.

## 0.2.5

- `git-credential-tsm`, a second name of `tsm` (multi-call: the name it is
  started under): `get` answers the login of git's host the service's
  `match` with `pick` gives (the user picks it once in the app), `store`
  proposes a credential the vaults do not hold, `erase` is ignored; nothing
  is answered when no service runs or nothing matches (DP-52, DP-53).
- `tsm integrations [status | install <ssh|git> | uninstall <ssh|git>]
  [--hosts PATTERNS] [--json]`: the ssh block (`IdentityAgent` of the
  agent) and the git block (`credential.helper tsm`, `git-credential-tsm`
  beside tsm), marked blocks with nothing outside them changed. Needs
  `tom_secrets_client` 0.2.7.

## 0.2.4

- `tsm status` shows the ssh-agent's endpoint (`agent`, what
  `SSH_AUTH_SOCK` or `IdentityAgent` names); `tsm approvals` names an agent
  prompt's SSH key and destination host. Needs `tom_secrets_client` 0.2.6.

## 0.2.3

- `tsm pair --link ADDRESS:PORT`: where this machine's approval link
  listens (the device setting `approvalLink`, checked: `host:port`, never
  every interface); the giving machine is told it, so its service opens the
  link and its app answers this machine's prompts. Needs
  `tom_secrets_client` 0.2.4.

## 0.2.2

- The README rewritten and a user guide, `doc/tsm_user_guide.md`; the help of `ref format --uuid` (the 32 hex digits) and `allow --pin` (`hash` or `off`) says what they take.

## 0.2.1

- `tsm pair <host:port> <code>`: sets a new machine up by pairing, through
  the service executable's pairing mode (tsm links no core); then the
  master password, and the service is started and unlocked.

## 0.2.0

- The admin keys in the keychain are recorded (`tsm.admin.index`): keeping or
  using a key removes those of services that are gone, and `tsm stop`
  removes the stopped service's.

## 0.1.0

- `tsm get`, `tsm run` (one `getMany`, the command after `--`, signals
  forwarded, its exit code), `tsm ref parse|format`.
- `tsm start [--unlock]` (the admin-key handover, the key kept in the OS
  keychain), `unlock`, `lock`, `stop`, `reload`, `status` (stores with their
  state, source and the age of their copy; the keys due a reminder), `keys`,
  `approvals`, `approve <token>|-`, `approve-code`, `grants`, `allow`,
  `audit`, `compact`.
- The admin key between invocations in the keychain, else a `claim` with the
  master password (DP-22); `--password-stdin`.
- The exit codes of part-clients.
