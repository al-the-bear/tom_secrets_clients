# Changelog

## 0.4.23

- **[D]** The vault listing (protocol.md 5.14, the feature `vaults`;
  tom_deploy's `dptsm6`): `vaults()` answers the vaults this device serves
  with their kinds, environments (dimension values) and the realm's
  security profile (`TomSecretVault`), never an entry or a value.

## 0.4.22

- **[D]** Configuration entries (protocol.md 5.13, the feature `config`;
  tom_deploy's `dptsm5`): `config()` answers a `config` entry's plain
  fields and version (`TomSecretConfig`), decided by the grants with no
  prompt; an entry of another type is refused by the service
  (`not_config`), so it never answers a secret.

## 0.4.21

- **[D]** Fingerprints of values (protocol.md 5.12, the feature
  `fingerprints`; tom_deploy's `dptsm4`): `fingerprints()` answers a keyed
  hash of each value in a context with its entry's version, and
  `compareFingerprint()` whether a copy is the value, the comparison made
  inside the service; neither returns a value or the key. A context of two
  lines or over 256 bytes is refused locally (`malformed`, reason
  `context`).

## 0.4.20

- **[D]** A purpose on value requests (protocol.md 5.2; tom_deploy's
  `dptsm3`): `get`, `getMany`, `getFile` and `loadProfile` take `purpose`,
  one line of at most 512 bytes (else `malformed` reason `purpose` before
  anything is sent), which the service shows in the approval prompt and
  writes to the audit with each reference; it never decides anything.
- **[D]** The generation kind `release-key` (protocol.md 5.10, 6.31) and
  its public half's format `tsm-release-key`.

## 0.4.19

- **[D]** Requested entries (protocol.md 5.11, the feature `requests`):
  `TomSecretsClient.request` (the fields `TomSecretRequestedField`, a
  purpose; answers `TomSecretRequested` with the `tsm-entry:` link) and
  `entryState` (`TomSecretFieldStates`: set or empty per field, who
  requested it; never a value); `tomSecretsEntryLink`,
  `tomSecretsEntryLinkReference`, `tomSecretsEntryLinkScheme`.

## 0.4.18

- **[D]** Generated entries (protocol.md 5.10, the feature `generate`):
  `TomSecretsClient.generate` has the service make an entry's value (the
  kinds `tomSecretsGenerationKinds`: password, random bytes, Ed25519, RSA
  and EC key pairs, SSH, PGP and Android signing keys, a self-signed
  certificate) and answers `TomSecretGenerated`, the reference and a key
  pair's public half (`TomSecretPublicHalf`), never the value. A reference
  with a field or naming no path, an unknown kind and a purpose that is no
  line are refused locally (`malformed`).

## 0.4.17

- **[D]** File keys (protocol.md 5.5, 5.7, the feature `fileKeys`):
  `tomSecretsFileKey` (the key of a file's bytes,
  `tom-file:sha256:<hex>`), `tomSecretsIsFileKey`,
  `tomSecretsOfficeModifyPasswordField`, and for the helpers
  `TomSecretsClient.matchFile` (the logins naming a file, with `pick`),
  `proposeFile` (a file's password, named after the file, to open or to
  modify it) and `rekeyFile` (a file's key moved after a save). A text that
  is no file key is refused locally (`malformed`, reason `fileKey`).
- **[D]** The integration `office`: `office-credential-tsm` beside `tsm`
  (`tomSecretsOfficeHelperName`), no configuration file.

## 0.4.16

- **[D]** Environment profiles (protocol.md 5.9): `resolveProfile` (the
  plan of a profile, never a value), `loadProfile` (the plan, then every
  value in one `getMany` naming it, so one approval covers them all; a
  profile changed between the two is resolved once more), `getMany`'s
  `profile`, the types `TomSecretsEnvPlan`, `TomSecretsEnvVariable`,
  `TomSecretsEnvDelivery`, `TomSecretsLoadedProfile`, and the feature
  `profiles` in `hello`.
- The grant kind `tsm-env` (`TomSecretsGrantKind.tsmEnv`) and its programs.

## 0.4.15

- **[D]** The protection level `confidential` (`TomSecretsIdentityProtection`,
  between `system` and `measured`): a server on a confidential VM whose
  slot key an approver releases only to its attested launch measurement.
  Its admin-breach warning (`TomSecretsAdminRiskWarning.confidential`)
  names every vault it serves as read by root inside the VM and says that
  the cloud's hypervisor and a copy of its disk get no key; acknowledged at
  that level, asked again when it drops.

## 0.4.14

- `tomSecretsReadEnclaveStatus` answers null when there is no status
  socket, whatever the runtime directory's mode (`tsm status` beside the
  manager app's own service, whose directory another check judges).

## 0.4.13

- **[D]** The admin-breach warning of a server at `measured` (a Nitro
  enclave) is the reduced one: `TomSecretsAdminRiskWarning.measured`, its
  `text` naming the values the server's grants give the programs there,
  not the vaults as wholly exposed. It is acknowledged at the level
  `measured`, and `tomSecretsAdminRiskRaised` asks again (`level`) once the
  protection drops below it. `required` is deprecated (always true; every
  setup shows a warning) and goes with 0.5.0.
- **[D]** `tomSecretsReadEnclaveStatus`: a Nitro enclave's status as its
  parent relays it on `enclave-status.sock`
  (`TomSecretsRuntime.enclaveStatusSocket`, protocol.md 6.11), the
  directory, the socket and the peer checked as a client checks the client
  endpoint.

## 0.4.12

- **[D]** `tomSecretsPlanEnclavePolicy`: a KMS key's policy read through
  the caller's `GetKeyPolicy`, planned with the enclave statements for the
  current and the next image, shown before it is written
  (`TomSecretsEnclavePolicyPlan`: `before`, `after`, `changed`, `warnings`,
  `apply` with `PutKeyPolicy`); the caller signs each KMS call with its AWS
  identity (`TomSecretsKmsCall`).

## 0.4.11

- **[D]** A Nitro enclave's measurements and the KMS key policy that
  releases only to the expected images (security.md, Measured key release;
  protocol.md 6.11, 6.31): the PCR state `pcr0:<hex> pcr1:<hex> ...`
  (`tomSecretsNitroPcrState`, `tomSecretsNitroPcrsOfState`, read from
  nitro-cli's answer or `enclave.pcrs.json` with
  `tomSecretsNitroPcrsOfJson`), the key policy's condition
  (`tomSecretsNitroKeyPolicyCondition`, moved here from tom_secrets_core,
  which re-exports it) and the policy written with the enclave statements
  for the current and the next image, every other statement kept, the ones
  that let the role decrypt without an attestation warned of
  (`tomSecretsEnclaveKeyPolicy`, read back with
  `tomSecretsEnclavePolicyPcrs`).

## 0.4.10

- The identity helper is started with `--identity-helper`
  (`tomSecretsIdentityHelperArgument`): a system-installed service then
  drops its group at once and never reads, or unseals from the TPM, the
  user's identity key for a helper.

## 0.4.9

- **What root on a server reads (protocol.md 6.11):**
  `TomSecretsIdentityProtection` (the identity key's protection level,
  `status.identity.protection`), `TomSecretsAdminRiskWarning` (the
  admin-breach warning every server setup shows, stronger for a weak key,
  an ad-hoc signed service, core dumps, attaching or unencrypted swap) and
  `tomSecretsAdminRiskRaised` (when its acknowledgement is due again); the
  acknowledgement given on the machine itself is kept in
  `admin-risk.json` (`tomSecretsWriteAdminRisk`, `tomSecretsReadAdminRisk`).

## 0.4.8

- **One runtime-directory rule for a service and its clients (protocol.md
  3.1):** the runtime directory is taken from a list of candidates
  (`tomSecretsRuntimeCandidates`). On Linux, `/run/user/<uid>/tsm/` comes
  between `$XDG_RUNTIME_DIR/tsm/` and `/tmp/tsm-<uid>/` when that folder is
  the user's own and closed to others, and `TSM_RUNTIME_DIR` may list
  several directories. A client takes the first candidate holding the client
  endpoint, else the first; `TomSecretsRuntime.current(lookFor: ...)` and
  `discoverTomSecrets(lookFor: ...)` do the same for an admin or client.
  Without `lookFor` they name the first candidate, where a service binds.
  So a system-installed service and an SSH session without
  `XDG_RUNTIME_DIR` meet. Built on `tom_local_service` 0.2.0.

## 0.4.7

- Documentation: `get`'s `wait: false` (and `getMany`'s, `getFile`'s) is
  answered at once by the service, also when no grant covers the request
  (`denied` reason `approval_needed`, the prompt left to the approvers;
  service 0.117.0, protocol.md 5.6).

## 0.4.6

- **[D]** `TomSecretsAdminClient.inviteServer`: the server an invitation link
  names (`invite.server`, protocol.md 6.19), its words to compare before the
  code is typed; nothing redeemed.

## 0.4.5

- **[D]** `TomSecretsLoginCandidate.realm` and
  `TomSecretsPasskeyCandidate.realm`: a lookup across realms names each
  candidate's realm (protocol.md 5.5, 5.8, 6.15).

## 0.4.4

- `hello` names this version again (`tomSecretsClientVersion`, 0.4.3 sent
  0.4.2).

## 0.4.3

- **[D]** `TomSecretsAdminClient.realm`: the realm every request of the
  connection names when it names none itself (protocol.md 6.15).

## 0.4.2

- **[D]** `TomSecretsAdminClient.realmPair` (`realm.pair`: a pairing
  received into a further realm, protocol.md 6.15, 9.8) and `realmLeave`
  (`realm.leave`).

## 0.4.1

- **[D]** The realm requests (protocol.md 6.15) on `TomSecretsAdminClient`:
  `realms()`, `realmAdd`, `realmCreate`, `realmRemove`, `realmRename`,
  `realmDefault`, `inviteRedeem`, `inviteAdmission` and `inviteImport`,
  their master passwords, tokens, links and codes sealed under the bundle
  key (in the clear on a connection that claimed the service, as `unlock`
  sends a password); `unlock`, `unlockServer` and `unlockWithBundle` take a
  `realm`.

## 0.4.0

- **[D]** Realms in references (protocol.md 4.8, the feature `realms`,
  which `hello` now names): `TomSecretReference.parse` reads a `<realm>:`
  prefix and a `[realm:<name>]` binding (`realm`, `realmGiven`; reasons
  `bad_realm`, `duplicate_realm`; `realms: false` parses without them,
  `tomSecretsMaxRealmBytes`), the canonical form writes the realm as a
  prefix, `TomSecretEntry.realm` is the realm a value was read in. A
  reference naming a realm sent to a service without the feature fails as
  `unsupported` (`details.features` `[realms]`) before anything is sent.

## 0.3.10

- **[D]** The retry window (protocol.md 6.31): a call that fails as
  `not_running` (no service, a refused connection, one closed before
  `welcome`, a connection dropped while the request waits) is tried again
  for `retryWindow` (default `tomSecretsDefaultRetryWindow`, 10 seconds)
  since its first failure, waiting 100 ms, then twice as long up to a
  second; the request is sent again on a new connection. Errors the
  service sent, `service_untrusted`, protocol violations and a call ended
  by `close()` are not tried again.

- `tomSecretsCheckImageFolder` names the files found inside an image with
  `/`, also where the image was unpacked on Windows.

- **[D]** The usage alerts: a first use under a grant a release statement
  or a version approved ahead carried to a new build names it
  (`TomSecretsUsageAlertItem.carried`, "a new build carried by release …").

## 0.3.9

- **[D]** `TomSecretsUsageAnalyzer.inherit`: a server group member that
  replaced another (`audit.hosts`' `replaces`, protocol.md 6.28) takes
  its first uses, so the group's programs raise no first-use alert on the
  new member, and its enrollment alert names the member it replaced;
  `TomSecretsUsageWatch` reads the replaced member first.

## 0.3.8

- **[D]** A node service (`TSM_NODE_SERVICE=1`, K-A) answering from the
  node's PID namespace is recognised as root: `SO_PEERCRED` names no pid
  for a peer in another PID namespace, and its user is taken all the same
  (a pod's program could not reach its node service before).

## 0.3.7

- **[D]** `TomSecretsKeyServiceClient.serverId()`: the server's identity
  fingerprint (`GET /v1/identity`, read once), the server id an AWS
  identity proof names. The README and the API summary show a program
  making the proof with `TomAwsIdentityProof` of
  `tom_core_cloud_credentials` and passing it with `TomSecretsAwsProof`,
  and that two proofs signed in the same second are the same request.

## 0.3.6

- **[D]** `package:tom_secrets_client/key_service.dart`: the client of a tsm
  server's tenant key service (protocol.md 6.33):
  `TomSecretsKeyServiceClient` (`wrap`, `unwrap`, `version`, `status`,
  `rotate`, `importKey`, `importMaterial`, `confirm`, `discard`), key
  references `TomSecretsKeyReference` (`tsm-key:https://...`), workload
  identity credentials (`TomSecretsOidcToken`, `TomSecretsOidcTokenFile`,
  `TomSecretsAwsProof`), and `TomSecretsKeyServiceException` with its
  kinds (disabled and deleted fatal; unavailable, rate limited and
  unreachable retryable). The import wraps with tom_crypto's
  `TomRsaAesKeyWrap`; new dependencies `tom_crypto`, `pointycastle`.

## 0.3.5

- **[D]** A node service (K-A, protocol.md 3.3, 6.29): with
  `TSM_NODE_SERVICE=1` the client checks that the runtime directory and
  `client.sock` are root's (the folder not writable by others, the socket
  open to every user) and that root answers, instead of its own user
  (`tomSecretsNodeService`, `tomSecretsCheckNodeFiles`,
  `tomSecretsCheckNodePeer`).

## 0.3.4

- **[D]** `tomSecretsRunEnrollment(proof:)`,
  `tomSecretsEnrollProofVariable` (`TSM_ENROLL_PROOF`),
  `tomSecretsEnrollProofKinds` (E4, protocol.md 6.27); the usage analyzer
  raises a first-use alert for a member's `enrolled:policy` record
  (protocol.md 7.8).

## 0.3.3

- **[D]** Enrollment of workload machines (protocol.md 6.27): the service
  executable's enrollment mode (`TomSecretsEnrollHandover`,
  `tomSecretsRunEnrollment`: the token on standard input, never an
  argument), `TSM_ENROLL_TOKEN`, `TSM_ENROLL_TOKEN_FILE` and
  `TSM_ENROLL_BUNDLE_FILE`.
- **[D]** The service is started without an enrollment token or its file in
  its environment (`tomSecretsServiceEnvironment`).
- **[D]** The image check (`tomSecretsCheckImageFolder`,
  `tomSecretsCheckImage`): a set-up data directory, a key file, a tsm
  server's keys, an enrollment token or bundle, an age secret key or a
  GitHub token in a folder or container image.

## 0.3.2

- **[D]** `TomSecretsUsageWatch` names a tsm server realm by its audit id
  (`audit`, `<address>/<client>/<realm>`) in `audit.stores` and
  `audit.store.query`: the admin messages' `realm` is the service's own.

## 0.3.1

- **[D]** Alerts on the unusual use of tsm server vaults (protocol.md
  6.17): `TomSecretsStoreUsageAnalyzer` reads a realm's audit as the server
  pushes it to its client admins' devices (`audit.stores`,
  `audit.store.query`) and raises `revokedDevice` (a device that was
  listed tries again), `newVault` (a device fetched a vault it never
  fetched before), `volume` (more distinct vaults in 10 minutes than the
  rules allow) and `refusals` (5 in 10 minutes); `TomSecretsUsageWatch`
  reads them with the hosts' alerts. `TomSecretsUsageAlert.store` marks a
  realm's alert.

## 0.3.0

- **On `tom_local_service`:** the process hardening (`hardening.dart`), the
  checks of who answers (`tomSecretsCheckClientFiles`,
  `tomSecretsCheckClientPeer`, the admin's `TomSecretsServiceTrust`
  judgements and system inspector), the runtime directory
  (`TomSecretsRuntime`, `discoverTomSecrets`), the data directory and the
  Windows ACLs call `tom_local_service`'s; tsm keeps its names, paths,
  messages and the account of its system-installed Windows service.
  `TomSecretsUntrustedReason`, `TomSecretsFileFacts`, `TomSecretsUntrusted`,
  `TomSecretsClientInspector`, `TomSecretsServicePeer`,
  `TomSecretsEndpointFacts`, `TomSecretsRuntimeException`,
  `TomSecretsAlreadyRunning`, `TomSecretsTransport`,
  `TomSecretsDataDirectoryException`, `TomSecretsDataDirectoryState`,
  `TomSecretsWindowsAce` and `TomSecretsWindowsAcl` are typedefs of
  `tom_local_service`'s types. No direct `ffi` dependency left.
- **Breaking: the macOS keychain item left the client.**
  `TomSecretsKeychainBundle`, `TomSecretsLegacyKeychain`,
  `TomSecretsMacKeychain`, `TomSecretsKeychainException`,
  `tomSecretsKeychainStatusText`, `tomSecretsErrSecItemNotFound`,
  `tomSecretsErrSecInvalidOwnerEdit` and
  `tomSecretsDeleteDataDirectoryKeychainItems` are gone: use
  `tom_core_storage`'s `TomMacKeychainItem`, `TomMacLegacyKeychain` and
  `TomMacKeychain` (the same item format) and `tom_secrets_core`'s
  `tomSecretsDeleteDataDirectoryKeychainItems`. The names of the product's
  items stay here (`keychain_names.dart`).

## 0.2.62

- `package:tom_secrets_client/hardening.dart`: the process hardening (no
  core dumps, not dumpable or attachable, private files, the Windows process
  DACL; a server's memory lock, swap and ptrace checks), moved here from
  `tom_secrets_service`, which re-exports it, so the tsm server applies the
  same measures without linking the service.

## 0.2.61

- The invitation mode's offline admission (protocol.md 6.23): the
  handover's `offline` (an invitation file), `answer` (an admission answer
  file) and `outDirectory`; `TomSecretsServiceInvitation.request(code)`.

## 0.2.60

- The service's invitation mode (protocol.md 6.19), tsm's side:
  `TomSecretsInvitationHandover`, `TomSecretsServiceInvitation` (the
  server's words, the redemption with the typed code, the realm's primary
  written), `TomSecretsInvitationModeException`,
  `tomSecretsInvitedRealmsFile`.
- The tsm servers' identity keys are pinned in their own file beside the
  services' (`tomSecretsServerPinFile`, `servers`), with the new pin source
  `TomSecretsPinSource.invitation`.

## 0.2.59

- `TomSecretsServerTokenGuide`: what a server machine's own fine-grained
  GitHub token must be (protocol.md 6.14: `tsm-<host>`, exactly its
  layout's repositories, Contents read for a read-only server) and GitHub's
  new-token page prefilled, for the app's dialog and `tsm server token`.

## 0.2.58

- `tomSecretsControlFindings` / `TomSecretsControlFinding`: what `tsm
  doctor` and the manager app flag about the servers' control locations
  (protocol.md 6.14): a server on L0, a control location shared with a
  writable server, and a server's own `status.control` warnings.

## 0.2.57

- Every device setting (`tomSecretsSettingKeys`) has a `label` for a
  person, in English, and a choice setting its `choiceLabels`
  (`choiceLabel(value)`): the app labels the settings with them instead of
  their dotted keys.

## 0.2.56

- `TomSecretsAdminClient.unlock(password, keyFile:, repositoryKey:)`: the
  emergency sheet's repository key (or a format-2 vault's recovery key)
  where the device lost it; an unlock missing it is refused `denied` reason
  `needs_key` naming the key (protocol.md 6.4).

## 0.2.55

- `tomSecretsOsKeychainService`: the OS keychain's service name for a data
  directory (Windows Credential Manager, libsecret). The user's own data
  directory keeps `tom-secrets-manager`; any other (a test's, the release
  smoke run's demo installation) gets `tom-secrets-manager.<16 hex>`, so it
  never reads, writes or deletes the user's own items.

## 0.2.54

- `TomSecretsIntegrations.packagedHelperOf`: a `tsm` installed by a
  package (the Debian package's `/usr/lib/tom-secrets-manager`, root's)
  has its `git-credential-tsm` and `docker-credential-tsm` on `PATH`
  (`/usr/bin`), leading to it; installing, checking and repairing the git
  and Docker integrations take those instead of linking beside `tsm`,
  which failed with "Permission denied".

## 0.2.53

- `tomSecretsSafariExtensionId` is `de.kyaw.tomSecretsApp.safari`: the
  macOS app's bundle ids are `de.kyaw.tomSecretsApp` and its extensions
  `.autofill` and `.safari`, as registered for the team 76GL2352WM.

## 0.2.52

- The device setting `secretMaxAgeDays` (`tomSecretsSettingKeys`): the
  longest a system secret may go unchanged on the device (tsm_vuln28).
- `TomSecretsGrantInfo.unit`: the systemd unit a grant holds in.

## 0.2.51

- Alerts on unusual use (protocol.md 7.8), computed on an approver device
  from the audit its hosts shipped (7.7): `TomSecretsUsageAnalyzer` (a
  secret served to a program for the first time under a grant, grouped
  per host and minute; more than 20 distinct secrets in 10 minutes or more
  than 3 times the program's 7-day hourly median, at least 10, in an hour;
  5 refusals in 10 minutes; development secrets on a development profile
  without first-use alerts and with 5 times the volume limits; "Expected"
  raises a program's baseline to its peak for 7 days),
  `TomSecretsUsageWatch` over the admin endpoint, `TomSecretsAlertState`
  (`alerts.json` beside the pin file, shared by the app and `tsm`),
  `TomSecretsAlertRules`.
- The device settings `security.alerts.firstUse`, `volumeLimit`,
  `volumeFactor`, `volumeFloor`, `developmentFactor` and `refusals`, each
  only stricter than its default; `security.quieterAlerts` now describes
  what it does on an approver.

## 0.2.50

- Derived credentials (protocol.md 5.2): `TomSecretValue.derived` names a
  credential derived from a source entry (`aws`, `github`), whose
  `expires` is the credential's own.

## 0.2.49

- The device settings `security.<feature>` (protocol.md 6.12), one per
  relaxation of a development security profile, in
  `tomSecretsSettingKeys`: `tsm settings set security.injectionVariables=false`
  and the app read them as the other settings.

## 0.2.48

- Pairing a server (protocol.md 9.8): `TomSecretsPairingHandover.server`,
  `TomSecretsPairingReport.hostKeys` and
  `TomSecretsServicePairing.setUpServer` (no master password).

## 0.2.47

- `TomSecretsAdminClient.unlockServer`: unlocks a service in server mode
  (protocol.md 6.11) without a master password.

## 0.2.46

- Grant maintenance (protocol.md 7.3): `TomSecretsGrantFilter`, the one
  filter model the app, `tsm` and the service select grants with (hosts,
  address ranges and labels of their devices, kinds, program prefix,
  secret, store, decision, approver, created before, unused since, never
  used, expiring within, pinned, pin broken, a text), with
  `TomSecretsGrantInfo` (a grant as `grants.list` answers it),
  `TomSecretsGrantKind`, `TomSecretsGrantDevice` and
  `tomSecretsAddressInRange`.

## 0.2.45

- The device setting `servePrimary` (`tomSecretsSettingKeys`): `true` or
  `false`, whether the machine serves the primary vault's own entries
  (protocol.md 6.3); `servedStores` names the vaults beside the primary.

## 0.2.44

- The injection variables (protocol.md 7.1): `tomSecretsInjectionVariables`,
  `tomSecretsInjectionPrefixes`, `tomSecretsIsInjectionVariable`,
  `tomSecretsInjectionVariablesIn`.
- The device setting `allowedInjectionVariables` (`tsm settings set
  allowedInjectionVariables=PYTHONPATH,...`), which takes injection
  variables only.

## 0.2.43

- `get`, `getMany` and `getFile` take `command`: the real path of the
  program the caller starts with the values. `tsm run` sends it; the
  service believes it only from its own `tsm` and binds a lasting grant to
  that program (protocol.md 5.2, 7.3).

## 0.2.42

- `TSM_KEYCHAIN` (`tomSecretsKeychainFileFor`, `tomSecretsKeychainVariable`):
  the keychain file a scratch installation's programs keep their items in
  instead of the login keychain, honoured only for a data directory other
  than the user's default one.

## 0.2.41

- The integrations writer (`TomSecretsIntegrations`) refuses a file that
  is a symbolic link instead of writing through it, writes atomically (a
  temporary file beside it, its mode set before anything is written, then
  renamed over it) and keeps the file's mode (tsm_vuln6). `status` still
  reads a linked file.

## 0.2.40

- The identity key's keychain account is
  `tomSecretsServiceIdentityKeychainAccount`: under the name 0.2.38 gave it,
  it clashed with `tom_secrets_service` up to 0.42.0, which exports its own
  function of that name, so such a service did not compile with 0.2.38 or
  0.2.39.

## 0.2.39

- `tomSecretsDeleteDataDirectoryKeychainItems` deletes the items another
  program made too (the service's, for a test): `SecItemDelete` refuses
  them (`errSecInvalidOwnerEdit`, `tomSecretsErrSecInvalidOwnerEdit`), and
  the `security` command deletes them without reading them.

## 0.2.38

- The service's keychain items per data directory (tsm_test):
  `tomSecretsIdentityKeychainAccount` (moved here from
  `tom_secrets_service`), `tomSecretsDataDirectoryKeychainAccounts`,
  `tomSecretsServiceIdentityFileName` and
  `tomSecretsDeleteDataDirectoryKeychainItems`, which a test that started
  the service in a scratch data directory calls, so the user's login
  keychain keeps nothing of it.

## 0.2.37

- macOS keychain items that trust only the program that made them
  (tsm_vuln3, configuration.md, The keychain): `TomSecretsKeychainBundle`
  keeps one program's secrets in one item made with `SecItemAdd`
  (`TomSecretsMacKeychain`, FFI), its access list trusting that program
  alone; `tomSecretsServiceKeychainAccount`, `tomSecretsAppKeychainAccount`,
  `tomSecretsTsmKeychainAccount`. `TomSecretsLegacyKeychain` reads the items
  an older version made with the `security` command line (which trust
  `/usr/bin/security`), and `migrate` moves them and deletes them.

## 0.2.36

- The browser extensions admitted (tsm_vuln3, protocol.md 5.5): a release
  build admits only the published Chromium ids
  (`tomSecretsChromiumStoreExtensionIds`), the Firefox id and the Safari
  extension; the development id, whose key is public, only a development
  build (`tomSecretsDevelopmentBuild`, compiled with
  `-Dtsm.development=true`) whose user turned on the device setting
  `browserDevelopmentExtension` (in `tomSecretsSettingKeys`).
  `tomSecretsChromiumExtensionIdsFor`, `tomSecretsChromiumExtensionOriginsFor`
  and `TomSecretsBrowserHosts.developmentExtension` replace
  `tomSecretsChromiumExtensionIds` and `tomSecretsChromiumExtensionOrigins`.
- `TomSecretsBrowserExtension`: the calling extension read from the browser
  host's arguments, its canonical form `<family>:<id>` for the browser
  grants (`exe-from-extension`), and `admitted`.
  `TomSecretsBrowserFamily` and `tomSecretsSafariExtensionId` moved here
  from `tom_secrets_browser`.

## 0.2.35

- Remote admin (protocol.md 6.9): the device setting `remoteAdmin`
  (`tomSecretsRemoteAdminSetting`, in `tomSecretsSettingKeys`), its check
  `tomSecretsRemoteAdminProblem`, `tomSecretsSplitAddress` and the pairing
  window's length `tomSecretsRemoteAdminPairWindow`.

## 0.2.34

- The byte channels are `TomSecretsSocketByteChannel` and
  `TomSecretsStreamByteChannel`: `tom_secrets_core` names its approval
  link's channel `TomSecretsSocketChannel`, and both are imported together.

## 0.2.33

- The in-app service (protocol.md 6.7): `tomSecretsStartInAppService`
  starts the service as a child process (`TomSecretsHandover.inApp`) and
  runs the admin protocol over its standard input and output
  (`TomSecretsInAppService`); `TomSecretsAdminClient.overChannel` over any
  `TomSecretsByteChannel` (`TomSecretsSocketByteChannel`,
  `TomSecretsStreamByteChannel`); the in-app lock of the runtime directory
  (`acquireInApp`, `releaseInApp`, `inAppRunning`).

## 0.2.32

- `TomSecretsServicePairing.identity`: the public identity key the pairing
  mode answered with its `setUp`, so `tsm pair --system` pins the Windows
  system service it set up; `TomSecretsSystemUser.keyStorePath`, the
  service's key store in its data directory.

## 0.2.31

- The Windows system install (`tsm install --system`): the client and the
  admin accept, on Windows, the account of the user's system-installed
  service as the peer (`NT SERVICE\TomSecrets-<user SID>`, its SID derived
  from the user's: `tomSecretsWindowsServiceName`,
  `tomSecretsWindowsServiceSid`, `tomSecretsPeerIsOwn`), and the admin's
  directory check that account among the runtime directory's grantees.
- `TomSecretsSystemInstall` reads the Windows record
  (`%ProgramData%\Tom Secrets Manager\system.json`, trusted only when the
  record and its folder are the administrators' alone, read by SID) with
  its users (`TomSecretsSystemUser`); `tomSecretsStartSystemService` starts
  a user's service through the service control manager
  (`TomSecretsStartedBySystem`).
- `tomSecretsWindowsAclOf` reads a file's owner and access list by SID;
  `TomSecretsRuntime.windowsGrantees` checks a system service's runtime
  directory by SID; `TomSecretsPairingHandover.keyStore` names the file
  store of a system service's keys; `windows_acl.dart` is exported.

## 0.2.30

- The client checks who answers before it sends anything (protocol.md
  3.3): on Linux and macOS the runtime directory and `client.sock` are a
  directory and a socket themselves, the user's and closed to others
  (`lstat` through the C library), and the process answering runs as the
  user (`SO_PEERCRED`, `LOCAL_PEERCRED`; on Windows the owner of the TCP
  connection's other end and its token's SID). A new kind
  `TomSecretsErrorKind.serviceUntrusted` (`reason` `owner`, `mode`,
  `peer_user`); a missing runtime directory is `notRunning`.
  `TomSecretsClientInspector` replaces what is measured, for tests.
- The admin library measures with the same code (`peer_check.dart`):
  `tomSecretsStatFiles` reads with `lstat` instead of the `stat` command
  where the C library's layout is known. The advice for an untrusted
  service fits a client's refusal too.

## 0.2.29

- The device settings as `key=value` (protocol.md 6.3):
  `tomSecretsSettingKeys` (every setting a person may change, by its dotted
  key, with its type and range), `tomSecretsApplySettings` (refuses an
  unknown key, naming the keys, or a wrong value), `tomSecretsSettingValue`,
  `tomSecretsSettingText`; `tsm settings` and the app read them the same
  way.
- `TomSecretsAdminClient.claimed`: whether the connection claimed the
  service.

## 0.2.28

- Sealed fields of admin messages (protocol.md 6.4, the quick unlock):
  `TomSecretsAdminClient.requestSealed` seals the PIN or token under the
  connection's bundle key and opens the answer's sealed fields;
  `tomSecretsSealField`, `tomSecretsOpenField`,
  `tomSecretsSealedFieldLabel`.

## 0.2.27

- The service installed on its own for one user (`tsm install`):
  `TomSecretsUserInstall`, its folder (`tomSecretsUserInstallDirectory`,
  `TSM_INSTALL_DIR`) and record `install.json` with the apps the installed
  service admits. `tomSecretsExpectedServiceExecutables` expects the
  installed service too (`userInstall`). `tomSecretsSamePackagedApp`: the
  same packaged Windows app in another version, so an app update stays
  admitted by a service that keeps running.

## 0.2.26

- The system install of the service on a shared Linux server
  (`tsm install --system`): `TomSecretsSystemInstall`, its record
  `/etc/tom-secrets-manager/system.json` (read only when root owns it and
  no one else may write it), and the paths and the group
  (`tomSecretsSystemGroup`, `tomSecretsSystemPrefix`,
  `tomSecretsSystemIdentityDirectory`). `tomSecretsExpectedServiceExecutables`
  expects the system install's service too (`systemInstall`).

## 0.2.25

- The service's identity key (protocol.md 6.1): `connect`, `claim` and
  `checkService` run the identity exchange before they send an `auth` or a
  `claim`. The service signs the admin's nonce, its own nonce and start,
  and a one-time key; the signature is checked and the key compared with
  the pins (`TomSecretsServiceTrust.identity`, a `TomSecretsIdentityTrust`:
  the pins and the primitives). A service that is not pinned is
  `service_untrusted` (reason `unpinned`, with its words), one older than
  the identity key `no_identity`; another key than the pinned one is the
  new kind `service_key_changed`. A key the pinned one signed its way to
  takes the pin's place. Without an identity check an admin connection is
  refused: no service is trusted unchecked.
- `claim` seals the master password (and key file) to the one-time key the
  service signed (`tomSecretsSealClaim`, protocol.md 6.2); it is never sent
  in the clear.
- The pins: `TomSecretsServicePins` (`TomSecretsPinFile`, the file the app
  and `tsm` share, `tomSecretsPinFile()`; `TomSecretsMemoryPins`),
  `tomSecretsPinDevices` (the keys the primary's device records name),
  `tomSecretsIdentityWords` and `tomSecretsIdentityFingerprint`,
  `TomSecretsAdminClient.presentedIdentity` and `identity`.
- `TomSecretsStarted.identity`: the identity key the started service wrote
  on its standard output, which the starter pins.
- `TomSecretsIdentityCrypto`: the two primitives an admin needs (verify,
  encapsulate), so that this package links no post-quantum code;
  `TomSecretsIdentityHelper` runs them in the service executable's helper
  mode.

## 0.2.24

- Large vaults (protocol.md 2.7): `TomSecretsAdminClient.request` takes
  `onProgress(sent, total)`, called as a chunked request is written (about
  every 256 KiB, the bytes handed to the OS); requests are written in
  order behind it.
- `TomSecretsFrameReader` copies a frame once, not once per socket read: a
  1 MiB frame arrives in more than a hundred reads, and the old buffer was
  copied at each (a 40 MB answer: about 2 s less). Bytes a frame carried
  are overwritten in the buffer once the frame is taken.
- `tomSecretsChunkedFrames` no longer encodes a message as one JSON text
  first when a member alone is over the limit.

## 0.2.23

- `tomSecretsUntrustedAdvice('mode')` names the fix that needs no admin
  command: `chmod 700` on the runtime directory and `chmod 600` on its
  sockets (a service older than 0.25.7 left its sockets open inside its
  closed directory, and `tsm stop` is an admin command too).

## 0.2.22

- The admin client checks who answers before it sends anything
  (protocol.md 6.0, `TomSecretsServiceTrust`): `connect` and `claim` go on
  only when the runtime directory and the admin socket are this user's
  alone (0700 / 0600; on Windows the directory's access list), the process
  answering runs as this user, and it is the service executable expected
  (beside the admin or in its distribution, the one `TSM_SERVICE` names, or
  one handed in). Otherwise they throw `service_untrusted` with
  `details.reason` `owner`, `mode`, `peer_user` or `peer_executable`, and
  nothing was sent: a `claim` no longer hands the master password to
  whatever answers. `TomSecretsAdminClient.checkService` runs the check
  alone, before the password is asked for; `tomSecretsUntrustedAdvice`
  says what to do about each reason.
- `TomSecretsRuntime.check` judges the runtime directory itself, never what
  a link there points to: a directory or link another user left in `/tmp`
  is refused, never used.
- New dependency: `ffi`.

## 0.2.21

- `tomSecretsPrepareDataDirectory` runs its `stat`, `chmod` and `icacls`
  synchronously: a caller in a zone that pumps only its own microtasks (a
  widget test driving the First run) never saw the asynchronous processes
  finish.
- The version sent in `hello` is the package's again (0.2.20 sent 0.2.19).

## 0.2.20

- `tomSecretsPrepareDataDirectory` (admin library): the data directory is
  the user's alone, as the runtime directory is. A missing one is created
  0700 (Windows: the inheritance cut, only the user and SYSTEM, inherited by
  what is inside); an existing one others can reach is tightened (POSIX
  `chmod -R go=`: files 0600, folders 0700, the user's own bits kept;
  Windows: the ACL replaced, other accounts removed), and the count is
  answered (`TomSecretsDataDirectoryState`). One of another user, or a path
  that is no folder, is refused (`TomSecretsDataDirectoryException`).
- The runtime directory's Windows ACL code is shared with it; restricting a
  runtime directory now also removes accounts granted explicitly.

## 0.2.19

- Chunked members on the admin endpoint (protocol.md 2.7, feature
  `chunked`): `TomSecretsAdminClient` offers the feature in `auth` and
  `claim`, sends a request over the 64 KiB request limit (a `save` of a
  large vault) with its large members as binary frames when the service
  offers it, and reads a chunked answer (a `vaultFileData` over 1 MiB) back
  as one message. `tomSecretsChunkedFrames` and `TomSecretsChunkAssembler`
  are the shared implementation the service uses too.
- A request on an admin connection that has ended fails at once with
  `closed`; it no longer waits for an answer that can never come.

## 0.2.18

- The answer of `passkeyGet` is `TomSecretsPasskeySignature`: 0.2.17's
  name `TomSecretsPasskeyAssertion` is `tom_secrets_core`'s authenticator
  type too, and a library importing both could not name either.

## 0.2.17

- Passkeys for the browser host (protocol.md 5.8, feature `passkey`):
  `TomSecretsClient.passkeys` (a page's passkeys by name and credential id,
  `TomSecretsPasskeyCandidate`), `passkeyGet` (a sign-in the service signs,
  `TomSecretsPasskeyAssertion`) and `passkeyCreate` (a new passkey the user
  confirms in the app, `TomSecretsPasskeyCreated`); `hello` names
  `passkey`.

## 0.2.16

- `TomSecretsIntegrations` configures AWS and Docker too
  (part-os-integration): `TomSecretsIntegration.aws` writes per profile
  `credential_process = <tsm> aws-credentials <ref>` into the marked block
  of `~/.aws/config` (`awsBlock`, the words quoted as botocore splits
  them; a profile also defined outside the block refused);
  `TomSecretsIntegration.docker` names `tsm` in `~/.docker/config.json`'s
  `credHelpers` per registry or as `credsStore`, keeping every other key,
  with `docker-credential-tsm` beside tsm (`helperLinkOf`,
  `tomSecretsDockerHelperName`). `install` takes `awsProfiles`,
  `dockerRegistries`, `dockerEveryRegistry`; `uninstall` takes
  `awsProfile`, `dockerRegistry` to remove one; the state names
  `profiles`, `registries`, `everyRegistry`; `repair` covers both.

## 0.2.15

- `TomSecretsPairingHandover`'s `relay` may be a magic-wormhole mailbox
  server (`wormhole:ws(s)://…`), which takes no token.

## 0.2.14

- `tomSecretsClientVersion` (sent in `hello`) is the package's version
  again; 0.2.13 sent 0.2.12.

## 0.2.13

- The pairing handover's relay may be a relay server (`tsm:<url>`) too,
  which needs no token to pair; a GitHub relay still needs this machine's
  token for its repository.

## 0.2.12

- The pairing mode's handover through a relay (part-relay): `address` and
  `port` are optional; `relay` (a `github:<owner>/<repo>` repository the
  pairing also goes through, after the address or alone), `relayToken`
  (this machine's own token for it) and `relayApi` (the GitHub API's URL).
- The API summary documents the developer-tool integrations, the unlock
  bundle's constants and the runtime's ssh-agent endpoint.

## 0.2.11

- 0.2.10 exported `tomSecretsBrowserHostName`, which `tom_secrets_service`
  defines too and exports beside this library, so every importer of the
  service failed to compile: the client no longer exports it
  (`tomSecretsBrowserHostBeside` keeps the name).

## 0.2.10

- The browsers' native-messaging manifests of `tsm-browser-host`
  (part-browser): `TomSecretsBrowserHosts` (Chrome, Chromium, Edge, Brave
  and Firefox on macOS, Linux and Windows: the manifest's folder, on
  Windows the registry value through `reg.exe`; install, remove, the start
  check; a Flatpak or Snap browser named), `TomSecretsBrowserHostState`,
  `TomSecretsRegistry`; the extension ids the host serves
  (`tomSecretsChromiumExtensionIds`, the development build's key and id,
  `tomSecretsFirefoxExtensionId`); `tomSecretsBrowserHostBeside`.

## 0.2.9

- The OS unlock's key bundle (protocol.md 6.4, part-os-unlock):
  `TomSecretsUnlockBundle` (the composite key and the repository key),
  `tomSecretsBundleKey` (HKDF-SHA256 per admin connection),
  `tomSecretsSealBundle` / `tomSecretsOpenBundle` (AES-256-GCM, checked
  against `protocol/vectors/bundles.json`), and
  `TomSecretsAdminClient.unlockWithBundle`. New dependency: `cryptography`.
- `TomSecretsAdminClient.serviceStart` now answers the service's start (it
  answered 0).

## 0.2.8

- `TomSecretsIntegrations` reads and writes its (small) files synchronously
  behind its `Future` API, so the manager app's widget tests, which run on
  fake time, see them written.

## 0.2.7

- `match` takes `userName` (only that user's logins), `pick` (the helpers:
  one login of the host, the one the grants decide or the one the user
  picks in the app) and `onProgress`; `propose` answers whether the vaults
  hold the credential already (a helper's `store`, DP-52).
- The developer-tool integrations (`TomSecretsIntegrations`, admin
  library): the ssh block (`IdentityAgent` of the service's agent, at the
  top of `~/.ssh/config`, its `Host` patterns editable; on Windows the
  pipe's backslashes doubled, as ssh's config reader takes them) and the git
  block (`credential.helper tsm` in `~/.gitconfig`, `git-credential-tsm`
  beside `tsm`), installed, checked (`status`: still this machine's agent
  and helper), repaired and removed; `tomSecretsWithBlock` /
  `tomSecretsBlockOf` keep everything outside the marked block.

## 0.2.6

- The ssh-agent's endpoint in the runtime directory [B]:
  `TomSecretsRuntime.agentSocket` (`agent.sock` on Linux and macOS),
  `TomSecretsRuntime.agentPipe` (`\\.\pipe\tsm-ssh-agent` on Windows) and
  `agentEndpoint`, the one of the runtime's OS; `agent.sock` is an endpoint
  file (removed with the others); `writeInfo` takes the agent's endpoint
  for `service.json`.

## 0.2.5

- `match` and `propose` [B] (protocol.md 5.5) for the browser host and the
  developer-tool helpers: the login entries of a page the client's grants
  cover (`TomSecretsLoginCandidate`, never a value), and a login proposed
  for the manager app; each fails as `unsupported` when the service does
  not offer its feature.
- `hello.features` names `binary`, `getFile`, `match` and `propose`;
  `getFile` checks only its own two features.

## 0.2.4

- The pairing mode's handover carries `approvalLink`
  (`TomSecretsPairingHandover.approvalLink`): the address the new machine's
  approval link listens on, which goes into its device settings and is
  told to the giving machine.
- `tomSecretsApprovalLinkProblem`: the check of an approval link address
  (`host:port`, never every interface), shared by `tsm`, the service and
  the app.

## 0.2.3

- `TomSecretsRuntime` joins its files with the separator of the OS it is
  made for (`separator`; `TomSecretsRuntime.current` takes the given
  `operatingSystem`'s), so Windows paths computed elsewhere use a backslash.
- `getMany`'s argument error for an empty or over-long list is documented
  as the caller's mistake, raised before anything is sent.

## 0.2.2

- The README rewritten as the package's manual; API summaries of the client and the admin library in `doc/api/`.
- `tomSecretsStartService`: a status line that is not JSON or not an object is a failed start (`no_answer`), not an exception.

## 0.2.1

- `pairing_mode.dart` in the admin library: the service's pairing mode as
  `tsm pair` drives it — the handover (`TomSecretsPairingHandover`), what
  the pairing gave (`TomSecretsPairingReport`) and the conversation
  (`TomSecretsServicePairing`: `received`, `setUp`, `close`).

## 0.2.0

- `distribution.dart` in the admin library: the layout of the manager app's
  distribution, which carries `tsm` and the service in its `tsm/bin` folder
  (`tomSecretsServiceCandidates`, `tomSecretsDistributionApp`).
- `TomSecretsAdminKeyring` in the admin library: the admin keys in the
  keychain with the index of their starts (`tsm.admin.index`); `keep`,
  `forget`, `pruneOthers`.

## 0.1.0

- The admin side, in its own library `package:tom_secrets_client/admin.dart`
  for the manager app, `tsm` and the service: `TomSecretsAdminClient` (the
  mutual challenge and `claim`), `TomSecretsRuntime` (the runtime directory),
  `tomSecretsStartService` with the admin-key handover,
  `tomSecretsDataDirectory` / `tomSecretsBootstrapPath` (`TSM_DATA_DIR`, else
  the OS's application-data folder), and the keychain names
  (`tomSecretsKeychainService`, `tomSecretsAdminKeyHandle`).
- The client endpoint of the Tom Secrets Manager protocol, version 1: finding
  the service (runtime directory, Unix socket, or on Windows the localhost
  port and the client token re-read at every connect), frames with their
  limits and strict JSON payloads, `hello` / `welcome`, `get`, `getMany` and
  (phase B) `getFile` over binary chunks with its SHA-256 check.
- Waiting for an unlock or an approval: `wait`, `timeout` as `timeoutMs`,
  progress notices with the approval code.
- `TomSecretReference.parse` / `format`: the reference grammar, its canonical
  form and the malformed reasons, refused locally.
- `TomSecretValue`: text or bytes, entry (source `github`, `file` or `cache`),
  bindings, version, expiry, client token; masked `toString`, `dispose`
  overwrites the buffer.
- `TomSecretsClientException` with `TomSecretsErrorKind`: the protocol's kinds
  plus `notRunning`; `rateLimited` waited out on request.
