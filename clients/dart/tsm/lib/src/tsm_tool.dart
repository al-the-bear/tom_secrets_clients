// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// tsm's command line as a `tom_build_base` tool (workspace rule): one
/// `CommandDefinition` per command, named without the colon
/// (`prefixlessCommands`), none walking projects; `tsm run`'s command after
/// `--`. Standard output carries values and listings only: the runner's own
/// messages go to standard error.
library;

import 'package:tom_build_base/tom_build_base_v2.dart';
import 'package:tom_secrets_client/admin.dart' show TomSecretsAdminException;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretsClientException;

import 'commands.dart';
import 'enclave_parent.dart';
import 'groups.dart';
import 'helpers.dart';
import 'release.dart';
import 'state.dart';
import 'tsm_context.dart';
import 'tsm_io.dart';

/// tsm's version, as its pubspec declares it.
const String tsmVersion = '0.3.9';

const _json = OptionDefinition.flag(
  name: 'json',
  description: 'Print JSON instead of lines.',
);

const _dim = OptionDefinition.multi(
  name: 'dim',
  description: 'A dimension value for the resolution (name=value).',
  valueName: 'name=value',
);

/// **[D]** Why a value is read (protocol.md 5.2): shown in the prompt and
/// audited, never deciding.
const _purpose = OptionDefinition.option(
  name: 'purpose',
  description:
      'Why the value is read, one line: shown in the approval prompt and '
      'written to the audit with each reference.',
  valueName: 'text',
);

const _keyFile = OptionDefinition.option(
  name: 'key-file',
  description: 'The key file the primary vault is opened with.',
  valueName: 'path',
);

/// The grant filters (protocol.md 7.3), the same for list, revoke, confirm
/// and expire.
const _grantFilters = <OptionDefinition>[
  OptionDefinition.multi(
    name: 'host',
    description: 'The grants of this host (repeat or comma-separate).',
    valueName: 'host',
  ),
  OptionDefinition.multi(
    name: 'hosts-in',
    description:
        'The grants of the devices with an address in this range '
        '(10.8.0.0/24, fd00::/8).',
    valueName: 'cidr',
  ),
  OptionDefinition.multi(
    name: 'label',
    description: 'The grants of the devices with this label.',
    valueName: 'label',
  ),
  OptionDefinition.multi(
    name: 'kind',
    description:
        'tsm-run, tsm-env, tsm-get, helper, browser, program, script, folder, '
        'interpreter, client-token, ssh-agent.',
    valueName: 'kind',
  ),
  OptionDefinition.option(
    name: 'program',
    description: 'A path or path prefix the grant names a program under.',
    valueName: 'path',
  ),
  OptionDefinition.option(
    name: 'secret',
    description:
        'The secret exactly as granted: a reference, store <name>, all.',
  ),
  OptionDefinition.option(
    name: 'store',
    description: 'The grants naming this store (not the all grants).',
  ),
  OptionDefinition.multi(
    name: 'decision',
    description: 'allow, confirm or never.',
    valueName: 'decision',
  ),
  OptionDefinition.option(
    name: 'approver',
    description: 'The device that approved the grant.',
  ),
  OptionDefinition.option(
    name: 'unused-since',
    description: 'Not used since: a date, or a time ago (180d, 26w).',
    valueName: 'when',
  ),
  OptionDefinition.flag(name: 'never-used', description: 'Never used.'),
  OptionDefinition.option(
    name: 'created-before',
    description: 'Made before: a date, or a time ago (365d).',
    valueName: 'when',
  ),
  OptionDefinition.option(
    name: 'expiring-within',
    description: 'Ending within this time (30d, 4w).',
    valueName: 'time',
  ),
  OptionDefinition.flag(name: 'pinned', description: 'Pinned grants.'),
  OptionDefinition.flag(
    name: 'not-pinned',
    description: 'Grants without a pin.',
  ),
  OptionDefinition.flag(
    name: 'pin-broken',
    description: 'Pinned to a program that changed since (this host\'s).',
  ),
  OptionDefinition.option(
    name: 'search',
    description: 'A text in the grant\'s id, host, subject or secret.',
  ),
  OptionDefinition.flag(
    name: 'dry-run',
    description: 'Show what would change, change nothing.',
  ),
  OptionDefinition.flag(
    name: 'yes',
    description: 'Change more than one grant without --dry-run.',
  ),
  OptionDefinition.option(
    name: 'days',
    description: 'expire: the grants end this many days from now (1-365).',
  ),
  _json,
];

CommandDefinition _command(
  String name,
  String description, {
  List<OptionDefinition> options = const [],
  List<String> examples = const [],
}) => CommandDefinition(
  name: name,
  description: description,
  options: options,
  examples: examples,
  requiresTraversal: false,
  supportsProjectTraversal: false,
);

/// The tool definition.
final ToolDefinition tsmTool = ToolDefinition(
  name: 'tsm',
  description:
      'The Tom Secrets Manager on the command line: reads secrets from the '
      'local secrets service and starts, unlocks and administers it.',
  version: tsmVersion,
  prefixlessCommands: true,
  features: NavigationFeatures.minimal,
  globalOptions: const [
    OptionDefinition.option(
      name: 'realm',
      description:
          'Read every reference of this call in the realm NAME (protocol '
          'section 4.8: a device holds several primaries, each a realm): '
          'acme makes db.main acme:db.main. A reference naming another '
          'realm is refused. Default: TSM_REALM, else each reference as '
          'it is written (unqualified: the default realm).',
      valueName: 'NAME',
    ),
    OptionDefinition.flag(
      name: 'password-stdin',
      description:
          'Read the master password from the first line of standard input '
          'instead of the terminal. For automation; the password then '
          'passes through whatever feeds standard input (a file, a pipe, '
          'the shell history), so keep that as safe as the password.',
    ),
  ],
  helpFooter:
      'Exit codes: 0 success (for run, the command\'s own), 2 usage, '
      '3 not_running, 4 locked, 5 denied, 6 not_found, 7 ambiguous, '
      '8 malformed, 9 timeout or rate_limited, 10 unsupported, 11 internal, '
      'needs_unlock, unavailable, offline or token_expired, '
      '12 service_untrusted or service_impostor, 13 service_key_changed.\n'
      'The admin key is kept in the OS keychain between invocations; where '
      'none answers (an SSH session) each admin command asks for the master '
      'password and claims the service.',
  commands: [
    _command(
      'integrations',
      'Show, install or remove the developer-tool integrations: ssh (the '
          "service's agent as IdentityAgent in ~/.ssh/config), git "
          '(credential.helper tsm in ~/.gitconfig, git-credential-tsm beside '
          'tsm), aws (credential_process per profile in ~/.aws/config), '
          'docker (credHelpers or credsStore in ~/.docker/config.json, '
          'docker-credential-tsm beside tsm) and office '
          '(office-credential-tsm beside tsm). Each is a marked block, or for '
          "Docker the product's own keys; nothing outside them changes.",
      options: const [
        OptionDefinition.option(
          name: 'hosts',
          description: 'The ssh Host patterns the agent is used for.',
          valueName: 'patterns',
        ),
        OptionDefinition.option(
          name: 'profile',
          description: 'The AWS profile (default for the default one).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'ref',
          description: "The reference of the AWS profile's key entry.",
          valueName: 'reference',
        ),
        OptionDefinition.multi(
          name: 'registry',
          description: 'A Docker registry the helper answers for (repeated).',
          valueName: 'host',
        ),
        OptionDefinition.flag(
          name: 'every-registry',
          description:
              "Make the helper Docker's store for every registry "
              '(credsStore).',
        ),
        _json,
      ],
      examples: const [
        'tsm integrations',
        'tsm integrations install ssh',
        "tsm integrations install ssh --hosts '*.example.com'",
        'tsm integrations install git',
        'tsm integrations install aws --profile ci --ref team/Cloud/AWS-ci',
        'tsm integrations uninstall aws --profile ci',
        'tsm integrations install docker --registry ghcr.io',
        'tsm integrations uninstall git',
      ],
    ),
    _command(
      'aws-credentials',
      "AWS's credential_process: print the AWS key of an entry (UserName "
          'the access key id, Password the secret, SessionToken when it has '
          'one, its Expires the expiration) as AWS reads it; an AWS source '
          'entry answers the temporary credentials the service derives.',
      examples: const ['tsm aws-credentials team/Cloud/AWS-ci'],
    ),
    _command(
      'kube-credential',
      "kubectl's exec plugin: print an ExecCredential with the entry's "
          'token (Password), or a certificate entry\'s certificate and '
          'private key, and its Expires.',
      examples: const ['tsm kube-credential team/Kube/prod-admin'],
    ),
    _command(
      'get',
      'Print a value: the reference\'s field, without a trailing line break.',
      options: const [
        OptionDefinition.option(name: 'field', description: 'The field.'),
        _dim,
        OptionDefinition.flag(
          name: 'no-wait',
          description:
              'Answer at once instead of waiting for an unlock or '
              'an approval.',
        ),
        OptionDefinition.option(
          name: 'timeout',
          description: 'Wait at most this many seconds.',
          valueName: 'seconds',
        ),
        OptionDefinition.flag(
          name: 'base64',
          description: 'Print the value as base64 (needed for a binary one).',
        ),
        OptionDefinition.flag(
          name: 'newline',
          abbr: 'n',
          description: 'End the value with a line break.',
        ),
        _purpose,
      ],
      examples: const [
        'tsm get telegram.bot_token',
        'tsm get fleet/Db/Main --field UserName -n',
      ],
    ),
    _command(
      'generate',
      'Have the service make an entry\'s value (a password, random bytes, a '
          'key pair, an SSH, PGP or Android signing key, a self-signed '
          'certificate): prints its reference and a key pair\'s public half, '
          'never the value. An approver confirms it.',
      options: const [
        OptionDefinition.option(
          name: 'kind',
          description:
              'password, random, ed25519, rsa, ec, ssh, pgp, '
              'android-keystore, x509-self-signed or release-key.',
          valueName: 'kind',
        ),
        OptionDefinition.option(
          name: 'purpose',
          description: 'Why, one line: shown to the approver and audited.',
          valueName: 'text',
        ),
        OptionDefinition.multi(
          name: 'param',
          description:
              'A parameter of the kind (name=value): length, bits, curve, '
              'userId, alias, dname, subject, sans (a comma list), ...',
          valueName: 'name=value',
        ),
        _dim,
        OptionDefinition.flag(
          name: 'replace',
          description:
              'Give an existing entry a new value (the old one stays in its '
              'history).',
        ),
        OptionDefinition.option(
          name: 'public-out',
          description: 'Write a key pair\'s public half to this file.',
          valueName: 'path',
        ),
        OptionDefinition.flag(
          name: 'no-wait',
          description: 'Answer at once instead of waiting for an approval.',
        ),
        OptionDefinition.option(
          name: 'timeout',
          description: 'Wait at most this many seconds.',
          valueName: 'seconds',
        ),
        _json,
      ],
      examples: const [
        "tsm generate team/Db/Password --kind password --purpose 'the shop database'",
        "tsm generate team/Signing/Release --kind ed25519 --purpose 'release signing' --public-out release.pub",
        "tsm generate team/Android/Upload --kind android-keystore --param 'dname=CN=Shop, O=Demo' --purpose 'Play upload key'",
      ],
    ),
    _command(
      'config',
      'Print the fields of a configuration entry (shared configuration that '
          'is not secret, such as a publisher profile), without a prompt: '
          'name=value per line, or one field with --field.',
      options: const [
        OptionDefinition.option(
          name: 'field',
          description: 'Print only this field\'s value.',
        ),
        OptionDefinition.flag(
          name: 'newline',
          abbr: 'n',
          description: 'With --field: end the value with a line break.',
        ),
        _dim,
        _purpose,
        _json,
      ],
      examples: const [
        'tsm config shop/Publishing/Publisher',
        'tsm config shop/Publishing/Publisher --field reverseDns -n',
      ],
    ),
    _command(
      'fingerprint',
      'Print the fingerprint of each value in a context (a keyed hash the '
          'service computes, never the value) with its version; or, with '
          '--compare-stdin / --compare-file, whether a copy of one value '
          'is the same (exit 0) or not (exit 1).',
      options: const [
        OptionDefinition.option(
          name: 'context',
          description:
              'What the fingerprints are for, one line (deploy:shop/prod).',
          valueName: 'text',
        ),
        OptionDefinition.option(name: 'field', description: 'The field.'),
        _dim,
        OptionDefinition.flag(
          name: 'compare-stdin',
          description:
              'Compare the copy given as the first line of standard input.',
        ),
        OptionDefinition.option(
          name: 'compare-file',
          description: 'Compare the copy in this file (its bytes).',
          valueName: 'path',
        ),
        OptionDefinition.flag(
          name: 'no-wait',
          description: 'Answer at once instead of waiting for an approval.',
        ),
        _purpose,
        _json,
      ],
      examples: const [
        'tsm fingerprint shop/Db/Main shop/Api/Token --context deploy:shop/prod',
        'platform-cli read-secret DB_PASSWORD | tsm fingerprint shop/Db/Main --context deploy:shop/prod --compare-stdin',
      ],
    ),
    _command(
      'request',
      'Ask the user to fill an entry (a store token, a signing identity): '
          'the service makes it with the fields empty and the app lists it; '
          'prints its reference and the link that opens it. --state prints '
          'which fields are set, never a value.',
      options: const [
        OptionDefinition.multi(
          name: 'field',
          description:
              'A field to fill: name[:text|secret|file][=label] (secret by '
              'default; a file is an attachment of that name).',
          valueName: 'spec',
        ),
        OptionDefinition.option(
          name: 'purpose',
          description: 'Why, one line: shown in the app.',
          valueName: 'text',
        ),
        _dim,
        OptionDefinition.flag(
          name: 'state',
          description:
              'Print which fields are set instead of requesting; exit 1 '
              'while one is empty.',
        ),
        _json,
      ],
      examples: const [
        "tsm request shop/Publish/Npm --field Token=\"npm token\" --purpose 'publish to npm'",
        "tsm request shop/Publish/Play --field service-account.json:file --purpose 'the Play upload'",
        'tsm request shop/Publish/Npm --state',
      ],
    ),
    _command(
      'run',
      'Run a command with secrets in its environment: every reference '
          'fetched at once (one approval), the command started only when all '
          'were answered, its exit code tsm\'s.',
      options: const [
        OptionDefinition.multi(
          name: 'map',
          description: 'An environment variable and its reference (VAR=ref).',
          valueName: 'VAR=ref',
        ),
        OptionDefinition.option(
          name: 'env-file',
          description:
              'A file of VAR=ref lines (no secrets: commit it), or '
              "'env://<profile>?name=value' (quoted): that profile.",
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'profile',
          description:
              'Run with an environment profile, as tsm env '
              '(<profile>[@name=value,…]).',
          valueName: 'profile',
        ),
        _dim,
        OptionDefinition.multi(
          name: 'file',
          description:
              'A value as a temporary file (its path in VAR), deleted when '
              'the command ends; a certificate or PGP key entry gives its '
              'private key.',
          valueName: 'VAR=ref',
        ),
        OptionDefinition.multi(
          name: 'pipe',
          description:
              'A value served once through a named pipe (its path in VAR), '
              'removed when the command has read it: no other program reads '
              'it there later (Linux, macOS).',
          valueName: 'VAR=ref',
        ),
        _purpose,
      ],
      examples: const [
        'tsm run --map BOT_TOKEN=telegram.bot_token -- ./bot',
        'tsm run --profile fleet/Profiles/Web@env=prod -- ./server',
        'tsm run --file TLS_KEY=web/Cert -- ./server',
        'tsm run --pipe TOKEN_FILE=telegram.bot_token -- ./bot',
        "tsm run --map NPM_TOKEN=shop/Publish/Npm --purpose 'publish shop 1.2.0' -- npm publish",
      ],
    ),
    _command(
      'env',
      'Run a command with an environment profile kept in a vault: its '
          'variables fetched at once (one approval for the command, the '
          'profile and its dimensions), each delivered as the profile says '
          '(env, file, pipe), the command started only when all were '
          'answered. --check lists the plan without a value.',
      options: const [
        _dim,
        OptionDefinition.flag(
          name: 'check',
          description:
              'List each variable, its delivery and the reference or overlay '
              'that won, never a value; fail where the run would.',
        ),
        OptionDefinition.flag(
          name: 'json',
          description: 'With --check: the plan as JSON.',
        ),
        _purpose,
      ],
      examples: const [
        'tsm env fleet/Profiles/Web@env=prod -- ./server --port 8080',
        'tsm env fleet/Profiles/Web --dim env=prod --check',
      ],
    ),
    _command(
      'ref',
      'Parse a reference (ref parse <ref>) or format one (ref format --key K '
          '| --store S --path SEG… | --store S --uuid HEX, --field, '
          '--qualifier name:value).',
      options: const [
        OptionDefinition.option(name: 'key', description: 'A key.'),
        OptionDefinition.option(name: 'store', description: 'A store.'),
        OptionDefinition.multi(name: 'path', description: 'A path segment.'),
        OptionDefinition.option(name: 'uuid', description: 'An entry UUID.'),
        OptionDefinition.option(name: 'field', description: 'The field.'),
        OptionDefinition.multi(
          name: 'qualifier',
          description: 'A qualifier (name:value).',
        ),
      ],
    ),
    _command(
      'start',
      'Start the service (its admin key kept in the keychain). A machine '
          'not set up yet with an enrollment token in TSM_ENROLL_TOKEN (or '
          'the file TSM_ENROLL_TOKEN_FILE names) and its group\'s bundle '
          'first asks to join the group (E3); the token never reaches the '
          'service\'s environment. With TSM_ENROLL_PROOF (aws-sts, aws-iid, '
          'gcp, azure, kubernetes) and the bundle it asks with its platform '
          'identity instead (E4): no secret in the deployment. With '
          '--state-from (or TSM_STATE_FROM) and an empty data directory, a '
          'replaced instance first restores its predecessor\'s sealed state '
          'and is the same device (protocol.md 6.31).',
      options: const [
        OptionDefinition.flag(name: 'unlock', description: 'Unlock it too.'),
        OptionDefinition.option(
          name: 'state-from',
          description:
              'Restore the sealed state there (file:, s3://, ssm:, '
              'k8s-secret:) into an empty data directory first, with this '
              'instance\'s cloud identity.',
          valueName: 'store',
        ),
        OptionDefinition.option(
          name: 'kms-endpoint',
          description:
              'With --state-from: another KMS endpoint (a VPC endpoint, an '
              'emulator); default TSM_STATE_KMS_ENDPOINT, else the '
              'provider\'s.',
          valueName: 'url',
        ),
        OptionDefinition.option(
          name: 'bundle',
          description:
              'E3: the group\'s bundle (default TSM_ENROLL_BUNDLE_FILE).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'device',
          description:
              'E3: this machine\'s name (default <group>-<host name>).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'bootstrap',
          description:
              'The bootstrap file (default: bootstrap.yaml in the '
              'data directory, TSM_DATA_DIR).',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'The service executable (default: TSM_SERVICE, else '
              'tom_secrets_service beside tsm).',
          valueName: 'path',
        ),
        _keyFile,
      ],
    ),
    _command(
      'pair',
      "Set this machine up by pairing: pair <host:port> <code>, as the other "
          "machine's Pairing screen shows them (or pair <code> --relay … "
          'through a relay server or a GitHub repository); then the master '
          'password (none with --server), and the service is started and '
          'unlocked.',
      options: const [
        OptionDefinition.option(
          name: 'device',
          description: "This machine's name (default: its host name).",
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'device-key',
          description:
              'Where the device settings key is kept: auto (default), '
              'keychain, vault or keyfile.',
          valueName: 'mode',
        ),
        OptionDefinition.option(
          name: 'link',
          description:
              "Where this machine's approval link listens (a VPN or LAN "
              'address and a port); the other machine opens the link to it '
              'and answers its prompts.',
          valueName: 'address:port',
        ),
        OptionDefinition.option(
          name: 'relay',
          description:
              'The relay the pairing goes through when the other machine is '
              'neither on this network nor the VPN (its Pairing screen names '
              'it): a relay server, tsm:<url>, a GitHub repository, '
              'github:<owner>/<repo>, or a magic-wormhole server, '
              'wormhole:<url>; tried after the address, or alone.',
          valueName: 'relay',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              "The environment variable holding the relay's token (never "
              'the token itself on the command line): with a GitHub relay '
              "this machine's own GitHub token for the repository (needed), "
              "with a relay server the relay's instance token for the "
              'approval link through it (optional).',
          valueName: 'VAR',
        ),
        OptionDefinition.option(
          name: 'relay-api',
          description:
              "The GitHub API's URL for the relay (default "
              'https://api.github.com; GitHub Enterprise Server).',
          valueName: 'url',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'The service executable (default: TSM_SERVICE, else '
              'tom_secrets_service beside tsm).',
          valueName: 'path',
        ),
        OptionDefinition.flag(
          name: 'system',
          description:
              'Windows: set up the system-installed service (tsm install '
              '--system), as an administrator, with the installed tsm.',
        ),
        OptionDefinition.flag(
          name: 'server',
          description:
              'Pair as a server in server mode: it gets no vault and no '
              'master password, only its key file, which the other machine '
              'writes with the vaults chosen there; started and unlocked '
              'without a password. On Linux after sudo tsm install --system.',
        ),
        OptionDefinition.flag(
          name: 'accept-admin-risk',
          description:
              'Acknowledge the admin-breach warning a server setup shows '
              '(anyone with root or administrator rights on the server reads '
              'every secret of the vaults it serves) without being asked; '
              'without it the warning asks for yes at a terminal, and a '
              'script stops.',
        ),
        OptionDefinition.option(
          name: 'realm',
          description:
              'On a machine set up already: pair into a further realm of it, '
              'under this local name (the running service receives it; its '
              'other realms stay as they are).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'group',
          description:
              'With --server: join this server group (E1); the other machine '
              'chooses the group on its Pairing screen, and nothing is set up '
              'when it did not.',
          valueName: 'group',
        ),
        OptionDefinition.option(
          name: 'user',
          description:
              'Windows, with --system: the user whose service it is (default: '
              'you).',
          valueName: 'name',
        ),
      ],
      examples: const [
        'tsm pair 192.168.1.20:47900 7-guitar-orbit',
        'tsm pair 10.8.0.7:47900 7-guitar-orbit --link 10.8.0.1:47731',
        'tsm pair 10.8.0.7:47900 7-guitar-orbit --realm work',
        'tsm pair 42kqfm-guitar-orbit-maple --relay tsm:https://relay.example',
        'TSM_PAIR_TOKEN=github_pat_… tsm pair 42-guitar-orbit-maple '
            '--relay github:example-org/vaults --token-env TSM_PAIR_TOKEN',
      ],
    ),
    _command(
      'invite',
      'Admit this device to a tsm server by an invitation: invite <link>, '
          'the link the server\'s owner sent; the server\'s words are shown '
          'to compare, the verification code (sent by another channel) is '
          'asked for, then the first realm\'s master password. On a device '
          'that has a primary already the running service adds the invited '
          'realm beside it under --name.',
      options: const [
        OptionDefinition.option(
          name: 'device',
          description: "This device's name (default: its host name).",
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'storage',
          description:
              'Where the first realm is kept on the server: local (default) '
              'or github (with --repository and --token-env).',
          valueName: 'kind',
        ),
        OptionDefinition.option(
          name: 'repository',
          description: 'With --storage github: the repository, owner/name.',
          valueName: 'owner/name',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              'With --storage github: the environment variable holding a '
              'fine-grained token for the repository (never the token on '
              'the command line).',
          valueName: 'VAR',
        ),
        OptionDefinition.option(
          name: 'realm',
          description: "The first realm's id (default: main).",
          valueName: 'id',
        ),
        OptionDefinition.option(
          name: 'name',
          description:
              'On a device that has a primary: the local name the invited '
              'realm is added under beside it.',
          valueName: 'name',
        ),
        OptionDefinition.flag(
          name: 'existing-realm',
          description:
              'Take the realm the server\'s owner prepared instead of '
              'creating one.',
        ),
        OptionDefinition.option(
          name: 'address',
          description:
              'Reach the server at another address (e.g. on the VPN; through '
              'a tunnel another address of its relay); its identity key is '
              'still checked against the link.',
          valueName: 'url',
        ),
        OptionDefinition.flag(
          name: 'offline',
          description:
              'No connection to the server: invite --offline '
              '<invitation>.tsm-invite writes the admission request file for '
              "the server's owner.",
        ),
        OptionDefinition.option(
          name: 'import',
          description:
              "The answer file the server's owner gave "
              '(<invitation>.tsm-admitted): imported, then the realm is '
              'written once the server is reached.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'out',
          description:
              'With --offline: the folder the request is written to '
              '(default: the working directory).',
          valueName: 'folder',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'The service executable (default: TSM_SERVICE, else '
              'tom_secrets_service beside tsm).',
          valueName: 'path',
        ),
      ],
      examples: const [
        'tsm invite "tsm-invite:https://tsm.example.org/dwmqhhq3itna7ck4?k=…#…"',
        'tsm invite --offline dwmqhhq3itna7ck4.tsm-invite',
        'tsm invite --import dwmqhhq3itna7ck4.tsm-admitted',
        'tsm invite "tsm-invite:https://tsm.example.org/…" --name acme',
        'TSM_REALM_TOKEN=github_pat_… tsm invite "tsm-invite:…" --storage '
            'github --repository example-org/vaults --token-env TSM_REALM_TOKEN',
      ],
    ),
    _command(
      'unlock',
      'Unlock with the master password.',
      options: const [
        _keyFile,
        OptionDefinition.flag(
          name: 'repository-key-stdin',
          description:
              'Read the primary vault\'s repository key (or recovery key) '
              'from the emergency sheet as a line of standard input, after '
              'the master password with --password-stdin; for a device '
              'that no longer holds it.',
        ),
      ],
    ),
    _command(
      'trust',
      'Trust the service on this machine by its identity: give the words '
          '(or the fingerprint, or a file holding the key) the service\'s '
          'machine shows; without one, show what the service presents.',
      options: const [
        OptionDefinition.flag(
          name: 'list',
          description: 'List the services pinned.',
        ),
        // What `--list` arrives as (see [tsmMain]).
        OptionDefinition.flag(
          name: 'list-pins',
          description: 'List the services pinned.',
          hidden: true,
        ),
        OptionDefinition.flag(
          name: 'remove',
          description:
              'Remove the pin of this machine\'s service (with --host: '
              'every pin of that host).',
        ),
        OptionDefinition.option(
          name: 'host',
          description: 'The host whose pins --remove removes.',
          valueName: 'name',
        ),
      ],
      examples: const [
        'tsm trust',
        'tsm trust harbor-violet-cedar-lantern-maple-orbit-pebble-quill',
        'tsm trust --list',
        'tsm trust --remove',
      ],
    ),
    _command(
      'install',
      'Install the service on its own for you, started at login, so it '
          'keeps running when the app quits or is updated; with --system, '
          'for every user of this Linux machine (as root), or on Windows '
          'as a Windows service of its own for you (as an administrator).',
      options: const [
        OptionDefinition.flag(
          name: 'system',
          description:
              'Linux (as root): for every user, set-group-ID to tsm-identity, '
              'which alone reaches their identity keys. Windows (as an '
              'administrator): a Windows service under an account of its '
              'own, whose setup only that account reaches.',
        ),
        OptionDefinition.option(
          name: 'user',
          description:
              'Windows, with --system: the user whose service it is (default: '
              'you).',
          valueName: 'name',
        ),

        OptionDefinition.option(
          name: 'app',
          description:
              'A manager app the installed service admits (its executable); '
              'on Windows with --system too, kept for every user.',
          valueName: 'path',
        ),
        OptionDefinition.flag(
          name: 'no-login',
          description: 'Do not start it at login.',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'The service executable to install (default: TSM_SERVICE, '
              'else tom_secrets_service beside tsm).',
          valueName: 'path',
        ),
        OptionDefinition.flag(
          name: 'plan',
          description: 'List the steps; change nothing.',
        ),
        OptionDefinition.flag(
          name: 'accept-admin-risk',
          description:
              'Acknowledge the admin-breach warning a server setup shows '
              '(anyone with root or administrator rights on the server reads '
              'every secret of the vaults it serves) without being asked; '
              'without it the warning asks for yes at a terminal, and a '
              'script stops.',
        ),
      ],
      examples: const [
        'tsm install',
        'tsm install --plan',
        'sudo tsm install --system',
        'tsm install --system --plan',
      ],
    ),
    _command(
      'uninstall',
      'Remove your install of the service and its start at login; with '
          '--system the system install (as root, or an administrator on '
          'Windows), whose identity keys stay unless --purge.',
      options: const [
        OptionDefinition.flag(
          name: 'system',
          description:
              'The system install (as root; on Windows as an administrator).',
        ),
        OptionDefinition.flag(
          name: 'purge',
          description:
              "Also remove the users' identity keys and the group (Windows: "
              "the service's data folder, its keys and identity).",
        ),
        OptionDefinition.option(
          name: 'user',
          description:
              'Windows, with --system: the user whose service it is (default: '
              'you).',
          valueName: 'name',
        ),

        OptionDefinition.flag(
          name: 'plan',
          description: 'List the steps; change nothing.',
        ),
      ],
      examples: const ['tsm uninstall', 'sudo tsm uninstall --system'],
    ),
    _command('lock', 'Lock: drop every secret from memory.'),
    _command('stop', 'Lock and stop the service.'),
    _command('reload', 'Fetch every store now.'),
    _command(
      'status',
      'The service, its stores with their state and the age of their copy, '
          'and the keys due a reminder; --device-key prints this device\'s '
          'key alone, for another device\'s Pairing screen; --ready answers '
          'by its exit code whether it serves (a probe). On a Nitro '
          'enclave\'s parent instance: the enclave\'s status as its parent '
          'relays it (protection, image, key file), never a vault\'s name.',
      options: const [
        _json,
        OptionDefinition.flag(
          name: 'ready',
          description:
              'Exit 0 only when the service is unlocked and, in server '
              'mode, its key file is current (it can serve); else exit 4 '
              'with why. For readiness and startup probes.',
        ),
        OptionDefinition.flag(
          name: 'device-key',
          description:
              'Print only this device\'s key (its slot public key), which '
              'another device sets for it by hand.',
        ),
      ],
    ),
    _command(
      'keys',
      'Every key with its due date; * marks those due a reminder.',
      options: const [_json],
    ),
    _command(
      'approvals',
      'The requests waiting on this host, with their approval codes; with '
          '--watch --host H, the requests waiting on the paired host H, '
          'published beside the primary vault, polled and answered here.',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'host',
          description: 'The paired host whose waiting requests to watch.',
        ),
        OptionDefinition.flag(
          name: 'watch',
          description: 'Poll the host\'s waiting requests and answer them.',
        ),
        OptionDefinition.flag(
          name: 'once',
          description: 'List the host\'s waiting requests once and end.',
        ),
        OptionDefinition.option(
          name: 'interval',
          description: 'How often to poll (15s by default; 5s to 5m).',
        ),
        OptionDefinition.option(
          name: 'answer',
          description: 'Answer this approval id of the host\'s requests.',
        ),
        OptionDefinition.option(
          name: 'decision',
          description: 'With --answer: once, always, confirm, folder or never.',
        ),
        OptionDefinition.option(
          name: 'secret',
          description: 'With --answer: ref, store or all (default ref).',
        ),
        OptionDefinition.option(
          name: 'folder',
          description: 'With --answer and folder: the folder.',
        ),
        OptionDefinition.option(
          name: 'pin',
          description: 'With --answer: hash (default) or off.',
        ),
        OptionDefinition.option(
          name: 'unit',
          description:
              'With --answer: on (default: the grant holds only inside the '
              'systemd unit the program runs in, where it runs in one) or '
              'off.',
        ),
        OptionDefinition.flag(
          name: 'for-group',
          description:
              'With --answer: the lasting grant holds on every member of '
              'the host\'s server group, pinned by the program\'s measured '
              'hash in the group key file.',
        ),
      ],
    ),
    _command(
      'alerts',
      'The alerts on unusual use this device computes from the audit its '
          'paired hosts ship (a secret served to a program for the first '
          'time, unusual volume, repeated refusals); with --watch, polled '
          'and answered here (N expected, N revoke). Where command-line '
          'approvals are on.',
      options: const [
        _json,
        OptionDefinition.flag(
          name: 'watch',
          description: 'Poll for new alerts and answer them.',
        ),
        OptionDefinition.flag(
          name: 'all',
          description: 'Also the alerts already answered.',
        ),
        OptionDefinition.option(
          name: 'interval',
          description: 'How often to poll (30s by default; 5s to 5m).',
        ),
        OptionDefinition.option(
          name: 'expected',
          description:
              'Answer this alert id "Expected": not alerted again, the '
              'program\'s volume baseline raised for 7 days.',
        ),
        OptionDefinition.option(
          name: 'revoke',
          description: 'Revoke the grants behind this alert id.',
        ),
      ],
      examples: const [
        'tsm alerts',
        'tsm alerts --watch',
        'tsm alerts --expected bigbeast:volume:4711',
      ],
    ),
    _command(
      'approve',
      'Redeem a one-time approval token (approve <token>, or approve - to '
          'read it from standard input); without a token, have the service take '
          'the approvals recorded in the primary vault.',
    ),
    _command(
      'approve-code',
      'On a trusted device with command-line approvals on: print the token '
          'for an approval code shown on another host.',
      options: const [
        OptionDefinition.option(name: 'host', description: 'The host.'),
        OptionDefinition.option(
          name: 'decision',
          description: 'once, always or never (default once).',
        ),
        OptionDefinition.option(
          name: 'secret',
          description: 'ref, store or all (default ref).',
        ),
      ],
    ),
    _command(
      'grants',
      'Grant maintenance (where command-line approvals are on): grants '
          '[list] shows the grants the filters select; grants revoke, '
          'confirm (each use confirmed) and expire --days N (renew or '
          'shorten) change them, one or several in one write; more than '
          'one only with --yes (else a dry run). grants revoke <host> '
          '<grantId> revokes one. grants prepare (--grant ID | --program '
          'PATH) (--hash STATE | --file BUILD [--with-folder]) [--host H] '
          'approves the next version ahead of the deploy.',
      options: [
        ..._grantFilters,
        OptionDefinition.option(
          name: 'grant',
          description: 'prepare: the grant by its id.',
          valueName: 'id',
        ),
        OptionDefinition.option(
          name: 'hash',
          description:
              'prepare: the next version\'s pinned state (<sha256>[ '
              'folder:<sha256>]), or an image digest for a pod\'s grant.',
          valueName: 'state',
        ),
        OptionDefinition.option(
          name: 'file',
          description:
              'prepare: the next build, hashed as the service pins it.',
          valueName: 'build',
        ),
        OptionDefinition.flag(
          name: 'with-folder',
          description: 'prepare --file: with the build\'s folder.',
        ),
      ],
      examples: const [
        'tsm grants --kind tsm-get --unused-since 180d',
        'tsm grants revoke --hosts-in 10.8.0.0/24 --kind helper --yes',
        'tsm grants confirm --host server1 --store team --dry-run',
        'tsm grants expire --days 30 --never-used --yes',
      ],
    ),
    _command(
      'devices',
      'The paired devices with their addresses, labels and security '
          'profiles: devices [list]; devices label <device> [label ...] sets '
          'a device\'s labels (none: removes them); devices profile <device> '
          '<production|dev-server|dev-workstation> sets its security profile '
          '(a development profile asks for the master password); devices '
          'compromised <device> revokes a compromised device at once with its '
          'grants and links, reports what it served and could reach, and '
          'starts the rotations (asks for the master password). Where '
          'command-line approvals are on.',
      options: const [
        _json,
        OptionDefinition.flag(
          name: 'no-rotate',
          description:
              'compromised: start no guided rotation of the vaults it '
              'reached.',
        ),
        OptionDefinition.flag(
          name: 'no-mark',
          description: 'compromised: mark no served secret for rotation.',
        ),
        OptionDefinition.option(
          name: 'report',
          description: 'compromised: also write the report (Markdown) here.',
          valueName: 'file',
        ),
      ],
      examples: const [
        'tsm devices',
        'tsm devices profile bigbeast dev-server',
        'tsm --password-stdin devices compromised laptop --report laptop.md',
      ],
    ),
    _command(
      'allow',
      'Pre-approve: allow <host> <subject> <ref|all> (where command-line '
          'approvals are on); a pod\'s subject is '
          '"k8s <cluster>/<namespace>/<serviceAccount>[ image <digest>]", a '
          'Docker host\'s Compose service\'s '
          '"docker <host>/<project>/<service>[ image <digest>]", a '
          'sync exception\'s "k8s-sync <cluster>/<namespace>" with one '
          'reference and --expires.',
      options: const [
        OptionDefinition.flag(name: 'never', description: 'A never grant.'),
        OptionDefinition.option(
          name: 'expires',
          description:
              'When it ends: an ISO 8601 time or a number of days (7d), '
              'within a year (default a year).',
        ),
        OptionDefinition.option(
          name: 'pin',
          description: 'The pin: hash (the file as it is now) or off.',
        ),
        OptionDefinition.option(
          name: 'unit',
          description:
              'Only when the program runs in this systemd unit (Linux, '
              'name.service).',
        ),
      ],
    ),
    _command(
      'sync',
      'The sync controller: writes what the service plans (entries with '
          'tsm.sync.<target>; a production secret only under the approvers\' '
          'k8s-sync or cloud-sync exception) into Kubernetes Secrets (K-D) or '
          'a cloud\'s secret store (L-D), labelled as tom-secrets-manager\'s, '
          'and removes what no entry asks for any more.',
      options: const [
        OptionDefinition.option(
          name: 'to',
          description:
              'The target: kubernetes, aws-secrets-manager, aws-ssm, '
              'gcp-secret-manager, azure-key-vault.',
        ),
        OptionDefinition.multi(
          name: 'namespace',
          description: 'Kubernetes: a namespace synced (repeatable).',
          valueName: 'ns',
        ),
        OptionDefinition.option(
          name: 'cluster',
          description:
              'Kubernetes: the cluster\'s name in the exceptions (default '
              'TSM_KUBERNETES_CLUSTER).',
        ),
        OptionDefinition.option(
          name: 'name',
          description:
              'A cloud store: its name in the exceptions (cloud-sync '
              '<store>/<name>).',
        ),
        OptionDefinition.option(
          name: 'region',
          description: 'AWS: the region (default AWS_REGION).',
        ),
        OptionDefinition.option(
          name: 'project',
          description:
              'Google Cloud: the project (default GOOGLE_CLOUD_PROJECT).',
        ),
        OptionDefinition.option(
          name: 'vault',
          description: 'Azure: the Key Vault URL (default AZURE_KEYVAULT_URL).',
        ),
        OptionDefinition.option(
          name: 'endpoint',
          description:
              'A cloud store: its address instead of the public one (a VPC '
              'endpoint, an emulator).',
        ),
        OptionDefinition.option(
          name: 'interval',
          description: 'Seconds between passes (default 60, at least 5).',
        ),
        OptionDefinition.flag(name: 'once', description: 'One pass.'),
      ],
      examples: const [
        'tsm sync --to kubernetes --namespace apps --cluster prod-eu',
        'tsm sync --to aws-secrets-manager --name prod --region eu-central-1',
      ],
    ),
    _command(
      'bundle',
      'Seal values into a KMS-sealed deploy bundle (L-C) a serverless '
          'function opens at cold start with its own cloud identity: read in '
          'one request (one approval), encrypted under a data key the KMS key '
          'wraps, expiring after --expires.',
      options: const [
        OptionDefinition.option(
          name: 'refs',
          description:
              'A file of references, one a line (<reference>[#<field>]; # '
              'lines skipped).',
          valueName: 'path',
        ),
        OptionDefinition.multi(
          name: 'ref',
          description: 'A reference (<reference>[#<field>], repeatable).',
          valueName: 'ref',
        ),
        OptionDefinition.option(
          name: 'kms',
          description:
              'The KMS key: aws:<key>, gcp:projects/.../cryptoKeys/<k>, '
              'azure:https://<vault>.vault.azure.net/keys/<name>.',
        ),
        OptionDefinition.option(
          name: 'out',
          description: 'The bundle file (default secrets.tsmb).',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'expires',
          description:
              'When it expires: days (30d, the default) or a time; at most a '
              'year.',
        ),
        OptionDefinition.option(
          name: 'subject',
          description: 'Who it is for (the function), recorded inside.',
        ),
        OptionDefinition.option(
          name: 'kms-endpoint',
          description: 'The KMS address instead of the public one.',
        ),
        OptionDefinition.option(
          name: 'kms-region',
          description:
              'AWS: the KMS region (default the ARN\'s or AWS_REGION).',
        ),
        _dim,
      ],
      examples: const [
        'tsm bundle --refs function.refs --kms aws:arn:aws:kms:eu-central-1:'
            '111122223333:key/web-api --out secrets.tsmb',
      ],
    ),
    _command(
      'audit',
      'The audit log (default: the last 7 days).',
      options: const [
        OptionDefinition.option(name: 'since', description: 'From (ISO 8601).'),
        OptionDefinition.option(name: 'until', description: 'To (ISO 8601).'),
        OptionDefinition.option(name: 'subject', description: 'A subject.'),
        OptionDefinition.option(name: 'ref', description: 'A reference.'),
        _json,
      ],
    ),
    _command(
      'settings',
      'The device settings: settings [get [key]] prints them, settings set '
          'key=value ... changes them (asks for the master password).',
      options: const [_json],
      examples: const [
        'tsm settings',
        'tsm settings get refreshMinutes',
        'tsm settings set refreshMinutes=10 serviceLock.idleSeconds=900',
      ],
    ),
    _command(
      'realms',
      "The device's realms: realms [list] with their lock state, realms "
          'add <name> <primary> (an existing primary), realms create <name> '
          '<primary> (a new one), realms remove <name>, realms rename <name> '
          '<to>, realms default <name> (the service stops: start it again), '
          'realms leave <name> (this device revoked there). Realms on a tsm '
          'server (with --server): realms list, realms create, realms adopt '
          '(the primary\'s repository, nothing copied); realms use-server, '
          'realms server-only, realms migrate --to local|github (asks for '
          'the master password).',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'server',
          description: 'The tsm server, https://<host>[:<port>].',
        ),
        OptionDefinition.option(name: 'client', description: 'The client.'),
        OptionDefinition.option(name: 'realm', description: 'The realm.'),
        OptionDefinition.option(
          name: 'storage',
          description: 'create: local (default) or github.',
        ),
        OptionDefinition.option(
          name: 'to',
          description: 'migrate: local or github.',
        ),
        OptionDefinition.option(
          name: 'repository',
          description:
              'create, adopt and migrate: the GitHub repository, owner/name '
              '(adopt: default the primary\'s); '
              'use-server and server-only: the adopted repository '
              '(default the primary\'s).',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              'The environment variable holding a fine-grained token for '
              'the repository (never the token on the command line).',
        ),
        OptionDefinition.option(
          name: 'identity',
          description:
              "The server's identity key (base64); needed through a tunnel.",
        ),
        OptionDefinition.option(
          name: 'words',
          description:
              "The server's words as its owner gave them, compared before "
              'anything is sent.',
        ),
        OptionDefinition.flag(
          name: 'off',
          description: 'use-server, server-only: reverse it.',
        ),
        OptionDefinition.flag(
          name: 'yes',
          description: 'migrate: move without asking.',
        ),
        OptionDefinition.option(
          name: 'key-file',
          description: "add: the primary's key file, where this device "
              'holds none.',
          valueName: 'path',
        ),
      ],
      examples: const [
        'tsm realms',
        'tsm realms add work github:example-org/work-vaults/primary.kdbx '
            '--token-env WORK_TOKEN',
        'tsm realms create home file:/Users/me/vaults/home.kdbx',
        'tsm realms rename work job',
        'tsm realms leave job',
        'tsm realms list --server https://tsm.example.org --client acme',
        'tsm realms adopt --server https://tsm.example.org --client acme '
            '--realm home --token-env REPO_TOKEN',
        'tsm realms use-server',
        'tsm realms server-only',
        'tsm realms migrate --server https://tsm.example.org --client acme '
            '--realm home --to local',
      ],
    ),
    _command(
      'tenant-keys',
      'The tenant key service of a client of a tsm server, as its client '
          'admin: tenant-keys list, create|disable|enable|rotate <path>, '
          'delete <path> --yes, trust <id> --issuer --subject --audience '
          '(or --account --role), untrust <id>, grant <path> <principal> '
          '<ops>, revoke <path> <principal>, audit (asks for the master '
          'password).',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'server',
          description: 'The tsm server, https://<host>[:<port>].',
        ),
        OptionDefinition.option(name: 'client', description: 'The client.'),
        OptionDefinition.option(
          name: 'identity',
          description:
              "The server's identity key (base64); needed through a tunnel.",
        ),
        OptionDefinition.option(
          name: 'words',
          description:
              "The server's words as its owner gave them, compared before "
              'anything is sent.',
        ),
        OptionDefinition.option(
          name: 'issuer',
          description: 'trust: the OIDC issuer (https).',
        ),
        OptionDefinition.option(
          name: 'subject',
          description: 'trust: the token subject (sub) accepted.',
        ),
        OptionDefinition.option(
          name: 'audience',
          description: 'trust: the token audience (aud) accepted.',
        ),
        OptionDefinition.option(
          name: 'account',
          description: 'trust: the AWS account (instead of an issuer).',
        ),
        OptionDefinition.option(
          name: 'role',
          description: 'trust: the AWS role ARN.',
        ),
        OptionDefinition.flag(
          name: 'yes',
          description: 'delete: delete the key material for good.',
        ),
      ],
      examples: const [
        'tsm tenant-keys trust uam --server https://tsm.example.org --client '
            'acme --issuer https://uam.example.org --subject tom-uam '
            '--audience tsm-key-service',
        'tsm tenant-keys grant main/uam/tenant-key uam '
            'encrypt,decrypt,read,import --server https://tsm.example.org '
            '--client acme',
        'tsm tenant-keys disable main/uam/tenant-key --server '
            'https://tsm.example.org --client acme',
        'tsm tenant-keys audit',
      ],
    ),
    _command(
      'vaults',
      'The vaults the service serves with their backend: vaults [list]; '
          'vaults move <store> <locator> moves a further vault to another '
          'backend (file:, github:, tsm:) and offers to remove the old copy; '
          'vaults drop-copy <locator> removes it later (both ask for the '
          'master password).',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'identity',
          description:
              "A tsm: target's server identity key (base64); needed through "
              'a tunnel, else read from the server.',
        ),
        OptionDefinition.option(
          name: 'words',
          description:
              "The tsm server's words as its owner gave them, compared before "
              'anything is sent (else asked at the terminal).',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              'With a github: target outside the repositories the service '
              'knows: the environment variable holding its fine-grained token '
              '(never the token on the command line).',
        ),
        OptionDefinition.flag(
          name: 'remove-old',
          description:
              'Remove the old copy once the vault was moved (else asked at '
              'the terminal, or kept).',
        ),
      ],
      examples: const [
        'tsm vaults',
        'tsm vaults move team tsm:https://tsm.example.org/acme/main/team.kdbx',
        'tsm vaults move team github:acme/vaults/team.kdbx --token-env '
            'VAULT_TOKEN',
        'tsm vaults drop-copy file:/home/me/vaults/team.kdbx',
      ],
    ),
    _command(
      'remote',
      'Remote admin of this service by paired manager apps: remote enable '
          '--listen <address:port>, remote disable, remote pair (prints the '
          'address and a one-time code), remote list, remote revoke <device>.',
      options: const [
        OptionDefinition.option(
          name: 'listen',
          description:
              'With enable: the address and port to listen on (every '
              'interface only as written, e.g. 0.0.0.0:47740).',
          valueName: 'address:port',
        ),
        _json,
      ],
      examples: const [
        'tsm remote enable --listen 10.8.0.6:47740',
        'tsm remote pair',
        'tsm remote list',
        'tsm remote revoke mbp',
      ],
    ),
    _command(
      'server',
      'A server paired before server mode moved into it: server make '
          '<host> --vault NAME ... on a desktop that approves for it writes '
          'its key file; server switch on the server puts it into server '
          'mode, forgets the primary\'s keys and starts it again; server '
          'move-control <host> --to <locator> moves its control files off '
          'the primary\'s repository; server read-only <host> on|off '
          '[--relay tsm:<url> ...] makes it write to no repository and send '
          'its waiting requests and audit through the relays named; server '
          'token <host> [--token-env VAR] guides to and checks its own '
          'GitHub token (all ask for the master password); server '
          'acknowledge-risk on the server acknowledges the admin-breach '
          'warning for the vaults it serves now; server enclave-policy '
          '<group> [--kms-key ARN --region R --principal ARN] [--release '
          '<statement>] [--finish | --cancel-next] writes the group\'s '
          'expected Nitro enclave and the KMS key policy that releases only '
          'to it, with this machine\'s AWS identity, once you typed yes; '
          'server confidential <host> [--platform sev-snp|tdx] [--release '
          '<statement>] [--finish | --cancel-next] [--host-data HEX] '
          '[--escrow | --remove] [--release-server URL --release-client C '
          '--release-realm R | --release-server none] writes what its '
          'approvers expect of a server on a confidential VM and escrows its '
          'slot key, released to its attested launch measurement at each '
          'start, by an approver or the tsm server named.',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'control',
          description:
              'With make: the control location its key file, waiting '
              'requests and audit go to (github:<owner>/<repo>[/<path>] or '
              'file:<folder>); default beside the primary (L0).',
          valueName: 'locator',
        ),
        OptionDefinition.option(
          name: 'platform',
          description:
              'With confidential: sev-snp, tdx, azure-snp or azure-tdx, the '
              'confidential VM the server runs on.',
          valueName: 'platform',
        ),
        OptionDefinition.option(
          name: 'host-data',
          description:
              'With confidential: the host data its launcher sets (SEV-SNP '
              'host_data, TDX mrconfigid), hex; empty: not checked.',
          valueName: 'hex',
        ),
        OptionDefinition.option(
          name: 'minimum-tcb',
          description:
              'With confidential: the least SEV-SNP TCB its approvers accept, '
              'component=number pairs (bl, tee, snp, ucode, fmc), e.g. '
              'bl=4,snp=22; "" none.',
          valueName: 'pairs',
        ),
        OptionDefinition.option(
          name: 'accept-tcb-status',
          description:
              'With confidential: the TDX TCB statuses its approvers accept, '
              'e.g. UpToDate,SWHardeningNeeded; "" every status but Revoked.',
          valueName: 'statuses',
        ),
        OptionDefinition.option(
          name: 'require-collateral',
          description:
              'With confidential: yes refuses the release when AMD\'s or '
              'Intel\'s collateral cannot be had or does not hold; no '
              'releases anyway, naming what was not checked.',
          valueName: 'yes|no',
        ),
        OptionDefinition.flag(
          name: 'escrow',
          description:
              'With confidential: ask the server over its approval link for '
              'its slot key; it keeps it nowhere at rest from then on.',
        ),
        OptionDefinition.flag(
          name: 'remove',
          description:
              'With confidential: give the server its slot key back and end '
              'its confidential release.',
        ),
        OptionDefinition.option(
          name: 'release-server',
          description:
              'With confidential: the tsm server that releases the slot key '
              'too when no approver answers (https://...), the escrow kept '
              'there; none takes it off.',
          valueName: 'url',
        ),
        OptionDefinition.option(
          name: 'release-client',
          description:
              'With --release-server: the client on it this machine is an '
              'admin of.',
          valueName: 'client',
        ),
        OptionDefinition.option(
          name: 'release-realm',
          description:
              'With --release-server: the client\'s realm the escrow is kept '
              'in, whose audit records every release.',
          valueName: 'realm',
        ),
        OptionDefinition.option(
          name: 'release-identity',
          description:
              'With --release-server: the server\'s identity key (base64), '
              'in place of reading it.',
          valueName: 'B64',
        ),
        OptionDefinition.option(
          name: 'release-words',
          description:
              'With --release-server: the server\'s words, compared with '
              'those of the key read.',
          valueName: 'words',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              'With token: the environment variable that holds the '
              'server\'s new token (never an argument); without it, the '
              'guide to creating it.',
          valueName: 'VAR',
        ),
        OptionDefinition.flag(
          name: 'allow-write',
          description:
              'With token: take a token that can write for a read-only '
              'server (a warning in its status and tsm doctor).',
        ),
        OptionDefinition.multi(
          name: 'relay',
          description:
              'With read-only: a relay server (tsm:<url>) the server puts its '
              'waiting requests and audit into, for its approvers (repeatable; '
              'this device must keep its instance token; none given: the '
              'relays stay as they are).',
          valueName: 'relay',
        ),
        OptionDefinition.option(
          name: 'to',
          description:
              'With move-control: the new control location '
              '(github:<owner>/<repo>[/<path>] or file:<folder>).',
          valueName: 'locator',
        ),
        OptionDefinition.option(
          name: 'layout',
          description:
              'With make and move-control: per_server (L1, the default), '
              'per_type (L2), separate_control (L3) or all_servers (L4).',
          valueName: 'layout',
        ),
        OptionDefinition.multi(
          name: 'vault',
          description:
              'With make: a vault of the primary\'s list the server '
              'serves (repeatable).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'With switch: the service executable started again (default: '
              'as tsm start finds it).',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'kms-key',
          description:
              'With enclave-policy: the KMS key (ARN) the members\' sealed '
              'state is under.',
          valueName: 'arn',
        ),
        OptionDefinition.option(
          name: 'region',
          description: 'With enclave-policy: the KMS key\'s region.',
          valueName: 'region',
        ),
        OptionDefinition.option(
          name: 'principal',
          description:
              'With enclave-policy: the parent instance\'s role (ARN) the '
              'key policy releases to.',
          valueName: 'arn',
        ),
        OptionDefinition.option(
          name: 'release',
          description:
              'With enclave-policy: an enclave release statement (tsm '
              'release sign --enclave-pcrs) whose measurements become the '
              'next image (the current one when there is none); with '
              'confidential: a confidential VM\'s (--cvm-measurement).',
          valueName: 'file',
        ),
        OptionDefinition.flag(
          name: 'finish',
          description:
              'With enclave-policy or confidential: the next image is the '
              'current one, the old one no longer released.',
        ),
        OptionDefinition.flag(
          name: 'cancel-next',
          description:
              'With enclave-policy or confidential: the next image dropped.',
        ),
        OptionDefinition.option(
          name: 'kms-endpoint',
          description:
              'With enclave-policy: another KMS endpoint (default '
              'AWS_ENDPOINT_URL_KMS, else the region\'s).',
          valueName: 'url',
        ),
        OptionDefinition.flag(
          name: 'yes',
          description:
              'With enclave-policy: write the key policy without asking.',
        ),
        OptionDefinition.flag(
          name: 'dry-run',
          description:
              'With enclave-policy: show the key policy, write nothing.',
        ),
        OptionDefinition.flag(
          name: 'accept-admin-risk',
          description:
              'Acknowledge the admin-breach warning a server setup shows '
              '(anyone with root or administrator rights on the server reads '
              'every secret of the vaults it serves) without being asked; '
              'without it the warning asks for yes at a terminal, and a '
              'script stops.',
        ),
      ],
      examples: const [
        'tsm server make bigbeast --vault fleet --control '
            'github:al-the-bear/tsm-bigbeast',
        'tsm server switch',
        'tsm server switch --accept-admin-risk',
        'tsm server acknowledge-risk',
        'tsm server move-control bigbeast --to '
            'github:al-the-bear/tsm-bigbeast --layout per_server',
        'tsm server read-only bigbeast on --relay '
            'tsm:https://tsmrelay.tomspecs.dev',
        'tsm server token bigbeast',
        'tsm server token bigbeast --token-env TSM_SERVER_TOKEN',
        'tsm server enclave-policy web-api --kms-key '
            'arn:aws:kms:eu-central-1:111122223333:key/tsm-enclave --region '
            'eu-central-1 --principal '
            'arn:aws:iam::111122223333:role/tsm-enclave-parent --release '
            'enclave-0.125.0.json',
        'tsm server enclave-policy web-api --finish',
      ],
    ),
    _command(
      'enclave',
      'A Nitro enclave\'s parent instance (security.md, Measured key '
          'release): enclave parent <config.json> starts the service '
          'executable\'s parent mode (the client endpoint, the enclave\'s '
          'channel, its sealed state and credentials, as the file names '
          'them) and waits until it is ready; the enclave itself is started '
          'with nitro-cli run-enclave. tsm status then shows the enclave\'s '
          'status through the parent.',
      options: const [
        OptionDefinition.flag(
          name: 'foreground',
          description:
              'Run the parent attached until it ends (a systemd unit), its '
              'log on standard error.',
        ),
        OptionDefinition.option(
          name: 'log',
          description:
              'Started in the background: its log file (default '
              'enclave-parent.log in the runtime directory).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'service',
          description: 'The service executable (default: the one tsm finds).',
          valueName: 'exe',
        ),
      ],
      examples: const [
        'tsm enclave parent /etc/tsm/enclave-parent.json',
        'tsm enclave parent /etc/tsm/enclave-parent.json --foreground',
      ],
    ),
    _command(
      'doctor',
      'Check this machine\'s setup and say what to fix: on a desktop, the '
          'servers it approves for (a server whose control files are still '
          'beside the primary vault, a control location shared with a '
          'server that may write there); on a server, the warnings of its '
          'own status; on a Nitro instance, an instance with enclaves '
          'enabled that runs no enclave and an enclave whose image the '
          'group\'s key file does not expect. With --state: where the state '
          'directory lies (a '
          'container\'s own layer or memory is a finding). Exit 0 when '
          'nothing is found, 1 otherwise.',
      options: const [
        _json,
        OptionDefinition.flag(
          name: 'state',
          description:
              'Check the state directory (TSM_STATE_DIR, TSM_DATA_DIR) '
              'instead: on an overlay, aufs, tmpfs or ramfs, or the root of '
              'a container, it is lost with the instance (Linux).',
        ),
        OptionDefinition.flag(
          name: 'ephemeral',
          description:
              'With --state: a state that goes with the instance is meant '
              '(sealed state, or members as cattle).',
        ),
        OptionDefinition.flag(
          name: 'update',
          description:
              'Say what an update of this machine would stop at: an ad-hoc '
              'signed service on macOS (a keychain prompt, which nobody '
              'answers on a headless Mac), a sealed credential bound to PCR '
              'values, a state newer than the release named with --to '
              'reads.',
        ),
        OptionDefinition.option(
          name: 'to',
          description:
              'With --update: the service executable of the release about to '
              'be installed, whose state versions are compared.',
          valueName: 'service',
        ),
        OptionDefinition.multi(
          name: 'credential',
          description:
              'A sealed systemd credential to check (what it is bound to); '
              'default every *.cred in /etc/tsm (Linux).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'image',
          description:
              'Check a folder or a container image instead: no set-up data '
              'directory, key file, tsm server key, enrollment token or '
              'bundle, age secret key or GitHub token may be in it (run by '
              'the deployment kits\' build steps).',
          valueName: 'folder|image',
        ),
      ],
      examples: const [
        'tsm doctor',
        'tsm doctor --json',
        'tsm doctor --image ./rootfs',
        'tsm doctor --image ghcr.io/example/web-api:1.4.0',
        'tsm doctor --state',
        'tsm doctor --update',
        'tsm doctor --update --to ./tom-secrets-manager-0.100.0/tsm/bin/tom_secrets_service',
        'tsm doctor --credential /etc/tsm/tsm-master.cred',
      ],
    ),
    _command(
      'state',
      'State that survives a new image (protocol.md 6.31), on a server '
          'group member whose group allows sealed state: state seal --to '
          '<aws:|gcp:|azure:key> --store <file:|s3://|ssm:|k8s-secret:> '
          '[--kms-endpoint URL] seals the data directory under the cloud '
          'KMS key now and again after each change; state seal --remove '
          'stops it; state status shows where and when. A replacement '
          'restores it with tsm start --state-from. State versions: state '
          'versions shows the versions the service reads and this '
          'machine\'s; state rollback (the service stopped) puts back the '
          'state from before the last migration, so the version before the '
          'update reads it again.',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'to',
          description: 'seal: the KMS key (as a bundle names it).',
          valueName: 'key',
        ),
        OptionDefinition.option(
          name: 'store',
          description: 'seal: where the sealed state is kept.',
          valueName: 'store',
        ),
        OptionDefinition.option(
          name: 'kms-endpoint',
          description: 'seal: another KMS endpoint.',
          valueName: 'url',
        ),
        OptionDefinition.flag(
          name: 'remove',
          description: 'seal: stop sealing (the sealed copy is left).',
        ),
      ],
      examples: const [
        'tsm state seal --to aws:arn:aws:kms:eu-central-1:111122223333:key/tsm-state --store s3://acme-tsm-state/web-api/web-api-7f3k.tsmstate',
        'tsm state status',
        'tsm state versions',
        'tsm state rollback',
      ],
    ),
    _command(
      'release',
      'Release keys and release statements (protocol.md 6.31): a pinned '
          'grant carried to a program\'s new build without a prompt. In the '
          'pipeline: release keygen --out <file> [--public <file>]; release '
          'sign --key <file> | --key-ref <reference> --file <build> '
          '--version V [--program <path as '
          'deployed>] [--previous <state> | --previous-file <old build>] '
          '[--platform <os-arch>] [--with-folder] [--id ID] [--group G] '
          '[--out <file>]. On an approver: release keys add <group> --public '
          '<file> --program PATTERN ... [--expires 365d]; release keys '
          'remove <group> --key-id ID; release keys list <group>; release '
          'publish <group> <statement file>; --host H in place of <group>: '
          'a host outside a group (its key file, or the primary); '
          '--all-hosts: every host whose keys live in the primary (a tool '
          'the workspace builds). An image: '
          'release sign --digest sha256:<hex> ... --program <repository>. '
          'An enclave image: release sign --enclave-pcrs <enclave.pcrs.json> '
          '[--previous-pcrs <file>] (platform nitro). A confidential VM '
          'image: release sign --cvm-measurement <state> '
          '[--previous-measurement <state>] (platform sev-snp or tdx). '
          'Changes on an approver ask for '
          'the master password. The key is made and the statement signed by '
          'the service executable beside tsm.',
      options: const [
        _json,
        OptionDefinition.option(
          name: 'out',
          description:
              'keygen: the release key\'s file (never overwritten); sign: '
              'the statement\'s file (default: printed).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'public',
          description:
              'keygen: also write the public half there; keys add: the '
              'public half to register.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'key',
          description: 'sign: the release key\'s file (from keygen).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'key-ref',
          description:
              'sign: the release key kept in a vault entry (made by tsm '
              'generate --kind release-key), read under this tsm\'s grant '
              'and never written to a file.',
          valueName: 'reference',
        ),
        OptionDefinition.flag(
          name: 'all-hosts',
          description:
              'keys and publish: every host whose release keys live in the '
              'primary (host *, statements in releases/_all/).',
        ),
        OptionDefinition.option(
          name: 'file',
          description: 'sign: the build of the program to sign for.',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'version',
          description: 'sign: the version, as the pipeline names it.',
          valueName: 'version',
        ),
        OptionDefinition.multi(
          name: 'program',
          description:
              'sign: the program\'s path where it is deployed (default the '
              'build\'s); keys add: a path pattern the key may speak for '
              '(* within a segment, ** across; repeatable).',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'previous',
          description:
              'sign: the pinned state of the version it follows (default: '
              'any).',
          valueName: 'state',
        ),
        OptionDefinition.option(
          name: 'previous-file',
          description: 'sign: the build of the version it follows.',
          valueName: 'path',
        ),
        OptionDefinition.option(
          name: 'enclave-pcrs',
          description:
              'sign: an enclave image\'s measurements (enclave.pcrs.json of '
              'the release, or nitro-cli\'s answer): an enclave release, '
              'platform nitro, program tom-secrets-enclave unless --program.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'previous-pcrs',
          description:
              'sign: the measurements of the enclave image it follows.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'cvm-measurement',
          description:
              'sign: a confidential VM image\'s launch measurement '
              '(measurement:<hex> for SEV-SNP, mrtd:<hex> rtmr0:<hex> ... for '
              'TDX): its release, platform sev-snp or tdx, program '
              'tom-secrets-cvm unless --program, --version the service '
              'version it runs.',
          valueName: 'state',
        ),
        OptionDefinition.option(
          name: 'previous-measurement',
          description:
              'sign: the launch measurement of the image it follows.',
          valueName: 'state',
        ),
        OptionDefinition.option(
          name: 'platform',
          description:
              'sign: <os>-<arch> (default this machine\'s); with '
              '--cvm-measurement: sev-snp, tdx, azure-snp or azure-tdx (a '
              'state of PCRs needs an Azure one).',
          valueName: 'platform',
        ),
        OptionDefinition.flag(
          name: 'with-folder',
          description:
              'sign: the build\'s folder too, for a program installed where '
              'its user can write beside it.',
        ),
        OptionDefinition.option(
          name: 'id',
          description:
              'sign: the statement\'s id (default <name>-<version>-'
              '<platform>).',
          valueName: 'id',
        ),
        OptionDefinition.option(
          name: 'group',
          description: 'sign: the group it is meant for (informative).',
          valueName: 'group',
        ),
        OptionDefinition.option(
          name: 'key-id',
          description: 'keys remove: the release key\'s id.',
          valueName: 'id',
        ),
        OptionDefinition.option(
          name: 'host',
          description:
              'keys and publish: a host outside a group in place of <group> '
              '(a server\'s key file, else the primary); sign: names it in '
              'the statement\'s scope.',
          valueName: 'host',
        ),
        OptionDefinition.multi(
          name: 'digest',
          description:
              'sign: an image release\'s digest (sha256:<hex>; the first is '
              'its hash, the others its further digests) instead of --file.',
          valueName: 'digest',
        ),
        OptionDefinition.option(
          name: 'expires',
          description: 'keys add: how long the key counts (30d, 365d).',
          valueName: 'ttl',
        ),
      ],
      examples: const [
        'tsm release keygen --out release-key.json --public release-key.pub.json',
        'tsm release sign --key release-key.json --file build/server --program /opt/web-api/bin/server --version 2.0.0 --previous-file /opt/web-api/bin/server --out server-2.0.0.release.json',
        'tsm release keys add web-api --public release-key.pub.json --program \'/opt/web-api/**\'',
        'tsm release publish web-api server-2.0.0.release.json',
        "tsm generate team/Release/Workspace --kind release-key --purpose 'sign the workspace tools' --public-out release-key.pub.json",
        "tsm release keys add --all-hosts --public release-key.pub.json --program '**/tom_binaries/tom/*/deploykit/deploykit'",
        "tsm release sign --key-ref team/Release/Workspace --file build/deploykit --program '**/tom_binaries/tom/*/deploykit/deploykit' --version 1.0.1 --out deploykit-1.0.1.json",
        'tsm release publish --all-hosts deploykit-1.0.1.json',
      ],
    ),
    _command(
      'groups',
      'Server groups, on an approver (protocol.md 6.28): groups list; groups '
          'create <group> --vault NAME ... [--control <locator>] [--layout '
          'L] [--relay tsm:<url> ...] [--writable]; groups vaults <group> '
          '--vault NAME ...; groups members <group>; groups remove <group> '
          '<device>; groups token <group> [--ttl 1h] (E3); groups bundle '
          '<group> [--out <file>] [--read-token-env VAR]; groups requests '
          '[<group>]; groups answer <group> <id> approve|refuse; groups '
          'admit <request file> (E2); groups member-token <group> <device> '
          '[--token-env VAR] [--allow-write] [--clear] (its own token); '
          'groups move <group> --control <locator> [--layout L] (its key '
          'file moved, the members following); groups policy <group> '
          '[--rule <platform>:<name>=<value>,... --max N] [--expires 30d] '
          '[--confirm | --no-confirm] [--autoscaling] [--sealed-state] '
          '[--stale-after 24h] '
          '[--tokens approve|auto] [--agent KEYID ...] [--aws-certificate '
          'FILE ...] [--jwks FILE] [--remove] (E4: machines join by their '
          'platform identity); groups pins <group>; groups pin <group> '
          '<grant> <state> | --remove (the pin its members compare a group '
          'grant\'s program with); groups profile <group> production|'
          'dev-server|dev-workstation (the security profile its members '
          'take). Changes ask for the master password.',
      options: const [
        _json,
        OptionDefinition.multi(
          name: 'vault',
          description: 'A vault of the primary\'s list (repeatable).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'control',
          description:
              'With create and move: the control location its key file '
              'goes to (github:<owner>/<repo>[/<path>] or file:<folder>).',
          valueName: 'locator',
        ),
        OptionDefinition.option(
          name: 'layout',
          description:
              'With create and move: per_type (L2, the usual) or another.',
          valueName: 'layout',
        ),
        OptionDefinition.multi(
          name: 'relay',
          description:
              'With create: a relay server (tsm:<url>) its members and '
              'enrolling machines send through (this device keeps its '
              'instance token).',
          valueName: 'relay',
        ),
        OptionDefinition.flag(
          name: 'writable',
          description:
              'With create: members may write (default read-only); a machine '
              'may then also write its request into the control location.',
        ),
        OptionDefinition.option(
          name: 'store-server',
          description:
              'With create: a tsm server machines may post their requests '
              'to (https://<host>[:<port>]); this device must be an admin of '
              'the client.',
          valueName: 'address',
        ),
        OptionDefinition.option(
          name: 'store-client',
          description: 'With --store-server: the client.',
          valueName: 'client',
        ),
        OptionDefinition.option(
          name: 'store-realm',
          description: 'With --store-server: the realm.',
          valueName: 'realm',
        ),
        OptionDefinition.option(
          name: 'store-identity',
          description:
              'With --store-server: its identity key in base64 (default: '
              'read from it and its words compared).',
          valueName: 'key',
        ),
        OptionDefinition.option(
          name: 'store-words',
          description:
              'With --store-server: its words as its owner gave them, '
              'compared before anything is sent.',
          valueName: 'words',
        ),
        OptionDefinition.option(
          name: 'ttl',
          description:
              'With token: its life, 90 (minutes), 30m, 1h, 1d '
              '(at most a day; default 1h).',
          valueName: 'time',
        ),
        OptionDefinition.option(
          name: 'uses',
          description: 'With token: 1 (a token enrolls one machine).',
          valueName: 'n',
        ),
        OptionDefinition.option(
          name: 'out',
          description: 'With bundle: the file to write (0600).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'read-token-env',
          description:
              'With bundle: the environment variable holding a read-only '
              'GitHub token for the control location, put into the bundle.',
          valueName: 'VAR',
        ),
        OptionDefinition.option(
          name: 'token-env',
          description:
              'With member-token: the environment variable holding the '
              'member\'s own fine-grained token (never the token on the '
              'command line); without it, what the token must be.',
          valueName: 'VAR',
        ),
        OptionDefinition.flag(
          name: 'allow-write',
          description:
              'With member-token: take a token that can write for a '
              'read-only group.',
        ),
        OptionDefinition.flag(
          name: 'clear',
          description:
              'With member-token: the member reads with the vaults\' tokens '
              'again.',
        ),
        OptionDefinition.multi(
          name: 'rule',
          description:
              'With policy: a rule, <platform>:<name>=<value>,... (aws: '
              'account, role, arn, region, instanceId, proof, stsRegion; gcp: '
              'project, serviceAccount, instance, zone; azure: tenant, '
              'principal, subscription, resourceGroup, resourceId; '
              'kubernetes: issuer, namespace, serviceAccount). Repeatable.',
          valueName: 'rule',
        ),
        OptionDefinition.option(
          name: 'max',
          description: 'With policy: the most members the group may have.',
          valueName: 'n',
        ),
        OptionDefinition.option(
          name: 'expires',
          description:
              'With policy: when it ends, <n>h, <n>d or <n>w from now.',
          valueName: 'time',
        ),
        OptionDefinition.flag(
          name: 'confirm',
          description:
              'With policy: a person confirms each enrollment (the default '
              'unless every rule is Kubernetes or --autoscaling).',
        ),
        OptionDefinition.flag(
          name: 'no-confirm',
          description:
              'With policy: the enrollment agents admit without a person.',
        ),
        OptionDefinition.flag(
          name: 'autoscaling',
          description:
              'With policy: the group scales by itself (no person confirms by '
              'default).',
        ),
        OptionDefinition.flag(
          name: 'sealed-state',
          description:
              'With policy: the group\'s members may seal their state under '
              'a cloud KMS key (protocol.md 6.31).',
        ),
        OptionDefinition.option(
          name: 'stale-after',
          description:
              'With policy: a member it admitted and unseen this long is '
              'removed (default 24h, at least 1h).',
          valueName: 'time',
        ),
        OptionDefinition.option(
          name: 'tokens',
          description:
              'With policy: approve (a token\'s request waits for a person, '
              'the default) or auto.',
          valueName: 'approve|auto',
        ),
        OptionDefinition.multi(
          name: 'agent',
          description:
              'With policy: an approver key id that admits under it (default: '
              'this device\'s).',
          valueName: 'keyId',
        ),
        OptionDefinition.multi(
          name: 'aws-certificate',
          description:
              'With policy: a PEM file of AWS\'s certificate for instance '
              'identity documents (aws-iid), added to the aws rules.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'jwks',
          description:
              'With policy: the cluster\'s key set (JSON file) for an issuer '
              'that cannot be reached, added to the kubernetes rules.',
          valueName: 'file',
        ),
        OptionDefinition.flag(
          name: 'remove',
          description:
              'With policy: remove the group\'s policy; with pin: the pin.',
        ),
      ],
      examples: const [
        'tsm groups create web-api --vault api --control '
            'github:example-org/tsm-web-api --layout per_type --relay '
            'tsm:https://relay.example',
        'tsm groups token web-api --ttl 1h',
        'tsm groups bundle web-api --out web-api.tsm-bundle',
        'tsm groups admit web-api-7.tsm-enroll',
        'tsm groups remove web-api web-api-7',
        'tsm groups member-token web-api web-api-7 --token-env MEMBER_TOKEN',
        'tsm groups move web-api --control github:example-org/tsm-web-api-2',
        'tsm groups policy web-api --rule kubernetes:issuer=https://oidc.eks.'
            'eu-central-1.amazonaws.com/id/EXAMPLE,namespace=web,'
            'serviceAccount=web-api --max 20',
      ],
    ),
    _command(
      'enroll',
      'Join a server group from a machine reachable only by SSH (E2): '
          'enroll --request --bundle <file> [--out <file>] sets this machine '
          'up and writes its request for an approver (tsm groups admit); '
          'enroll --import <file> takes the group\'s key file carried back. '
          'With a token (E3) tsm start does it by itself (TSM_ENROLL_TOKEN, '
          'TSM_ENROLL_TOKEN_FILE, TSM_ENROLL_BUNDLE_FILE).',
      options: const [
        OptionDefinition.flag(
          name: 'request',
          description: 'Set this machine up and write its request.',
        ),
        OptionDefinition.option(
          name: 'group',
          description: 'The group (checked against the bundle).',
          valueName: 'group',
        ),
        OptionDefinition.option(
          name: 'bundle',
          description:
              'The group\'s bundle (tsm groups bundle); default '
              'TSM_ENROLL_BUNDLE_FILE.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'device',
          description: 'This machine\'s name (default <group>-<host name>).',
          valueName: 'name',
        ),
        OptionDefinition.option(
          name: 'out',
          description: 'Write the request here (default standard output).',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'import',
          description: 'The group\'s key file carried back.',
          valueName: 'file',
        ),
        OptionDefinition.option(
          name: 'service',
          description:
              'The service executable (default: TSM_SERVICE, else '
              'tom_secrets_service beside tsm).',
          valueName: 'path',
        ),
      ],
      examples: const [
        'tsm enroll --request --group web-api --bundle web-api.tsm-bundle '
            '> web-api-7.tsm-enroll',
        'tsm enroll --import web-api.tsmx',
      ],
    ),
    _command(
      'resolve',
      'Answer a store that waits for you: rolled back (an older file put '
          'back) or rewritten (its branch rewritten without a compaction). '
          'resolve <store> --keep keeps this machine\'s copy (written back, '
          'merged over a rewritten branch); --take-remote takes the file '
          'found. Asks for the master password.',
      options: const [
        OptionDefinition.flag(
          name: 'keep',
          description: 'Keep this machine\'s copy.',
        ),
        OptionDefinition.flag(
          name: 'take-remote',
          description: 'Take the file found (the older or rewritten one).',
        ),
      ],
      examples: const [
        'tsm resolve team --keep',
        'tsm resolve team --take-remote',
      ],
    ),
    _command(
      'compact',
      'Cut the history of a vault repository now: compact <owner/name>.',
    ),
    _command(
      'login',
      'Sign in with GitHub: prints a code to enter on github.com (on any '
          'device); the service then keeps and renews the GitHub App\'s '
          'tokens for the vault repositories.',
      options: const [
        OptionDefinition.option(
          name: 'client-id',
          description:
              'The GitHub App\'s client id, while the primary vault (which '
              'names it) cannot be read yet.',
          valueName: 'id',
        ),
      ],
      examples: const ['tsm login'],
    ),
    _command(
      'logout',
      'Sign out of the GitHub App on this machine: its pasted tokens are used '
          'again.',
    ),
  ],
);

typedef _Command = Future<int> Function(TsmContext c, TsmArgs a);

const Map<String, _Command> _commands = {
  'get': tsmGet,
  'generate': tsmGenerate,
  'request': tsmRequest,
  'fingerprint': tsmFingerprint,
  'config': tsmConfig,
  'run': tsmRun,
  'env': tsmEnv,
  'ref': tsmRef,
  'start': tsmStart,
  'pair': tsmPair,
  'invite': tsmInvite,
  'unlock': tsmUnlock,
  'lock': tsmLock,
  'stop': tsmStop,
  'reload': tsmReload,
  'status': tsmStatus,
  'trust': tsmTrust,
  'install': tsmInstall,
  'uninstall': tsmUninstall,
  'keys': tsmKeys,
  'approvals': tsmApprovals,
  'alerts': tsmAlerts,
  'approve': tsmApprove,
  'approve-code': tsmApproveCode,
  'grants': tsmGrants,
  'devices': tsmDevices,
  'allow': tsmAllow,
  'sync': tsmSync,
  'bundle': tsmBundle,
  'audit': tsmAudit,
  'settings': tsmSettings,
  'vaults': tsmVaults,
  'realms': tsmRealms,
  'tenant-keys': tsmTenantKeys,
  'remote': tsmRemote,
  'server': tsmServer,
  'enclave': tsmEnclave,
  'doctor': tsmDoctor,
  'groups': tsmGroups,
  'release': tsmRelease,
  'state': tsmState,
  'enroll': tsmEnroll,
  'resolve': tsmResolve,
  'compact': tsmCompact,
  'login': tsmLogin,
  'logout': tsmLogout,
  'integrations': tsmIntegrations,
  'aws-credentials': tsmAwsCredentials,
  'kube-credential': tsmKubeCredential,
};

/// Runs tsm with [arguments] over [io]; answers the exit code.
Future<int> tsmMain(List<String> arguments, TsmIo io) async {
  final context = TsmContext(io);
  final runner = ToolRunner(
    tool: tsmTool,
    output: io.messages,
    executors: {
      for (final MapEntry(key: name, value: command) in _commands.entries)
        name: CallbackExecutor(
          onExecute: (_, _) async =>
              const ItemResult.success(path: '.', name: 'tsm'),
          onExecuteWithoutTraversal: (args) async {
            context.passwordFromStdin =
                args.extraOptions['password-stdin'] == true;
            final realm =
                args.extraOptions['realm'] as String? ??
                io.environment['TSM_REALM'];
            context.realm = realm == null || realm.isEmpty ? null : realm;
            final options = <String, Object?>{
              ...args.extraOptions,
              ...?args.commandArgs[name]?.options,
            };
            try {
              context.processExitCode ??= await command(
                context,
                TsmArgs(
                  positional: args.positionalArgs,
                  options: options,
                  passthrough: args.passthroughArgs,
                ),
              );
            } on TsmFailure catch (e) {
              io.err.writeln('tsm: ${e.message}');
              context.processExitCode = e.code;
            } on TomSecretsClientException catch (e) {
              context.processExitCode = context.clientError(e);
            } on TomSecretsAdminException catch (e) {
              context.processExitCode = context.adminError(e);
            }
            // The code is the command's (a run's may exceed what a tool
            // result carries); the runner adds no summary of its own.
            return const ToolResult.success();
          },
        ),
    },
  );
  // Why: `--list` is one of the command-line base's own flags (it lists
  // projects and runs no command); for `tsm trust` it lists the pins.
  final trust = arguments.indexOf('trust');
  if (trust >= 0) {
    arguments = [
      for (final (i, a) in arguments.indexed)
        i > trust && a == '--list' ? '--list-pins' : a,
    ];
  }
  final ToolResult result;
  try {
    result = await runner.run(arguments);
  } finally {
    await context.close();
  }
  return context.processExitCode ?? (result.success ? 0 : TsmExit.usage);
}
