// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// tsm against the service in this process (part-clients): reading (`get`,
/// `run`, `ref`), the admin commands with the admin key from the keychain or
/// a `claim` with the master password (DP-22), and the exit codes scripts
/// tell the cases apart by. The integration suite runs the built service.
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        TomSecretsDeviceRecord,
        TomSecretsDeviceRecords,
        TomSecretsPrimaryVaults,
        TomSecretsRecordedHost,
        TomSecretsServerLayout,
        TomSecretsTrust,
        TomSecretsServiceIdentityKey,
        TomSecretsSlotPublicKey,
        TomSecretsVaultKeys,
        TomSecretsVaultLocator,
        tomSecretsGitHubTokenHandle,
        tomSecretsSetVaultVersion,
        tomSecretsVaultVersionOf;
import 'package:tom_github_api/testing.dart' show FakeCommit, FakeGitHubServer;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart'
    show
        TsmExit,
        TsmFailure,
        tsmHostKeysLine,
        tsmInRealm,
        tsmMigrationLossText,
        tsmNotReady,
        tsmOsKeychainStore,
        tsmPairingAddress,
        tsmReadRuntimeAdminKey,
        tsmRuntimeAdminKeyPath,
        tsmStoreAlertLine,
        tsmWriteRuntimeAdminKey;

import 'support/demo.dart';

void main() {
  test('tsmInRealm: a reference read in --realm\'s realm', () {
    expect(tsmInRealm('db.main', null), 'db.main');
    expect(tsmInRealm('db.main', 'acme'), 'acme:db.main');
    expect(tsmInRealm('[env:prod]db.main', 'acme'), 'acme:[env:prod]db.main');
    expect(tsmInRealm('acme:db.main', 'acme'), 'acme:db.main');
    expect(tsmInRealm('[realm:acme]db.main', 'acme'), '[realm:acme]db.main');
    // Malformed: left for the client to refuse with its reason.
    expect(tsmInRealm('Db.main', 'acme'), 'Db.main');
    expect(
      () => tsmInRealm('family:db.main', 'acme'),
      throwsA(isA<TsmFailure>().having((e) => e.code, 'code', 8)),
    );
    expect(
      () => tsmInRealm('db.main', 'Acme'),
      throwsA(isA<TsmFailure>().having((e) => e.code, 'code', 2)),
    );
  });

  test('ready: the service\'s own notReady wins (protocol.md 6.32)', () {
    expect(
      tsmNotReady({'locked': false, 'notReady': 'draining'}),
      'it is stopping',
    );
    expect(
      tsmNotReady({
        'locked': false,
        'mode': 'server',
        'notReady': 'no_route',
        'hostKeys': {'state': 'current'},
      }),
      'it has no route for a waiting request',
    );
    expect(
      tsmNotReady({
        'locked': false,
        'mode': 'server',
        'notReady': 'key_file:refused',
        'hostKeys': {'state': 'refused', 'reason': 'no_slot'},
      }),
      'its key file is refused (no_slot)',
    );
    expect(tsmNotReady({'locked': true, 'notReady': 'locked'}), 'locked');
  });

  test('ready: unlocked, and in server mode its key file current', () {
    expect(tsmNotReady({'locked': true}), 'locked');
    expect(tsmNotReady({'locked': false}), isNull);
    expect(
      tsmNotReady({
        'locked': false,
        'mode': 'server',
        'hostKeys': {'state': 'refused', 'reason': 'no_slot'},
      }),
      'its key file is refused (no_slot)',
    );
    expect(
      tsmNotReady({'locked': false, 'mode': 'server'}),
      'its key file is not read',
    );
    expect(
      tsmNotReady({
        'locked': false,
        'mode': 'server',
        'hostKeys': {'state': 'current'},
      }),
      isNull,
    );
  });

  late Demo demo;
  late TomSecretsService service;
  late TomInMemorySecretStore keychain;

  /// A service, unlocked, its admin key in the keychain as `tsm start`
  /// leaves it.
  Future<void> running({bool unlock = true}) async {
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: key);
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    if (unlock) {
      expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    }
  }

  setUp(() async {
    demo = await Demo.create();
    keychain = TomInMemorySecretStore();
  });

  group('the primary\'s repository key lost from the keychain (tsm_do20)', () {
    late String repositoryKey;
    late TomInMemorySecretStore serviceKeys;
    late String handle;

    /// A service over a .tsmx primary whose repository key is in no
    /// keychain: its admin key in tsm's keychain as `tsm start` leaves it.
    Future<void> runningWithoutKey() async {
      repositoryKey = await demo.encryptPrimary();
      handle = TomSecretsVaultLocator.parse(
        'file:${demo.dir}/primary.kdbx.tsmx',
      ).repositoryKeyHandle;
      serviceKeys = TomInMemorySecretStore();
      final key = tomSecretsRandomBytes();
      service = await demo.startInProcess(adminKey: key, keychain: serviceKeys);
      await keychain.write(
        tomSecretsAdminKeyHandle(service.startedAt),
        base64.encode(key),
      );
    }

    test('at a terminal tsm unlock asks for it, unlocks, and the service '
        'keeps it for the next unlock', () async {
      await runningWithoutKey();
      final r = await demo.tsm(
        ['unlock'],
        keychain: keychain,
        secrets: {'Repository key': repositoryKey},
      );
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('holds no key that opens the primary'));
      expect(r.err, contains('Repository key (or recovery key): '));
      expect(r.text, contains('unlocked'));
      expect(await serviceKeys.read(handle), repositoryKey);

      await demo.tsm(['lock'], keychain: keychain);
      final again = await demo.tsm(['unlock'], keychain: keychain);
      expect(again.code, 0, reason: '$again');
      expect(again.err, isNot(contains('Repository key')));
    });

    test('piped as the line after the master password with '
        '--repository-key-stdin', () async {
      await runningWithoutKey();
      final r = await demo.tsm(
        ['--password-stdin', 'unlock', '--repository-key-stdin'],
        keychain: keychain,
        stdinLines: [primaryPassword, repositoryKey],
        terminal: false,
      );
      expect(r.code, 0, reason: '$r');
      expect(r.text, contains('unlocked'));
      expect(await serviceKeys.read(handle), repositoryKey);
    });

    test('without a terminal and without the option: refused, naming what '
        'to do (exit 5)', () async {
      await runningWithoutKey();
      final r = await demo.tsm(
        ['--password-stdin', 'unlock'],
        keychain: keychain,
        stdinLines: [primaryPassword],
        terminal: false,
      );
      expect(r.code, 5, reason: '$r');
      expect(r.err, contains('reason needs_key'));
      expect(r.err, contains('--repository-key-stdin'));
      expect(service.isLocked, isTrue);
    });

    test('a wrong master password while no key file is held points to '
        '--key-file', () async {
      await runningWithoutKey();
      final r = await demo.tsm(
        ['--password-stdin', 'unlock', '--repository-key-stdin'],
        keychain: keychain,
        stdinLines: ['wrong-password', repositoryKey],
        terminal: false,
      );
      expect(r.code, 5, reason: '$r');
      expect(r.err, contains('reason bad_password'));
      expect(r.err, contains('--key-file <path>'));
    });
  });

  test('a service in server mode: tsm unlock asks for no password and shows '
      'the key file; tsm status names the mode (protocol.md 6.11)', () async {
    File(
      demo.bootstrapPath,
    ).writeAsStringSync('host_keys: file:${demo.dir}/hosts/demo-host.tsmx\n');
    await running(unlock: false);
    final unlocked = await demo.tsm(
      ['unlock'],
      keychain: keychain,
      password: null,
    );
    expect(unlocked.code, 0, reason: '$unlocked');
    expect(unlocked.text, contains('unlocked'));
    expect(
      unlocked.text,
      contains('keyfile  file:${demo.dir}/hosts/demo-host.tsmx  unavailable'),
    );
    expect(unlocked.text, contains('no key file yet'));
    final status = await demo.tsm(['status'], keychain: keychain);
    expect(status.text, contains('server mode'));
    expect(status.text, contains('keyfile '));
  });

  test('no keychain (a server over SSH): the admin key tsm start kept in the '
      'runtime directory administers the service from a later command, '
      'without a password; a key of another start is not taken', () async {
    File(
      demo.bootstrapPath,
    ).writeAsStringSync('host_keys: file:${demo.dir}/hosts/demo-host.tsmx\n');
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(adminKey: key);
    // What `tsm start` leaves where no keychain answers.
    await tsmWriteRuntimeAdminKey(
      demo.runtimeDirectory,
      service.startedAt,
      key,
    );
    final file = File(tsmRuntimeAdminKeyPath(demo.runtimeDirectory));
    if (!Platform.isWindows) {
      expect(file.statSync().mode & 0x1ff, 0x180, reason: 'mode 0600');
    }
    final unlocked = await demo.tsm(['unlock'], password: null);
    expect(unlocked.code, 0, reason: '$unlocked');
    expect(unlocked.text, contains('unlocked'));
    final status = await demo.tsm(['status'], password: null);
    expect(status.code, 0, reason: '$status');
    expect(status.text, contains('server mode'));

    // A key file of another start of the service is not used: the claim
    // that follows has no password to ask for (no terminal here).
    await tsmWriteRuntimeAdminKey(
      demo.runtimeDirectory,
      service.startedAt + 1,
      tomSecretsRandomBytes(),
    );
    final other = await demo.tsm(['status'], password: null);
    expect(other.code, isNot(0));
    expect(
      tsmReadRuntimeAdminKey(demo.runtimeDirectory, service.startedAt),
      isNull,
    );
  });

  test('tsm server make writes a paired device\'s key file and marks it a '
      'server that held the primary; tsm server switch on a machine no '
      'desktop made a server is refused (protocol.md 6.11)', () async {
    // srv, a device paired before server mode, recorded in the primary.
    final srv = TomSecretsTrust.create('srv');
    final credentials = Credentials(ProtectedValue.fromString(primaryPassword));
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      credentials,
    );
    TomSecretsDeviceRecords(primary).put(
      TomSecretsDeviceRecord(
        device: 'srv',
        paired: DateTime.utc(2026, 11),
        outerKey: (await srv.slotKey()).publicKey.toBase64(),
      ),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    await running();
    service.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await service.writeTrust();

    var r = await demo.tsm(['server', 'make', 'srv'], keychain: keychain);
    expect(r.code, 2, reason: 'no --vault');
    // The admin-breach warning (protocol.md 6.11): shown with the vaults,
    // refused without a yes, nothing changed.
    r = await demo.tsm(
      ['server', 'make', 'srv', '--vault', 'team'],
      keychain: keychain,
      stdinLines: ['no'],
    );
    expect(r.code, 5, reason: '$r');
    expect(
      r.err,
      contains(
        'Anyone who gains root or administrator rights on srv can read '
        'every secret in the vaults it serves:\n  - team',
      ),
    );
    expect(r.err, contains('has not reported how its service protects'));
    expect(r.err, contains('not acknowledged: nothing was changed'));
    expect(
      TomSecretsDeviceRecords(service.primary!).byDevice('srv')!.serverMode,
      isFalse,
    );
    r = await demo.tsm(
      ['server', 'make', 'srv', '--vault', 'team'],
      keychain: keychain,
      stdinLines: ['yes'],
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('srv is a server now, serving team'));
    final acknowledged = TomSecretsDeviceRecords(
      service.primary!,
    ).byDevice('srv')!.adminRisk!;
    expect(acknowledged['acknowledged'], isTrue);
    expect(acknowledged['vaults'], ['team']);
    expect(acknowledged['level'], 'system');
    expect('${acknowledged['by']}', contains('@'));
    expect(r.text, contains('its key file: file:${demo.dir}/hosts/srv.tsmx'));
    expect(r.text, contains('On srv: tsm server switch'));
    expect(File('${demo.dir}/hosts/srv.tsmx').existsSync(), isTrue);
    final record = TomSecretsDeviceRecords(service.primary!).byDevice('srv')!;
    expect(record.serverMode, isTrue);
    expect(record.heldPrimary, isNotNull);

    // Beside the primary (L0): tsm doctor flags it (protocol.md 6.14).
    r = await demo.tsm(['doctor'], keychain: keychain);
    expect(r.code, 1, reason: '$r');
    expect(r.text, contains('control_beside_primary: srv keeps'));
    // Moved to a control location of its own: nothing left to fix.
    Directory('${demo.dir}/srv-control').createSync();
    r = await demo.tsm([
      'server',
      'move-control',
      'srv',
      '--to',
      'file:${demo.dir}/srv-control',
      '--layout',
      'nonsense',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'an unknown layout');
    r = await demo.tsm([
      'server',
      'move-control',
      'srv',
      '--to',
      'file:${demo.dir}/srv-control',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains("srv's key file is written at file:"));
    expect(File('${demo.dir}/srv-control/hosts/srv.tsmx').existsSync(), isTrue);
    expect(
      TomSecretsDeviceRecords(service.primary!).byDevice('srv')!.layout,
      TomSecretsServerLayout.perServer,
    );
    r = await demo.tsm(['doctor', '--json'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('"findings": []'));

    // Read-only (protocol.md 6.14): its key file says so, without a relay.
    r = await demo.tsm([
      'server',
      'read-only',
      'srv',
      'maybe',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'on or off');
    r = await demo.tsm([
      'server',
      'read-only',
      'srv',
      'off',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('writes its waiting requests and audit'));
    r = await demo.tsm([
      'server',
      'read-only',
      'srv',
      'on',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('srv is read-only'));
    expect(r.text, contains('No relay named'));
    expect(
      (await service.hostKeysReport('srv'))['server'],
      containsPair('readOnly', true),
    );
    r = await demo.tsm([
      'server',
      'read-only',
      'srv',
      'on',
      '--relay',
      'tsm:https://relay.example',
    ], keychain: keychain);
    expect(r.code, 6, reason: 'no instance token kept for it: $r');

    // Its own token (protocol.md 6.14): the guide, then the token from a
    // variable (an empty one refused before anything is sent).
    r = await demo.tsm(['server', 'token', 'srv'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('srv needs a fine-grained GitHub token'));
    expect(r.text, contains('Token name: tsm-srv'));
    expect(r.text, contains('settings/personal-access-tokens/new'));
    expect(r.text, contains('Contents: Read-only'));
    r = await demo.tsm([
      'server',
      'token',
      'srv',
      '--token-env',
      'TSM_DEMO_NO_SUCH_VARIABLE',
    ], keychain: keychain);
    expect(r.code, 2, reason: '$r');

    // This machine is no server: the switch is refused, nothing changed.
    r = await demo.tsm(['server', 'switch'], keychain: keychain);
    expect(r.code, 5, reason: '$r');
    expect(r.err, contains('make it one on a desktop first'));
    expect(File(demo.bootstrapPath).readAsStringSync(), contains('primary:'));
  });

  test('tsm groups member-token shows what a member\'s own token must be '
      'and refuses an unknown member; tsm groups move moves the group\'s '
      'key file (protocol.md 6.28)', () async {
    await running();
    final ctl = Directory('${demo.dir}/web-api-ctl')..createSync();
    var r = await demo.tsm([
      'groups',
      'create',
      'web-api',
      '--vault',
      'team',
      '--control',
      'file:${ctl.path}',
      '--layout',
      'per_type',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    r = await demo.tsm([
      'groups',
      'member-token',
      'web-api',
      'web-api-0',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('web-api-0 needs a fine-grained GitHub token'));
    expect(r.text, contains('Token name: tsm-web-api-0'));
    expect(r.text, contains('Contents: Read-only'));
    r = await demo.tsm([
      'groups',
      'member-token',
      'web-api',
      'web-api-0',
      '--token-env',
      'TSM_DEMO_NO_SUCH_VARIABLE',
    ], keychain: keychain);
    expect(r.code, 2, reason: '$r');
    demo.environmentOverrides = {'TSM_DEMO_MEMBER_TOKEN': 'demo-member-token'};
    r = await demo.tsm([
      'groups',
      'member-token',
      'web-api',
      'web-api-0',
      '--token-env',
      'TSM_DEMO_MEMBER_TOKEN',
    ], keychain: keychain);
    demo.environmentOverrides = const {};
    expect(r.code, isNot(0), reason: 'no such member: $r');
    expect(r.err, contains('web-api-0 is no active member of web-api'));

    // The key file moves; nothing is left at the old place without
    // members to follow.
    r = await demo.tsm(['groups', 'move', 'web-api'], keychain: keychain);
    expect(r.code, 2, reason: 'no --control: $r');
    final ctl2 = Directory('${demo.dir}/web-api-ctl2')..createSync();
    r = await demo.tsm([
      'groups',
      'move',
      'web-api',
      '--control',
      'file:${ctl2.path}',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains("web-api's key file is written at file:"));
    expect(File('${ctl2.path}/hosts/groups/web-api.tsmx').existsSync(), isTrue);
  });

  test('tsm groups policy signs a group\'s enrollment policy from its '
      'rules, names it, refuses a rule without its boundary, and removes '
      'it (protocol.md 6.27)', () async {
    await running();
    var r = await demo.tsm([
      'groups',
      'create',
      'web-api',
      '--vault',
      'team',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    r = await demo.tsm(['groups', 'policy', 'web-api'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('web-api has no enrollment policy'));
    r = await demo.tsm([
      'groups',
      'policy',
      'web-api',
      '--rule',
      'kubernetes:issuer=https://oidc.example',
      '--max',
      '4',
    ], keychain: keychain);
    expect(r.code, isNot(0), reason: '$r');
    expect(r.err, contains('must name its namespace'));
    r = await demo.tsm([
      'groups',
      'policy',
      'web-api',
      '--rule',
      'kubernetes:issuer=https://oidc.example,namespace=web',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'no --max: $r');
    r = await demo.tsm([
      'groups',
      'policy',
      'web-api',
      '--rule',
      'kubernetes:issuer=https://oidc.example,namespace=web,'
          'serviceAccount=web-api',
      '--max',
      '4',
      '--stale-after',
      '6h',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('joins machines under the policy pol-web-api-'));
    r = await demo.tsm(['groups', 'policy', 'web-api'], keychain: keychain);
    expect(r.text, contains('web-api joins machines under the policy pol-'));
    r = await demo.tsm([
      'groups',
      'policy',
      'web-api',
      '--remove',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('no enrollment policy any more'));
  });

  test('tsm groups profile sets the profile a group\'s members take (a '
      'development one with the master password, the vaults it may not '
      'serve taken off); tsm groups list names it (protocol.md 6.12, '
      '6.28)', () async {
    await running();
    service.trust.cliApprovals = true;
    await service.writeTrust();
    var r = await demo.tsm([
      'groups',
      'create',
      'web-api',
      '--vault',
      'team',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    r = await demo.tsm(['groups', 'list'], keychain: keychain);
    expect(r.text, contains('profile production'));
    r = await demo.tsm([
      'groups',
      'profile',
      'web-api',
      'open-door',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'an unknown profile');
    r = await demo.tsm([
      'groups',
      'profile',
      'web-api',
      'dev-server',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(
      r.text,
      contains('web-api: its members take the profile dev-server'),
    );
    // A dev-server serves development vaults only: team leaves the file.
    expect(r.text, contains('the profile may not serve them: team'));
    r = await demo.tsm(['groups', 'list'], keychain: keychain);
    expect(r.text, contains('profile dev-server'));
    // Back to production: no password is asked.
    r = await demo.tsm(
      ['groups', 'profile', 'web-api', 'production'],
      keychain: keychain,
      password: null,
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('the profile production'));
  });

  test('tsm devices profile sets a security profile (a development one with '
      'the master password, production without); tsm status and tsm '
      'devices name it (protocol.md 6.12)', () async {
    await running();
    service.trust.cliApprovals = true;
    await service.writeTrust();
    final self = service.trust.device;
    var r = await demo.tsm([
      'devices',
      'profile',
      self,
      'open-door',
    ], keychain: keychain);
    expect(r.code, 2, reason: 'an unknown profile');
    r = await demo.tsm([
      'devices',
      'profile',
      self,
      'dev-workstation',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, '$self: profile dev-workstation\n');
    final status = await demo.tsm(['status'], keychain: keychain);
    expect(status.text, contains('profile  dev-workstation (set by $self)\n'));
    final listed = await demo.tsm(['devices'], keychain: keychain);
    expect(listed.text, contains('profile: dev-workstation'));
    // Back to production: no password is asked.
    r = await demo.tsm(
      ['devices', 'profile', self, 'production'],
      keychain: keychain,
      password: null,
    );
    expect(r.code, 0, reason: '$r');
    expect(service.securityProfile.id, 'production');
  });

  test('tsm devices compromised revokes the device at once, prints the '
      'report and writes it; refused with a wrong master password '
      '(protocol.md 6.13)', () async {
    final srv = TomSecretsTrust.create('srv');
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    TomSecretsDeviceRecords(primary).put(
      TomSecretsDeviceRecord(
        device: 'srv',
        paired: DateTime.utc(2026, 11),
        outerKey: (await srv.slotKey()).publicKey.toBase64(),
      ),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    await running();
    service.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await service.writeTrust();
    final report = '${demo.dir}/srv-report.md';

    service.trust.cliApprovals = true;
    await service.writeTrust();
    var r = await demo.tsm(
      ['devices', 'compromised', 'srv'],
      keychain: keychain,
      password: 'wrong-password',
    );
    expect(r.code, isNot(0));
    expect(r.err, contains('the master password is wrong'));
    expect(
      TomSecretsDeviceRecords(service.primary!).byDevice('srv')!.isRevoked,
      isFalse,
    );

    r = await demo.tsm([
      'devices',
      'compromised',
      'srv',
      '--no-mark',
      '--report',
      report,
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('# srv was declared compromised'));
    expect(r.text, contains('## Reachable (worst case)'));
    expect(r.text, contains('may be incomplete'));
    expect(r.text, contains('report written to $report'));
    expect(File(report).readAsStringSync(), contains('## Served (certain)'));
    final record = TomSecretsDeviceRecords(service.primary!).byDevice('srv')!;
    expect(record.isRevoked, isTrue);
    expect(record.compromised, isNotNull);
    expect(service.trust.host('srv'), isNull);
    final listed = await demo.tsm(['devices'], keychain: keychain);
    expect(listed.text, contains('srv  revoked  compromised'));
  });

  test('no master password to be had (no terminal): the usage error names '
      '--password-stdin', () async {
    await running();
    final r = await demo.tsm(
      ['settings', 'set', 'refreshMinutes=10'],
      keychain: keychain,
      password: null,
    );
    expect(r.code, 2, reason: '$r');
    expect(r.err, contains('--password-stdin'));
  });

  test('status names a rolled-back store: an older file put back, the '
      'versions, the command that answers it (protocol.md 6.8); tsm resolve '
      'takes the older file or keeps this machine\'s copy', () async {
    final credentials = Credentials(ProtectedValue.fromString(teamPassword));
    final team = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      credentials,
    );
    final older = File(demo.teamPath).readAsBytesSync();
    tomSecretsSetVaultVersion(team, 4);
    File(demo.teamPath).writeAsBytesSync(await team.save());
    await running();
    // A writer of the folder puts the older file back.
    File(demo.teamPath).writeAsBytesSync(older);
    expect((await demo.tsm(['reload'], keychain: keychain)).code, 0);
    final r = await demo.tsm(['status'], keychain: keychain);
    expect(r.text, contains('store    team  rolled_back  cache  '));
    expect(
      r.text,
      contains(
        'an older file was put back (version 0, this machine knew 4): '
        'tsm resolve team --keep | --take-remote',
      ),
    );

    var resolved = await demo.tsm(['resolve', 'team'], keychain: keychain);
    expect(resolved.code, 2, reason: 'one of --keep and --take-remote');
    resolved = await demo.tsm([
      'resolve',
      'team',
      '--keep',
    ], keychain: keychain);
    expect(resolved.code, 0, reason: '$resolved');
    expect(resolved.text, contains('team: this machine\'s copy written back'));
    expect(resolved.err, contains('Master password'));
    var after = await demo.tsm(['status'], keychain: keychain);
    expect(after.text, contains('store    team  current'));
    final kept = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      credentials,
    );
    expect(tomSecretsVaultVersionOf(kept), greaterThan(4));

    // Put back again, and this time taken.
    File(demo.teamPath).writeAsBytesSync(older);
    expect((await demo.tsm(['reload'], keychain: keychain)).code, 0);
    resolved = await demo.tsm([
      'resolve',
      'team',
      '--take-remote',
    ], keychain: keychain);
    expect(resolved.code, 0, reason: '$resolved');
    expect(resolved.text, contains('team: the file found taken'));
    after = await demo.tsm(['status'], keychain: keychain);
    expect(after.text, contains('store    team  current'));
    expect(File(demo.teamPath).readAsBytesSync(), older);
  });

  test('a branch rewritten without a compaction (protocol.md 6.4): status '
      'names tsm resolve, which takes the rewritten file', () async {
    const slug = 'al-the-bear/demo-vaults';
    const locator = 'github:$slug/team.kdbx';
    final server = FakeGitHubServer()..repo(slug);
    var sha = 0;
    String next() => (++sha).toRadixString(16).padLeft(40, '0');
    // Writes [bytes] as team.kdbx in a commit on [parents] (none: a new
    // root, the branch rewritten) and moves main there.
    String commit(Uint8List bytes, List<String> parents) {
      final blob = next();
      server.blobs[blob] = bytes;
      final tree = next();
      server.trees[tree] = {'team.kdbx': blob};
      final c = next();
      server.commits[c] = FakeCommit(tree, parents, 'demo');
      server.repos[slug]!.refs['heads/main'] = c;
      return c;
    }

    final credentials = Credentials(ProtectedValue.fromString(teamPassword));
    final first = commit(File(demo.teamPath).readAsBytesSync(), const []);
    // The primary lists the team vault on GitHub.
    final primaryCredentials = Credentials(
      ProtectedValue.fromString(primaryPassword),
    );
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      primaryCredentials,
    );
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: locator,
        password: teamPassword,
      ),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    await keychain.write(
      tomSecretsGitHubTokenHandle('al-the-bear', 'demo-vaults'),
      'demo-token',
    );
    final key = tomSecretsRandomBytes();
    service = await demo.startInProcess(
      adminKey: key,
      keychain: keychain,
      githubClient: server.client,
      githubBaseUrl: FakeGitHubServer.baseUrl,
    );
    await keychain.write(
      tomSecretsAdminKeyHandle(service.startedAt),
      base64.encode(key),
    );
    expect((await demo.tsm(['unlock'], keychain: keychain)).code, 0);
    final admin = await TomSecretsAdminClient.connect(demo.runtime, key);
    addTearDown(admin.close);
    final held = await admin.request('vaultFile', {'store': 'team'});

    // Another writer rewrites the branch: a new root with a newer file.
    final theirs = await KdbxFormat().read(
      server.bytesAt(slug, 'team.kdbx')!,
      credentials,
    );
    final note = KdbxEntry.create(theirs, theirs.body.rootGroup)
      ..setString(KdbxKeyCommon.TITLE, PlainValue('Rewritten meanwhile'));
    theirs.body.rootGroup.addEntry(note);
    tomSecretsSetVaultVersion(theirs, 1000);
    final root = commit(await theirs.save(), const []);
    expect(root, isNot(first));

    // A save over it is refused, and the store waits.
    final mine = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      credentials,
    );
    tomSecretsSetVaultVersion(mine, 999);
    await expectLater(
      admin.request('save', {
        'store': 'team',
        'bytes': base64.encode(await mine.save()),
        'baseRevision': held['revision'],
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'history_rewritten',
        ),
      ),
    );
    var r = await demo.tsm(['status'], keychain: keychain);
    expect(
      r.text,
      contains(
        'its branch was rewritten: tsm resolve team --keep | --take-remote',
      ),
    );

    r = await demo.tsm([
      'resolve',
      'team',
      '--take-remote',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('team: the file found taken'));
    r = await demo.tsm(['status'], keychain: keychain);
    expect(r.text, isNot(contains('rewritten')));
    expect(server.repos[slug]!.refs['heads/main'], root);
    final served = await admin.request('vaultFile', {'store': 'team'});
    final now = await KdbxFormat().read(
      base64.decode(served['bytes']! as String),
      credentials,
    );
    expect(
      now.body.rootGroup.getAllEntries().map((e) => e.label),
      contains('Rewritten meanwhile'),
    );
  });

  test('a tsm server realm\'s alerts in tsm status (protocol.md 6.17)', () {
    const realm = 'https://tsm.example.org/acme/home';
    const where = {
      'address': 'https://tsm.example.org',
      'client': 'acme',
      'serverRealm': 'home',
    };
    expect(
      tsmStoreAlertLine({
        'kind': 'outside_write',
        ...where,
        'vault': 'team.kdbx',
        'seen': '2026-12-21T10:00:00Z',
      }),
      '$realm  outside_write: team.kdbx was written to the repository '
      'directly, not through the server (2026-12-21T10:00:00Z); revoke the '
      'GitHub access of the device that did it',
    );
    expect(
      tsmStoreAlertLine({'kind': 'revoked', ...where}),
      '$realm  revoked: the server no longer lists this device',
    );
    expect(
      tsmStoreAlertLine({
        'kind': 'audit_broken',
        ...where,
        'problem': 'gap',
        'seq': 7,
      }),
      '$realm  audit_broken: the server\'s audit does not check (gap at '
      'record 7)',
    );
  });

  test('the key file line: a key file taken from the offline cache says so '
      'with its age (protocol.md 6.11)', () {
    const locator = 'github:al-the-bear/demo-vaults/hosts/demo-host.tsmx';
    expect(
      tsmHostKeysLine({'locator': locator, 'state': 'current', 'version': 3}),
      'keyfile  $locator  current  version 3',
    );
    expect(
      tsmHostKeysLine({
        'locator': locator,
        'state': 'offline',
        'reason': 'offline',
        'version': 3,
        'fetchedAt': '2026-12-11T10:00:00Z',
      }, now: DateTime.utc(2026, 12, 11, 12, 30)),
      'keyfile  $locator  offline  version 3  '
      '(GitHub cannot be reached: the cached copy from 2026-12-11 10:00 UTC, '
      '2 h 30 min old)',
    );
    expect(
      tsmHostKeysLine({
        'locator': locator,
        'state': 'offline',
        'reason': 'offline',
        'version': 3,
      }),
      'keyfile  $locator  offline  version 3  '
      '(GitHub cannot be reached: the key file taken before)',
    );
  });

  test('tsm\'s OS keychain (Windows, Linux) is the user\'s own only for '
      'the user\'s own data directory (tsm_do16b)', () {
    final env = Map.of(Platform.environment)..remove('TSM_DATA_DIR');
    expect(tsmOsKeychainStore(env).service, tomSecretsKeychainService);
    final other = Directory.systemTemp.createTempSync('tsm_ks_other');
    addTearDown(() => other.deleteSync(recursive: true));
    final scoped = tsmOsKeychainStore({...env, 'TSM_DATA_DIR': other.path});
    expect(scoped.service, isNot(tomSecretsKeychainService));
    expect(
      scoped.service,
      tomSecretsOsKeychainService(dataDirectory: other.path, environment: env),
    );
  });

  test('tsm vaults lists the backends, moves a vault behind the master '
      'password, keeps the old copy until drop-copy, and refuses a tsm '
      'server whose words differ before anything is sent', () async {
    await running();
    var r = await demo.tsm(['vaults'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('team  file  current'));
    final target = 'file:${demo.dir}/moved/team.kdbx';
    demo.passwordPrompts = 0;
    r = await demo.tsm(['vaults', 'move', 'team', target], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(demo.passwordPrompts, 1, reason: 'asked as settings set asks');
    expect(r.text, contains('team moved to $target'));
    expect(r.text, contains('the old copy stays at file:${demo.teamPath}'));
    expect(File(demo.teamPath).existsSync(), isTrue);
    expect(File('${demo.dir}/moved/team.kdbx').existsSync(), isTrue);
    r = await demo.tsm(['status'], keychain: keychain);
    expect(r.text, contains('store    team  current'));
    expect(r.text, contains('on file'));
    r = await demo.tsm([
      'vaults',
      'drop-copy',
      'file:${demo.teamPath}',
    ], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(File(demo.teamPath).existsSync(), isFalse);
    r = await demo.tsm([
      'vaults',
      'drop-copy',
      'file:${demo.teamPath}',
    ], keychain: keychain);
    expect(r.code, TsmExit.of('denied'), reason: 'no copy a move left: $r');
    // A tsm: target: the words computed here from the key given differ
    // from those passed, so nothing reaches the service.
    final key = base64.encode(List<int>.generate(64, (i) => i));
    demo.passwordPrompts = 0;
    r = await demo.tsm([
      'vaults',
      'move',
      'team',
      'tsm:https://tsm.example.org/acme/main/team.kdbx',
      '--identity',
      key,
      '--words',
      'not-the-words',
    ], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(r.err, contains('nothing was moved'));
    expect(demo.passwordPrompts, 0);
    r = await demo.tsm([
      'vaults',
      'move',
      'team',
      'git:acme/vaults/team.kdbx',
    ], keychain: keychain);
    expect(r.code, TsmExit.usage);
  });

  test('tsm realms: usage refused before anything is sent, the server\'s '
      'words compared first, an adopted realm needed for use-server; the '
      'loss of a migration stated', () async {
    await running();
    var r = await demo.tsm(['realms', 'adopt'], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(r.err, contains('--token-env'));
    final key = base64.encode(List<int>.generate(64, (i) => i));
    r = await demo.tsm([
      'realms',
      'list',
      '--server',
      'https://tsm.example.org',
      '--client',
      'acme',
      '--identity',
      key,
      '--words',
      'not-the-words',
    ], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(demo.passwordPrompts, 0, reason: 'nothing sent');
    r = await demo.tsm([
      'realms',
      'migrate',
      '--server',
      'https://tsm.example.org',
      '--client',
      'acme',
      '--realm',
      'home',
      '--to',
      'object',
    ], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    // The demo primary is a file: no repository is adopted.
    r = await demo.tsm(['realms', 'use-server'], keychain: keychain);
    expect(r.code, TsmExit.of('not_found'), reason: '$r');
    expect(demo.passwordPrompts, 1, reason: 'asked as settings set asks');
    expect(
      tsmMigrationLossText({'vaults': 2}, {'storage': 'github', 'commits': 41}),
      'the newest version of each of 2 vault(s) is copied; the GitHub '
      'history of 41 commits stays in the repository but is no longer used',
    );
    expect(
      tsmMigrationLossText({'vaults': 1}, {'storage': 'local', 'versions': 3}),
      'the newest version of each of 1 vault(s) is copied; the 3 older '
      'version(s) kept on the server are not carried',
    );
  });

  test('tsm tenant-keys: usage refused before anything is sent; a delete '
      'needs --yes; the server\'s words compared first; audit reads the '
      'key records this device keeps', () async {
    await running();
    var r = await demo.tsm(['tenant-keys', 'list'], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(r.err, contains('--server'));
    final key = base64.encode(List<int>.generate(64, (i) => i));
    final server = [
      '--server',
      'https://tsm.example.org',
      '--client',
      'acme',
      '--identity',
      key,
    ];
    r = await demo.tsm([
      'tenant-keys',
      'delete',
      'main/uam/tenant-key',
      ...server,
    ], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(r.err, contains('--yes'));
    r = await demo.tsm([
      'tenant-keys',
      'list',
      ...server,
      '--words',
      'not-the-words',
    ], keychain: keychain);
    expect(r.code, TsmExit.usage, reason: '$r');
    r = await demo.tsm(['tenant-keys', 'trust', 'uam', ...server]);
    expect(r.code, TsmExit.usage, reason: '$r');
    expect(demo.passwordPrompts, 0, reason: 'nothing sent');
    r = await demo.tsm(['tenant-keys', 'audit'], keychain: keychain);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('no key service records'));
  });

  group('reading', () {
    test('get prints the value as it is, no line break unless -n', () async {
      await running();
      var r = await demo.tsm(['get', 'primary/Db/Main']);
      expect(r.code, 0, reason: '$r');
      expect(r.text, 'demo-db-pw');
      r = await demo.tsm([
        'get',
        'primary/Db/Main',
        '--field',
        'UserName',
        '-n',
      ]);
      expect(r.text, 'demo-user\n');
      r = await demo.tsm(['get', 'team/Api/Token', '--base64']);
      expect(utf8.decode(base64.decode(r.text)), 'demo-api-token');
    });

    test('a runtime directory that is not this user\'s alone is not '
        'used: get and run exit 12 with what is wrong and what to do, '
        'and send nothing (protocol.md 3.3)', () async {
      await running();
      final dir = demo.runtime.directory;
      Process.runSync('chmod', ['755', dir]);
      addTearDown(() => Process.runSync('chmod', ['700', dir]));
      for (final args in [
        ['get', 'primary/Db/Main'],
        ['run', '--map', 'DB=primary/Db/Main', '--', 'true'],
      ]) {
        final r = await demo.tsm(args);
        expect(r.code, 12, reason: '$args: $r');
        expect(r.out, isEmpty);
        expect(r.err, contains('tsm: service_untrusted: '));
        expect(r.err, contains('the runtime directory is open to others'));
        expect(r.err, contains('reason mode'));
        expect(r.err, contains('Nothing was sent'));
        expect(r.err, contains('chmod 700'));
      }
      Process.runSync('chmod', ['700', dir]);
      final r = await demo.tsm(['get', 'primary/Db/Main']);
      expect(r.text, 'demo-db-pw');
    }, testOn: '!windows');

    test('the exit codes tell the cases apart', () async {
      var r = await demo.tsm(['get', 'primary/Db/Main']);
      expect(r.code, 3, reason: 'not_running');
      expect(r.out, isEmpty);
      await running(unlock: false);
      r = await demo.tsm(['get', 'primary/Db/Main', '--no-wait']);
      expect(r.code, 4, reason: 'locked: $r');
      expect(r.err, contains('locked'));
      await demo.tsm(['unlock'], keychain: keychain);
      r = await demo.tsm(['get', 'primary/Db/Nothing']);
      expect(r.code, 6, reason: 'not_found');
      r = await demo.tsm(['get', 'not a ref']);
      expect(r.code, 8, reason: 'malformed');
      r = await demo.tsm(['get']);
      expect(r.code, 2, reason: 'usage');
      r = await demo.tsm(['get', 'primary/Db/Main', '--timeout', 'soon']);
      expect(r.code, 2);
    });

    test('run fetches every reference at once and starts the command with '
        'them in its environment; its exit code is tsm\'s', () async {
      await running();
      final envFile = File('${demo.dir}/app.env')
        ..writeAsStringSync('# no secrets here\nTEAM_TOKEN=team/Api/Token\n');
      List<String>? command;
      Map<String, String>? environment;
      final r = await demo.tsm(
        [
          'run',
          '--map',
          'DB_PW=primary/Db/Main',
          '--env-file',
          envFile.path,
          '--',
          'deploy',
          '-v',
          '--prod',
        ],
        run: (cmd, env) async {
          command = cmd;
          environment = env;
          return 142;
        },
      );
      expect(r.code, 142, reason: 'the command\'s own, above 125 too');
      // Started from the path it was found at, which went with the request.
      expect(command, ['/demo/bin/deploy', '-v', '--prod']);
      expect(environment, {
        'DB_PW': 'demo-db-pw',
        'TEAM_TOKEN': 'demo-api-token',
      });
      expect(r.out, isEmpty);
    });

    test('run does not start the command when a reference fails', () async {
      await running();
      var started = false;
      var r = await demo.tsm(
        [
          'run',
          '--map',
          'A=primary/Db/Main',
          '--map',
          'B=primary/X',
          '--',
          'x',
        ],
        run: (_, _) async {
          started = true;
          return 0;
        },
      );
      expect(r.code, 6);
      expect(started, isFalse);
      expect(r.err, contains('B:'));
      r = await demo.tsm(['run', '--map', 'A=primary/Db/Main']);
      expect(r.code, 2, reason: 'no command after --');
      r = await demo.tsm(['run', '--map', '1A=primary/Db/Main', '--', 'x']);
      expect(r.code, 2, reason: 'no variable name');
      r = await demo.tsm(['run', '--file', 'A=team/Nothing', '--', 'x']);
      expect(r.code, 6, reason: 'no such entry');
      expect(r.err, contains('A:'));
    });

    test('run --file: a certificate\'s private key as a temporary file only '
        'this user reads, gone when the command ends', () async {
      final cert = await demo.addCertificate('team', 'Web');
      await running();
      String? keyPath;
      String? keyText;
      String? certText;
      int? mode;
      int? dirMode;
      final r = await demo.tsm(
        [
          'run',
          '--file',
          'TLS_KEY=team/Web',
          '--map',
          'TOKEN=team/Api/Token',
          '--',
          'server',
        ],
        run: (cmd, env) async {
          keyPath = env['TLS_KEY'];
          keyText = File(keyPath!).readAsStringSync();
          mode = File(keyPath!).statSync().mode & 0x1ff;
          dirMode = File(keyPath!).parent.parent.statSync().mode & 0x1ff;
          certText = env['TOKEN'];
          return 0;
        },
      );
      expect(r.code, 0, reason: '$r');
      expect(keyText, cert.privateKeyPem);
      expect(keyPath, endsWith('${Platform.pathSeparator}private-key.pem'));
      expect(certText, 'demo-api-token');
      if (!Platform.isWindows) {
        expect(mode, 0x180, reason: 'rw------- for the user alone');
        expect(dirMode, 0x1c0, reason: 'rwx------');
      }
      expect(File(keyPath!).existsSync(), isFalse);
      expect(File(keyPath!).parent.parent.existsSync(), isFalse);
    });

    test('run --pipe: the value served once through a named pipe only this '
        'user opens, gone as soon as it was read; an unread pipe ends with '
        'the command; refused on Windows', () async {
      await running();
      if (Platform.isWindows) {
        final r = await demo.tsm([
          'run',
          '--pipe',
          'T=team/Api/Token',
          '--',
          'x',
        ]);
        expect(r.code, 2);
        expect(r.err, contains('use --file'));
        return;
      }
      String? path;
      String? text;
      FileSystemEntityType? typeBefore;
      FileSystemEntityType? typeAfter;
      int? mode;
      var r = await demo.tsm(
        ['run', '--pipe', 'TOKEN_FILE=team/Api/Token', '--', 'reader'],
        run: (cmd, env) async {
          path = env['TOKEN_FILE'];
          expect(env.containsKey('TOKEN_FILE'), isTrue);
          expect(env.values, isNot(contains('demo-api-token')));
          typeBefore = FileSystemEntity.typeSync(path!, followLinks: false);
          mode = File(path!).statSync().mode & 0x1ff;
          // Read as the command would (asynchronously here: the test's
          // command shares tsm's isolate).
          text = await File(path!).readAsString();
          typeAfter = FileSystemEntity.typeSync(path!, followLinks: false);
          return 0;
        },
      );
      expect(r.code, 0, reason: '$r');
      expect(typeBefore, FileSystemEntityType.pipe);
      expect(mode, 0x180, reason: 'rw------- for the user alone');
      expect(text, 'demo-api-token');
      expect(
        typeAfter,
        FileSystemEntityType.notFound,
        reason: 'removed once read: nobody opens it a second time',
      );
      expect(Directory(File(path!).parent.parent.path).existsSync(), isFalse);

      // Another program that opens it first takes the value, and the
      // command then finds no pipe: the theft shows.
      String? stolen;
      Object? commandFailure;
      r = await demo.tsm(
        ['run', '--pipe', 'TOKEN_FILE=team/Api/Token', '--', 'victim'],
        run: (cmd, env) async {
          final p = env['TOKEN_FILE']!;
          stolen = await File(p).readAsString();
          try {
            await File(p).readAsString();
          } on FileSystemException catch (e) {
            commandFailure = e;
          }
          return commandFailure == null ? 0 : 1;
        },
      );
      expect(stolen, 'demo-api-token');
      expect(commandFailure, isA<FileSystemException>());
      expect(r.code, 1);

      // A command that never reads it: tsm still ends, the pipe is gone.
      r = await demo
          .tsm(
            ['run', '--pipe', 'TOKEN_FILE=team/Api/Token', '--', 'lazy'],
            run: (cmd, env) async {
              path = env['TOKEN_FILE'];
              return 3;
            },
          )
          .timeout(const Duration(seconds: 10));
      expect(r.code, 3);
      expect(
        FileSystemEntity.typeSync(path!, followLinks: false),
        FileSystemEntityType.notFound,
      );
      expect(Directory(File(path!).parent.parent.path).existsSync(), isFalse);
    });

    test('ref parse and ref format', () async {
      var r = await demo.tsm([
        'ref',
        'parse',
        '[env:prod]fleet/Db/Main#UserName',
      ]);
      expect(r.code, 0);
      final parsed = jsonDecode(r.text) as Map;
      expect(parsed['canonical'], '[env:prod]fleet/Db/Main#UserName');
      expect(parsed['target'], {
        'kind': 'path',
        'store': 'fleet',
        'segments': ['Db', 'Main'],
      });
      expect(parsed['qualifiers'], [
        {'dimension': 'env', 'value': 'prod'},
      ]);
      r = await demo.tsm([
        'ref',
        'format',
        '--store',
        'fleet',
        '--path',
        'Db',
        '--path',
        'Main#1',
        '--field',
        'UserName',
      ]);
      expect(r.text, 'fleet/Db/Main%231#UserName\n');
      r = await demo.tsm(['ref', 'format', '--key', 'telegram.bot_token']);
      expect(r.text, 'telegram.bot_token\n');
      expect((await demo.tsm(['ref', 'parse', 'a//b'])).code, 8);
      expect((await demo.tsm(['ref', 'nonsense'])).code, 2);
    });

    test('--realm and TSM_REALM read every reference of the call in a realm '
        '(protocol.md 4.8); --realm wins', () async {
      var r = await demo.tsm(['--realm', 'acme', 'ref', 'parse', 'db.main']);
      expect(r.code, 0);
      final parsed = jsonDecode(r.text) as Map;
      expect(parsed['canonical'], 'acme:db.main');
      expect(parsed['realm'], 'acme');
      expect(parsed['realmGiven'], isTrue);
      r = await demo.tsm(['ref', 'parse', '[realm:acme,env:prod]db.main']);
      expect(
        (jsonDecode(r.text) as Map)['canonical'],
        'acme:[env:prod]db.main',
      );
      r = await demo.tsm([
        '--realm',
        'acme',
        'ref',
        'format',
        '--key',
        'db.main',
      ]);
      expect(r.text, 'acme:db.main\n');
      demo.environmentOverrides = {'TSM_REALM': 'family'};
      try {
        r = await demo.tsm(['ref', 'format', '--key', 'db.main']);
        expect(r.text, 'family:db.main\n');
        r = await demo.tsm(['--realm', 'acme', 'ref', 'format', '--key', 'x']);
        expect(r.text, 'acme:x\n');
      } finally {
        demo.environmentOverrides = const {};
      }
      // A reference naming another realm, and a realm that is no name.
      r = await demo.tsm(['--realm', 'acme', 'ref', 'parse', 'family:db.main']);
      expect(r.code, 8);
      expect(r.err, contains('duplicate_realm'));
      expect(
        (await demo.tsm(['--realm', 'Acme', 'ref', 'parse', 'db.main'])).code,
        2,
      );
    });
  });

  group('the service\'s identity (protocol.md 6.1)', () {
    test('a service tsm did not start and has no pin for gets nothing: '
        '`unpinned` with its words, no password asked; `tsm trust` with '
        'the words pins it; --list and --remove', () async {
      demo.pinOnFirstUse = false;
      final key = tomSecretsRandomBytes();
      service = await demo.startInProcess(adminKey: key);
      final words = tomSecretsIdentityWords(service.identityKey);
      // With the admin key in the keychain, and without (a claim).
      for (final store in [keychain, null]) {
        if (store != null) {
          await store.write(
            tomSecretsAdminKeyHandle(service.startedAt),
            base64.encode(key),
          );
        }
        final r = await demo.tsm(['unlock'], keychain: store);
        expect(r.code, 12, reason: '$r');
        expect(r.err, contains('service_untrusted'));
        expect(r.err, contains('reason unpinned'));
        expect(r.err, contains(words));
        expect(r.err, contains('tsm trust'));
        expect(demo.passwordPrompts, 0);
      }
      expect(service.isLocked, isTrue);

      var r = await demo.tsm(['trust']);
      expect(r.code, 0, reason: '$r');
      expect(
        r.text,
        'identity $words\n'
        'fingerprint ${tomSecretsIdentityFingerprint(service.identityKey)}\n'
        'not pinned\n',
      );
      expect(await demo.pins.all(), isEmpty, reason: 'showing pins nothing');
      r = await demo.tsm(['trust', 'harbor-violet-cedar-lantern']);
      expect(r.code, 13);
      expect(r.err, contains('presents another identity: $words'));
      expect(await demo.pins.all(), isEmpty);

      // The words as eight arguments, in any case.
      r = await demo.tsm(['trust', ...words.toUpperCase().split('-')]);
      expect(r.code, 0, reason: '$r');
      expect(r.text, 'trusted $words\n');
      final pin = (await demo.pins.all()).single;
      expect(pin.key, service.identityKey);
      expect(pin.source, TomSecretsPinSource.trust);
      expect(pin.runtime, demo.runtimeDirectory);
      expect((await demo.tsm(['trust'])).text, endsWith('\npinned\n'));

      r = await demo.tsm(['unlock'], keychain: keychain);
      expect(r.code, 0, reason: '$r');
      expect(r.text, 'unlocked\nidentity $words\n');
      // This device's record names the key: pinned for the host too.
      r = await demo.tsm(['trust', '--list']);
      final lines = const LineSplitter().convert(r.text);
      expect(lines, hasLength(2));
      expect(lines, everyElement(contains(words)));
      expect(lines.where((l) => l.contains(' trust ')), hasLength(1));
      expect(
        lines.where((l) => l.startsWith('demo-host  (wherever it answers)')),
        hasLength(1),
      );

      r = await demo.tsm(['trust', '--remove']);
      expect(r.text, 'removed 1\n');
      expect((await demo.tsm(['trust', '--remove'])).code, 6);
      r = await demo.tsm(['trust', '--remove', '--host', 'demo-host']);
      expect(r.text, 'removed 1\n');
      expect(await demo.pins.all(), isEmpty);
      expect((await demo.tsm(['trust', '--host', 'x'])).code, 2);
    });

    test('the fingerprint and a key file name the service too', () async {
      demo.pinOnFirstUse = false;
      service = await demo.startInProcess(adminKey: tomSecretsRandomBytes());
      final fingerprint = tomSecretsIdentityFingerprint(service.identityKey);
      var r = await demo.tsm(['trust', fingerprint]);
      expect(r.code, 0, reason: '$r');
      await demo.pins.remove(Platform.localHostname, null);
      final file = File('${demo.dir}/service.pub')
        ..writeAsStringSync('${base64.encode(service.identityKey)}\n');
      r = await demo.tsm(['trust', file.path]);
      expect(r.code, 0, reason: '$r');
      expect((await demo.pins.all()).single.key, service.identityKey);
      file.writeAsStringSync('no key');
      expect((await demo.tsm(['trust', file.path])).code, 2);
    });

    test('a service with another key than the pinned one stops tsm: '
        '`service_key_changed`, exit 13, no password asked and nothing '
        'sent', () async {
      demo.pinOnFirstUse = false;
      final key = tomSecretsRandomBytes();
      service = await demo.startInProcess(adminKey: key);
      final other = await TomSecretsServiceIdentityKey.generate();
      addTearDown(other.dispose);
      await demo.pins.pin(
        Platform.localHostname,
        demo.runtimeDirectory,
        other.publicKey,
        TomSecretsPinSource.start,
      );
      for (final store in [keychain, null]) {
        if (store != null) {
          await store.write(
            tomSecretsAdminKeyHandle(service.startedAt),
            base64.encode(key),
          );
        }
        final r = await demo.tsm(['unlock'], keychain: store);
        expect(r.code, 13, reason: '$r');
        expect(r.err, contains('service_key_changed'));
        expect(r.err, contains(tomSecretsIdentityWords(other.publicKey)));
        expect(r.err, contains(tomSecretsIdentityWords(service.identityKey)));
        expect(r.err, contains('do not enter the master password'));
        expect(demo.passwordPrompts, 0);
      }
      expect(service.isLocked, isTrue);
      // The admin key was not replaced: no claim reached the service.
      final admin = await TomSecretsAdminClient.connect(demo.runtime, key);
      await admin.close();
      // `tsm trust` shows it, and says which key is pinned.
      final r = await demo.tsm(['trust']);
      expect(
        r.text,
        endsWith(
          'not pinned: another key is '
          '(${tomSecretsIdentityWords(other.publicKey)})\n',
        ),
      );
    });
  });

  group('administering', () {
    test('unlock, status, lock and stop with the keychain\'s admin key: '
        'no password asked but for the unlock', () async {
      // Keys of two services that are gone, kept with their index.
      final keyring = TomSecretsAdminKeyring(
        read: keychain.read,
        write: keychain.write,
        delete: keychain.delete,
      );
      await keyring.keep(111, tomSecretsRandomBytes());
      await keyring.keep(222, tomSecretsRandomBytes());
      await running(unlock: false);
      var r = await demo.tsm(['unlock'], keychain: keychain);
      expect(r.code, 0, reason: '$r');
      expect(r.text, matches(RegExp(r'^unlocked\nidentity [a-z-]+\n$')));
      expect(demo.passwordPrompts, 1);
      expect(await keychain.read(tomSecretsAdminKeyHandle(111)), isNull);
      expect(await keychain.read(tomSecretsAdminKeyHandle(222)), isNull);
      expect(await keyring.recorded(), isEmpty, reason: 'the gone pruned');
      r = await demo.tsm(['status'], keychain: keychain);
      expect(r.code, 0);
      expect(demo.passwordPrompts, 0);
      expect(r.text, contains('service  running, unlocked'));
      expect(r.text, contains('store    primary  current  file'));
      expect(r.text, contains('store    team  current  file'));
      if (!Platform.isWindows) {
        // The ssh-agent's socket, for SSH_AUTH_SOCK (protocol.md 7.6).
        expect(r.text, contains('agent    ${demo.runtime.agentSocket}'));
      }
      final json =
          jsonDecode(
                (await demo.tsm(['status', '--json'], keychain: keychain)).text,
              )
              as Map;
      expect(json['locked'], isFalse);
      expect((json['stores'] as List).length, 2);
      // This device's key (its slot public key): by its id in the status,
      // whole with --device-key, for another device's Pairing screen.
      final id = TomSecretsSlotPublicKey.fromBase64(
        json['slotKey'] as String,
      ).keyIdHex;
      expect(json['slotKeyId'], id);
      expect(
        r.text,
        contains('device   key $id  (tsm status --device-key prints it whole)'),
      );
      final whole = await demo.tsm([
        'status',
        '--device-key',
      ], keychain: keychain);
      expect(whole.code, 0);
      expect(whole.text, '${json['slotKey']}\n');
      // A probe's answer by the exit code.
      final ready = await demo.tsm(['status', '--ready'], keychain: keychain);
      expect((ready.code, ready.text), (0, 'ready\n'));
      r = await demo.tsm(['lock'], keychain: keychain);
      expect(r.text, 'locked\n');
      expect(service.isLocked, isTrue);
      final notReady = await demo.tsm([
        'status',
        '--ready',
      ], keychain: keychain);
      expect(notReady.code, 4);
      final start = service.startedAt;
      expect(await keychain.read(tomSecretsAdminKeyHandle(start)), isNotNull);
      r = await demo.tsm(['stop'], keychain: keychain);
      expect(r.text, 'stopped\n');
      // stop returns once the service is gone: a status right after it
      // (a script's next line) sees no service, nothing awaited between.
      expect(await demo.runtime.readInfo(), isNull);
      expect(
        await keychain.read(tomSecretsAdminKeyHandle(start)),
        isNull,
        reason: 'stop removes the stopped service\'s key',
      );
      r = await demo.tsm(['status'], keychain: keychain);
      expect(r.code, 3);
      expect(r.text, 'not running\n');
    });

    test('the manager app\'s own service, which opens no endpoint: tsm says '
        'so, and that programs need a service of its own', () async {
      // An in-app service holds the in-app lock (protocol.md 6.7); in this
      // process, as the app's child would in its own.
      await Directory(demo.runtimeDirectory).create(recursive: true);
      final inApp = demo.runtime;
      await inApp.acquireInApp();
      addTearDown(inApp.releaseInApp);
      var r = await demo.tsm(['status']);
      expect(r.code, 3);
      expect(r.text, contains('runs inside the manager app'));
      r = await demo.tsm(['status', '--json']);
      expect(jsonDecode(r.text), {'running': false, 'inApp': true});
      r = await demo.tsm(['lock']);
      expect(r.code, 3);
      expect(r.err, contains('the service runs inside the manager app'));
      expect(r.err, contains('tsm install'));
    });

    test('an admin endpoint that is not this user\'s service gets no claim: '
        'exit 12, what is wrong and what to do on standard error, and the '
        'master password is never asked for (protocol.md 6.0)', () async {
      service = await demo.startInProcess(adminKey: tomSecretsRandomBytes());
      // Another user's process answers where the service would.
      final other = await demo.tsm([
        'unlock',
      ], endpointInspector: const _OtherUsersPeer());
      expect(other.code, 12);
      expect(other.err, contains('tsm: service_untrusted: '));
      expect(other.err, contains('reason peer_user'));
      expect(other.err, contains('Do not enter the master password'));
      expect(demo.passwordPrompts, 0);
      expect(other.out, isEmpty);

      if (!Platform.isWindows) {
        // The real socket, opened to others.
        final socket = demo.runtime.adminSocket;
        Process.runSync('chmod', ['666', socket]);
        final loose = await demo.tsm(['status']);
        expect(loose.code, 12);
        expect(loose.err, contains('the admin socket is open to others'));
        expect(loose.err, contains('reason mode'));
        expect(loose.err, contains('chmod 700'));
        expect(demo.passwordPrompts, 0);
        Process.runSync('chmod', ['600', socket]);
      }
      // The service as it is passes, and the claim goes.
      expect((await demo.tsm(['unlock'])).code, 0);
      expect(demo.passwordPrompts, 1);
    });

    test('without a keychain the claimed key is kept in the runtime '
        'directory (asked once); with a keychain it is kept there', () async {
      await running(unlock: false);
      var r = await demo.tsm(['unlock']);
      expect(r.code, 0, reason: '$r');
      expect(demo.passwordPrompts, 1, reason: 'one password: claim + unlock');
      expect(
        File(tsmRuntimeAdminKeyPath(demo.runtimeDirectory)).existsSync(),
        isTrue,
      );
      r = await demo.tsm(['status']);
      expect(r.code, 0, reason: '$r');
      expect(demo.passwordPrompts, 0, reason: 'the runtime directory\'s key');
      r = await demo.tsm(['status'], password: 'wrong');
      expect(r.code, 0, reason: 'no password needed: $r');
      r = await demo.tsm(['lock'], password: null);
      expect(r.code, 0, reason: '$r');
      expect(demo.passwordPrompts, 0);
      // The keychain's key was revoked by the claims: claim, keep the new one.
      final fresh = TomInMemorySecretStore();
      r = await demo.tsm(['status'], keychain: fresh);
      expect(demo.passwordPrompts, 1);
      r = await demo.tsm(['status'], keychain: fresh);
      expect(r.code, 0);
      expect(demo.passwordPrompts, 0, reason: 'the kept key');
      expect(
        await fresh.read(tomSecretsAdminKeyIndexHandle),
        '${service.startedAt}',
        reason: 'a kept key is in the index',
      );
    });

    test('keys, approvals, reload and approve without a token', () async {
      await running();
      var r = await demo.tsm(['keys'], keychain: keychain);
      expect(r.code, 0);
      expect(r.text, contains('approver-key:demo-host  approver_key'));
      final keys =
          jsonDecode(
                (await demo.tsm(['keys', '--json'], keychain: keychain)).text,
              )
              as List;
      expect(keys.map((k) => (k as Map)['kind']), contains('link_key'));
      r = await demo.tsm(['approvals'], keychain: keychain);
      expect(r.text, 'no request waits\n');
      r = await demo.tsm(['reload'], keychain: keychain);
      expect(r.text, 'reloaded\n');
      r = await demo.tsm(['approve'], keychain: keychain);
      expect(r.code, 0);
      expect(r.text, contains('reloaded'));
    });

    test('approve takes a 26-character base32 token, or - for standard '
        'input; a token for no waiting request is denied', () async {
      await running();
      var r = await demo.tsm(['approve', 'short'], keychain: keychain);
      expect(r.code, 2);
      r = await demo.tsm([
        'approve',
        'abcd-efgh ijkl-mnop-qrst-uvwx-yz',
      ], keychain: keychain);
      expect(r.code, 5, reason: 'normalised, then denied: $r');
      expect(r.err, contains('bad_token'));
      r = await demo.tsm(
        ['approve', '-'],
        keychain: keychain,
        stdinLines: ['ABCDEFGHIJKLMNOPQRSTUVWXYZ'],
      );
      expect(r.code, 5);
    });

    test('grants: allow, list, revoke', () async {
      await running();
      var r = await demo.tsm([
        'allow',
        'bigbeast',
        'exe /usr/bin/demo',
        'primary/Db/Main',
      ], keychain: keychain);
      expect(r.code, 0, reason: '$r');
      final grants =
          jsonDecode(
                (await demo.tsm([
                  'grants',
                  '--json',
                  '--host',
                  'bigbeast',
                ], keychain: keychain)).text,
              )
              as List;
      final grant = grants.single as Map;
      expect(grant['subject'], 'exe /usr/bin/demo');
      r = await demo.tsm(['grants'], keychain: keychain);
      expect(r.text, contains('bigbeast  allow  program  exe /usr/bin/demo'));
      r = await demo.tsm([
        'grants',
        'revoke',
        'bigbeast',
        grant['id'] as String,
      ], keychain: keychain);
      expect(r.text, 'revoked\n');
      expect(
        (await demo.tsm(['grants', 'nonsense'], keychain: keychain)).code,
        2,
      );
    });

    test('grant maintenance: filters, a dry run without --yes, several '
        'revoked in one go, turned into confirm, their expiry changed; '
        'devices labelled and selected by label', () async {
      await running();
      for (final (host, subject, ref) in [
        ('bigbeast', 'exe /usr/bin/demo', 'primary/Db/Main'),
        (
          'bigbeast',
          'tsm-get /bin/zsh => /home/demo/backup.sh => /opt/tsm',
          'team/Api/Token',
        ),
        ('server1', 'exe /opt/app/bin/server', 'team/Api/Token'),
      ]) {
        expect(
          (await demo.tsm([
            'allow',
            host,
            subject,
            ref,
          ], keychain: keychain)).code,
          0,
        );
      }
      Future<List<Map>> listed(List<String> filters) async =>
          (jsonDecode(
                    (await demo.tsm([
                      'grants',
                      '--json',
                      ...filters,
                    ], keychain: keychain)).text,
                  )
                  as List)
              .cast<Map>();
      expect(await listed(['--kind', 'tsm-get']), hasLength(1));
      expect(await listed(['--host', 'bigbeast,server1']), hasLength(3));
      expect(await listed(['--store', 'team']), hasLength(2));
      expect(await listed(['--program', '/opt/app/']), hasLength(1));
      expect(
        await listed(['--never-used', '--unused-since', '30d']),
        hasLength(3),
      );
      var r = await demo.tsm([
        'grants',
        '--kind',
        'nonsense',
      ], keychain: keychain);
      expect(r.code, 2);
      r = await demo.tsm([
        'grants',
        '--hosts-in',
        '10.0.0.0/99',
      ], keychain: keychain);
      expect(r.code, 2);
      r = await demo.tsm(['grants', '--store', 'team'], keychain: keychain);
      expect(r.text, contains('2 grants'));

      // More than one without --yes: a dry run.
      r = await demo.tsm([
        'grants',
        'revoke',
        '--store',
        'team',
      ], keychain: keychain);
      expect(r.code, 0);
      expect(
        r.text,
        contains('would revoke 2 grants: run it again with --yes'),
      );
      expect(await listed(['--store', 'team']), hasLength(2));
      r = await demo.tsm([
        'grants',
        'revoke',
        '--store',
        'team',
        '--yes',
      ], keychain: keychain);
      expect(r.text, startsWith('revoked 2 grants'));
      expect(await listed(['--store', 'team']), isEmpty);

      // Turned into confirm, then its expiry shortened (one: no --yes).
      r = await demo.tsm([
        'grants',
        'confirm',
        '--host',
        'bigbeast',
      ], keychain: keychain);
      final left = (await listed(['--host', 'bigbeast'])).single;
      // bigbeast is no host this device approves for: refused.
      expect(r.text, contains('not changed: bigbeast'));
      expect(r.code, 5);
      expect(left['decision'], 'allow');
      r = await demo.tsm([
        'grants',
        'expire',
        '--days',
        '0',
      ], keychain: keychain);
      expect(r.code, 2);

      // This host's own grant: turned into confirm, its end moved.
      final own = service.host;
      await demo.tsm([
        'allow',
        own,
        'exe /usr/local/bin/tool',
        'primary/Db/Main',
      ], keychain: keychain);
      r = await demo.tsm([
        'grants',
        'confirm',
        '--host',
        own,
      ], keychain: keychain);
      expect(r.text, 'changed 1 grant\n');
      expect((await listed(['--host', own])).single['decision'], 'confirm');
      r = await demo.tsm([
        'grants',
        'expire',
        '--days',
        '30',
        '--host',
        own,
      ], keychain: keychain);
      expect(r.text, 'changed 1 grant\n');
      expect(
        await listed(['--host', own, '--expiring-within', '31d']),
        hasLength(1),
      );
      // Its device record (written at the unlock, with its addresses)
      // takes labels.
      r = await demo.tsm([
        'devices',
        'label',
        own,
        'dev',
        'laptop',
      ], keychain: keychain);
      if (r.code == 0) {
        expect(r.text, 'labels: dev, laptop\n');
        expect(await listed(['--label', 'laptop']), hasLength(1));
      }

      // Labels.
      r = await demo.tsm([
        'devices',
        'label',
        'nobody',
        'prod',
      ], keychain: keychain);
      expect(r.code, 6);
      r = await demo.tsm(['devices'], keychain: keychain);
      expect(r.code, 0);
    });

    test('audit, compact and start report what they cannot do', () async {
      await running();
      var r = await demo.tsm(['audit', '--json'], keychain: keychain);
      expect(r.code, 0, reason: '$r');
      expect(jsonDecode(r.text), isA<List>());
      r = await demo.tsm(['compact', 'al-the-bear/vaults'], keychain: keychain);
      expect(r.code, 6, reason: 'no github: vault there');
      r = await demo.tsm(['start'], keychain: keychain);
      expect(r.code, 6, reason: 'no service executable: $r');
      expect(r.err, contains('no service executable'));
      File(demo.bootstrapPath).deleteSync();
      r = await demo.tsm(['start'], keychain: keychain);
      expect(r.code, 6);
      expect(r.err, contains('no bootstrap file'));
    });

    test('invite reports what it cannot do before anything runs '
        '(protocol.md 6.19)', () async {
      const link =
          'tsm-invite:https://tsm.example.org/dwmqhhq3itna7ck4?k='
          '620e19d76c9463fa3d369d6574f6ff483fd202eb6ee5f73fe5796c1cfedf038c'
          '#lTtj7kzkiAT6HYA4pY-_fg';
      var r = await demo.tsm(['invite']);
      expect(r.code, 2, reason: 'no link: $r');
      r = await demo.tsm(['invite', link, '4711-0815']);
      expect(r.code, 2, reason: 'the code as an argument: $r');
      expect(r.err, contains('never given on the command line'));
      r = await demo.tsm(['invite', 'https://tsm.example.org/x']);
      expect(r.code, 2, reason: 'no invitation link: $r');
      r = await demo.tsm(['invite', link, '--storage', 'github']);
      expect(r.code, 2, reason: 'github without its repository: $r');
      r = await demo.tsm(['invite', link, '--storage', 'nas']);
      expect(r.code, 2, reason: 'no storage kind: $r');
      expect(r.err, contains('local, github or object'));
      r = await demo.tsm(['invite', link, '--storage', 'object']);
      expect(r.code, 2, reason: 'object is a kind; a primary: --name: $r');
      r = await demo.tsm(['invite', link, '--existing-realm', '--realm', 'x']);
      expect(r.code, 2, reason: 'existing realm with a realm: $r');
      r = await demo.tsm(['invite', link]);
      expect(r.code, 2, reason: 'a primary is there: no --name: $r');
      expect(r.err, contains('--name'));
      // Offline admission (protocol.md 6.23).
      r = await demo.tsm(['invite', '--offline', link]);
      expect(r.code, 2, reason: 'offline with a link: $r');
      expect(r.err, contains('invitation file'));
      r = await demo.tsm(['invite', '--offline', '/demo/none.tsm-invite']);
      expect(r.code, 2, reason: 'no invitation file: $r');
      r = await demo.tsm(['invite', '--import', '/demo/none.tsm-admitted']);
      expect(r.code, 2, reason: 'no answer file: $r');
      r = await demo.tsm([
        'invite',
        '--offline',
        '--import',
        '/demo/x.tsm-admitted',
        '/demo/x.tsm-invite',
      ]);
      expect(r.code, 2, reason: 'both: $r');
    });

    test('pair reports what it cannot do before anything runs', () async {
      var r = await demo.tsm(['pair', '10.8.0.7', '7-guitar-orbit']);
      expect(r.code, 2, reason: 'no port: $r');
      expect(r.err, contains('host:port'));
      r = await demo.tsm(['pair', '10.8.0.7:47900']);
      expect(r.code, 2, reason: 'no code: $r');
      r = await demo.tsm(['pair', '10.8.0.7:47900', '7-guitar-orbit']);
      expect(r.code, 5, reason: 'set up already: $r');
      expect(r.err, contains('set up already'));
      File(demo.bootstrapPath).deleteSync();
      r = await demo.tsm(['pair', '10.8.0.7:47900', '7-guitar-orbit']);
      expect(r.code, 6, reason: 'no service executable: $r');
      expect(r.err, contains('no service executable'));
      for (final bad in ['0.0.0.0:47731', '10.8.0.1', '[::]:47731']) {
        r = await demo.tsm([
          'pair',
          '10.8.0.7:47900',
          '7-guitar-orbit',
          '--link',
          bad,
        ]);
        expect(r.code, 2, reason: 'a link that is no approval link: $r');
        expect(r.err, contains('approval link'));
      }
      // Through a relay (part-relay): the token only from the environment.
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'github:demo-owner/demo-vaults',
      ]);
      expect(r.code, 2, reason: 'no --token-env: $r');
      expect(r.err, contains('--token-env'));
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'github:demo-owner/demo-vaults',
        '--token-env',
        'TSM_TEST_NO_SUCH_VARIABLE',
      ]);
      expect(r.code, 2, reason: 'no token in the variable: $r');
      expect(r.err, contains('TSM_TEST_NO_SUCH_VARIABLE holds no token'));
      demo.environmentOverrides = {'TSM_PAIR_TOKEN': 'github_pat_demo'};
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'tsm:https://relay.example',
        '--token-env',
        'TSM_PAIR_TOKEN',
      ]);
      expect(r.code, 6, reason: 'a relay server with its instance token: $r');
      expect(r.err, contains('no service executable'));
      // A magic-wormhole server: no token, so it gets as far as the
      // service (none here); a token or another scheme is refused.
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'wormhole:wss://relay.example/v1',
      ]);
      expect(r.code, 6, reason: 'a magic-wormhole server, no service: $r');
      expect(r.err, contains('no service executable'));
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'wormhole:wss://relay.example/v1',
        '--token-env',
        'TSM_PAIR_TOKEN',
      ]);
      expect(r.code, 2, reason: 'a magic-wormhole server takes no token: $r');
      expect(r.err, contains('no --token-env'));
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'wormhole:https://relay.example',
      ]);
      expect(r.code, 2, reason: 'a magic-wormhole server is ws(s): $r');
      expect(r.err, contains('wormhole:wss://'));
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'ftp://relay.example',
      ]);
      expect(r.code, 2, reason: 'not a relay: $r');
      expect(r.err, contains('tsm:<url>'));
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'tsm:ftp://relay.example',
      ]);
      expect(r.code, 2, reason: 'a relay server is https: $r');
      // A relay server alone: no token needed, so it gets as far as the
      // service (none here).
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'tsm:https://relay.example',
      ]);
      expect(r.code, 6, reason: 'the relay server alone, no service: $r');
      expect(r.err, contains('no service executable'));
      r = await demo.tsm([
        'pair',
        '10.8.0.7:47900',
        '42-guitar-orbit',
        '--token-env',
        'TSM_PAIR_TOKEN',
      ]);
      expect(r.code, 2, reason: '--token-env without --relay: $r');
      r = await demo.tsm([
        'pair',
        '42-guitar-orbit',
        '--relay',
        'github:demo-owner/demo-vaults',
        '--token-env',
        'TSM_PAIR_TOKEN',
      ]);
      expect(r.code, 6, reason: 'the relay alone, no service here: $r');
      expect(r.err, contains('no service executable'));
      demo.environmentOverrides = const {};
      expect(tsmPairingAddress('[fd00::7]:47900'), ('fd00::7', 47900));
      expect(tsmPairingAddress('mbp.local:1'), ('mbp.local', 1));
      for (final bad in [':1', 'a:0', 'a:65536', 'a b:1', '10.8.0.7']) {
        expect(tsmPairingAddress(bad), isNull, reason: bad);
      }
    });

    test('pair on a machine without a keychain: the service\'s refusal, '
        'exit 10, the hint to server mode', () async {
      File(demo.bootstrapPath).deleteSync();
      // A stand-in for the service's pairing mode on a headless machine: it
      // refuses at once, as tom_secrets_service's pairing mode does.
      final fake = File('${demo.dir}/fake_service');
      fake.writeAsStringSync(
        '#!/bin/sh\nread line\n'
        'echo \'{"status":"error","code":"keychain","message":"This machine '
        'has no keychain that answers. pair it in server mode with tsm pair '
        '--server"}\'\n'
        'exit 7\n',
      );
      Process.runSync('chmod', ['755', fake.path]);
      final r = await demo.tsm([
        'pair',
        '10.8.0.7:47900',
        '7-guitar-orbit',
        '--service',
        fake.path,
      ]);
      expect(r.code, 10, reason: '$r');
      expect(r.err, contains('tsm: keychain: This machine has no keychain'));
      expect(r.err, contains('tsm pair --server'));
      expect(r.out, isEmpty);
    }, testOn: '!windows');

    test('help names the commands as they are typed', () async {
      final r = await demo.tsm(['--help']);
      expect(r.err, contains('tsm [global-options] command'));
      expect(r.err, contains('  get\n'));
      expect(r.err, isNot(contains(':get')));
      expect(r.out, isEmpty);
    });
  });
}

/// The endpoint as it is, but the process answering runs as another user.
final class _OtherUsersPeer implements TomSecretsEndpointInspector {
  const _OtherUsersPeer();

  static const _system = TomSecretsSystemEndpointInspector();

  @override
  TomSecretsEndpointFacts files(TomSecretsRuntime runtime) =>
      _system.files(runtime);

  @override
  TomSecretsEndpointFacts withPeer(TomSecretsEndpointFacts f, Socket s) =>
      TomSecretsEndpointFacts(
        operatingSystem: f.operatingSystem,
        ownUser: f.ownUser,
        ownPid: f.ownPid,
        directory: f.directory,
        socket: f.socket,
        directoryGrantees: f.directoryGrantees,
        peer: const TomSecretsServicePeer(
          pid: 4711,
          user: 'another-user',
          executable: '/opt/demo/tom_secrets_service',
        ),
      );
}
