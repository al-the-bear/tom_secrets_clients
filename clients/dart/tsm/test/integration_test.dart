// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The integration suite against the real service (part-clients, "Against
/// the real service"): the service built as its binary (`dart build cli`),
/// started through `tsm start` with the admin-key handover, on demo vaults
/// in a scratch data directory, its default approvals in force; tsm and the
/// Dart client then read through it, wait on it, lose it and find it again.
/// The fake service proves the protocol, this proves the service keeps to
/// it. Run by `tom_secrets_build :integration` (`dart test --tags
/// integration`); `:test` leaves it out. Demo data only.
@Tags(['integration'])
@TestOn('vm')
@Timeout(Duration(minutes: 6))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/io.dart' show TomDesktopSecretStore;
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_github_api/testing.dart' show FakeGitHubServer;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkKey;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        tomSecretsGenerateCertificate,
        tomSecretsReceiveRemoteAdminPairingAt,
        TomSecretsAdminLink,
        TomSecretsLinkException,
        TomSecretsPqcIdentityCrypto,
        TomSecretsPairingBundle,
        TomSecretsPairingCode,
        TomSecretsPairingPeerKeys,
        TomSecretsPairingVault,
        TomSecretsDeviceRecords,
        TomSecretsHostKeys,
        TomSecretsSlotPublicKey,
        TomSecretsVaultKeys,
        tomSecretsHostKeysPath,
        tomSecretsSealHostKeys,
        TomSecretsGitHubRelay,
        TomSecretsPairingWindow,
        TomSecretsRelayId,
        TomSecretsTrust,
        TomSecretsIdentityKeyUnavailable,
        tomSecretsSetVaultVersion;
import 'package:tom_kdbx_store/tom_kdbx_store.dart'
    show Credentials, KdbxFormat, ProtectedValue;
import 'package:tom_secrets_service/tom_secrets_service.dart'
    show
        TomSecretsBootstrap,
        TomSecretsDpapiIdentityStore,
        tomSecretsIdentityOf,
        tomSecretsProcessInfo;
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart' show tsmRunInheriting;

import 'support/demo.dart';
import 'support/sdk_guard.dart';

/// The root of the service package this package resolves (its dev
/// dependency `tom_secrets_service`, from pub.dev).
Future<Directory> _servicePackage() async {
  final lib = await Isolate.resolvePackageUri(
    Uri.parse('package:tom_secrets_service/tom_secrets_service.dart'),
  );
  return File.fromUri(lib!).parent.parent;
}

/// [from] copied into [to], without a resolution of its own (`.dart_tool`),
/// so a package from the pub cache is built where it may write.
void _copyPackage(Directory from, Directory to) {
  for (final e in from.listSync(recursive: true)) {
    final relative = e.path.substring(from.path.length + 1);
    if (relative.split(Platform.pathSeparator).first == '.dart_tool') continue;
    final target = '${to.path}${Platform.pathSeparator}$relative';
    if (e is Directory) {
      Directory(target).createSync(recursive: true);
    } else if (e is File) {
      File(target).parent.createSync(recursive: true);
      e.copySync(target);
    }
  }
}

void main() {
  late String serviceExe;
  late Directory build;

  /// The folder of the built service: tsm runs as if it were beside it, as
  /// in an install, so the service is the one tsm expects to answer
  /// (protocol.md 6.0).
  late String serviceBin;

  /// The check for the admin connections the tests open themselves.
  late TomSecretsServiceTrust builtService;

  /// The Dart SDK's bin/ and its VM's signature before the tests: the
  /// tests link `tsm` to this process's VM, so they check it is left as it
  /// was (tsm_d23).
  late Map<String, TsmSdkEntry> sdkBefore;
  late String? vmSignature;

  setUpAll(() async {
    sdkBefore = tsmSdkBinSnapshot();
    vmSignature = await tsmVmSignature();
    build = Directory.systemTemp.createTempSync('tsm_service_build');
    final source = Directory('${build.path}${Platform.pathSeparator}source')
      ..createSync();
    _copyPackage(await _servicePackage(), source);
    final got = await Process.run(Platform.resolvedExecutable, [
      'pub',
      'get',
    ], workingDirectory: source.path);
    expect(got.exitCode, 0, reason: '${got.stdout}\n${got.stderr}');
    final result = await Process.run(Platform.resolvedExecutable, [
      'build',
      'cli',
      '--target',
      'bin/tom_secrets_service.dart',
      '-o',
      // Its own folder: the build deletes the output folder first.
      '${build.path}${Platform.pathSeparator}out',
    ], workingDirectory: source.path);
    expect(result.exitCode, 0, reason: '${result.stdout}\n${result.stderr}');
    serviceExe =
        '${build.path}/out/bundle/bin/tom_secrets_service'
        '${Platform.isWindows ? '.exe' : ''}';
    expect(File(serviceExe).existsSync(), isTrue);
    serviceBin = File(serviceExe).parent.path;
    builtService = TomSecretsServiceTrust(
      executables: {tomSecretsRealExecutable(serviceExe)},
    );
  });

  tearDownAll(() async {
    await deleteWhenFree(build);
    expect(tsmSdkBinSnapshot(), sdkBefore, reason: 'the Dart SDK\'s bin/');
    expect(await tsmVmSignature(), vmSignature);
  });

  test('tsm starts and unlocks the real service; tsm and the client read '
      'through it, wait on it, lose it and find it again', () async {
    // This process administers it (the test is no `tsm` beside the
    // service): named in the bootstrap's admin_executables.
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final demo = await Demo.create(adminExecutables: [self.exe]);
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) =>
        demo.tsm(args, keychain: keychain, executableDirectory: serviceBin);
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });

    // As the command line does it: the pin file, and the identity
    // primitives of the service executable's helper mode.
    demo.commandLineIdentity = true;
    final pins = TomSecretsPinFile(
      File(tomSecretsPinFile(environment: demo.environment)),
    );
    expect(await pins.all(), isEmpty);
    var r = await tsm(['start', '--unlock', '--service', serviceExe]);
    expect(r.code, 0, reason: '$r');
    // First contact: tsm pinned the key the process it started said.
    final pin = (await pins.all()).singleWhere((p) => p.runtime != null);
    expect(pin.source, TomSecretsPinSource.start);
    expect(pin.runtime, demo.runtimeDirectory);
    expect(
      r.text,
      'started\nidentity ${pin.words}\nunlocked\nidentity ${pin.words}\n',
    );
    if (!Platform.isWindows) {
      expect(pins.file.statSync().mode & 0x1ff, 0x180, reason: '0600');
    }
    r = await tsm(['start', '--service', serviceExe]);
    expect(r.text, 'already running\n');
    r = await tsm(['trust']);
    expect(r.text, contains('identity ${pin.words}\n'));
    expect(r.text, endsWith('pinned\n'));
    // After the unlock the device record's key is pinned for the host.
    expect([
      for (final p in await pins.all()) (p.host, p.runtime, p.words),
    ], contains(('demo-host', null, pin.words)));
    r = await tsm(['status']);
    expect(r.text, contains('service  running, unlocked'));

    // The default approvals: this process may read once it has a grant.
    r = await tsm([
      'allow',
      'demo-host',
      self.kind == 'script'
          ? 'script ${self.interpreter} ${self.script}'
          : 'exe ${self.exe}',
      'all',
    ]);
    expect(r.code, 0, reason: '$r');

    r = await tsm(['get', 'primary/Db/Main']);
    expect(r.code, 0, reason: '$r');
    expect(r.text, 'demo-db-pw');

    final client = await TomSecretsClient.connect(
      clientName: 'integration',
      environment: demo.environment,
    );
    addTearDown(client.close);
    final many = await client.getMany(const [
      TomSecretRequest('primary/Db/Main', field: 'UserName'),
      TomSecretRequest('team/Api/Token'),
      TomSecretRequest('team/Api/Nothing'),
    ]);
    expect(many[0].value!.text, 'demo-user');
    expect(many[1].value!.text, 'demo-api-token');
    expect(many[2].error!.kind, TomSecretsErrorKind.notFound);

    // Locked with no one attached: answered `locked` at once (a headless
    // host). With an admin attached (the app) a request waits, tells so,
    // and is answered after the unlock.
    expect((await tsm(['lock'])).code, 0);
    await expectLater(
      client.get('team/Api/Token'),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.locked,
        ),
      ),
    );
    final start = (await demo.runtime.readInfo())!['start']! as int;
    final app = await TomSecretsAdminClient.connect(
      demo.runtime,
      base64.decode((await keychain.read(tomSecretsAdminKeyHandle(start)))!),
      trust: builtService,
    );
    await app.request('subscribe');
    final progress = <TomSecretsPending>[];
    final waiting = client.get(
      'team/Api/Token',
      onProgress: (p) => progress.add(p.pending),
    );
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect((await tsm(['unlock'])).code, 0);
    expect((await waiting).text, 'demo-api-token');
    expect(progress, [TomSecretsPending.unlock]);
    await app.close();

    // tsm run, with a real child process.
    final out = File('${demo.dir}/run.out');
    final script = File('${demo.dir}/print_env.dart')
      ..writeAsStringSync(
        "import 'dart:io';\n"
        "void main() { File(r'${out.path}')"
        ".writeAsStringSync(Platform.environment['DB_PW'] ?? '-'); exit(7); }\n",
      );
    r = await demo.tsm(
      [
        'run',
        '--map',
        'DB_PW=primary/Db/Main',
        '--',
        Platform.resolvedExecutable,
        script.path,
      ],
      keychain: keychain,
      run: tsmRunInheriting,
    );
    expect(r.code, 7, reason: '$r');
    expect(out.readAsStringSync(), 'demo-db-pw');

    // Stopped: not_running, for tsm (3) and for the client.
    expect((await tsm(['stop'])).text, 'stopped\n');
    await _gone(demo);
    expect((await tsm(['get', 'primary/Db/Main'])).code, 3);
    await expectLater(
      client.get('primary/Db/Main'),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.notRunning,
        ),
      ),
    );

    // Started again (a new admin key, kept in the keychain): the same
    // client finds the new service; the grant is in the primary vault.
    r = await tsm(['start', '--unlock', '--service', serviceExe]);
    expect(r.code, 0, reason: '$r');
    expect((await client.get('primary/Db/Main')).text, 'demo-db-pw');
  });

  test('tsm settings against the real service: get prints them, set asks '
      'for the master password and refuses a wrong one, an unknown key or a '
      'wrong value before anything is sent', () async {
    // This process administers it as tsm does: not the app.
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final demo = await Demo.create(adminExecutables: [self.exe]);
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args, {String? password}) => demo.tsm(
      args,
      keychain: keychain,
      executableDirectory: serviceBin,
      password: password ?? primaryPassword,
    );
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });
    expect((await tsm(['start', '--unlock', '--service', serviceExe])).code, 0);

    var r = await tsm(['settings']);
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('refreshMinutes'));
    expect(r.text, contains('serviceLock.idleSeconds'));
    expect(r.text, contains('stores: primary, team'));
    expect(r.err, isNot(contains('Master password')));
    r = await tsm(['settings', 'get', 'refreshMinutes']);
    expect(r.text, '5\n');

    // Refused here: nothing sent, no password asked.
    r = await tsm(['settings', 'set', 'refreshMinute=9']);
    expect(r.code, 2);
    expect(r.err, contains('the settings are: serviceLock.mode'));
    expect(r.err, isNot(contains('Master password')));
    r = await tsm(['settings', 'set', 'refreshMinutes=often']);
    expect(r.code, 2);
    expect(r.err, contains('whole number 0..1440'));

    // A wrong master password: denied, nothing written.
    r = await tsm([
      'settings',
      'set',
      'refreshMinutes=9',
    ], password: 'not-the-password');
    expect(r.code, 5, reason: '$r');
    expect(r.err, contains('bad_password'));
    expect((await tsm(['settings', 'get', 'refreshMinutes'])).text, '5\n');

    r = await tsm([
      'settings',
      'set',
      'refreshMinutes=9',
      'serviceLock.idleSeconds=900',
      'servedStores=primary',
    ]);
    expect(r.code, 0, reason: '$r');
    expect(r.err, contains('Master password'));
    expect(r.text, 'settings written\nat the next unlock: servedStores\n');
    r = await tsm(['settings', '--json']);
    final device = (jsonDecode(r.text) as Map)['device'] as Map;
    expect(device['refreshMinutes'], 9);
    expect((device['serviceLock'] as Map)['idleSeconds'], 900);
    expect(device['servedStores'], ['primary']);

    // A store the primary does not list: the service's reason.
    r = await tsm(['settings', 'set', 'servedStores=primary,nowhere']);
    expect(r.code, 6, reason: '$r');
    expect(r.err, contains('reason store'));

    // The unusual-use alerts (protocol.md 7.8): a looser threshold refused
    // here, stricter ones kept by the service; `tsm alerts` only where
    // command-line approvals are on.
    r = await tsm(['settings', 'set', 'security.alerts.refusals=6']);
    expect(r.code, 2, reason: '$r');
    expect(r.err, contains('1..5'));
    r = await tsm([
      'settings',
      'set',
      'security.alerts.refusals=3',
      'security.alerts.firstUse=true',
    ]);
    expect(r.code, 0, reason: '$r');
    expect(
      (await tsm(['settings', 'get', 'security.alerts.refusals'])).text,
      '3\n',
    );
    expect(
      (await tsm(['settings', 'get', 'security.alerts.firstUse'])).text,
      'true\n',
    );
    r = await tsm(['alerts']);
    expect(r.code, isNot(0), reason: '$r');
    expect(r.err, contains('command-line approvals'));
  });

  test('tsm unlock against the real service: a .tsmx primary whose '
      'repository key this device lost is unlocked with the emergency '
      'sheet\'s key, piped, and the service keeps it (tsm_do20)', () async {
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final demo = await Demo.create(adminExecutables: [self.exe]);
    final repositoryKey = await demo.encryptPrimary();
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(
      List<String> args, {
      List<String> stdinLines = const [],
    }) => demo.tsm(
      args,
      keychain: keychain,
      executableDirectory: serviceBin,
      stdinLines: stdinLines,
      terminal: false,
    );
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });
    expect((await tsm(['start', '--service', serviceExe])).code, 0);

    var r = await tsm(
      ['--password-stdin', 'unlock'],
      stdinLines: [primaryPassword],
    );
    expect(r.code, 5, reason: '$r');
    expect(r.err, contains('reason needs_key'));
    expect(r.err, contains('--repository-key-stdin'));

    r = await tsm(
      ['--password-stdin', 'unlock', '--repository-key-stdin'],
      stdinLines: [primaryPassword, repositoryKey],
    );
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('unlocked'));

    // Kept where the service has a keychain (macOS: its own item for this
    // data directory, removed with the demo): the next unlock takes the
    // master password alone.
    if (Platform.isMacOS) {
      expect((await tsm(['lock'])).code, 0);
      r = await tsm(
        ['--password-stdin', 'unlock'],
        stdinLines: [primaryPassword],
      );
      expect(r.code, 0, reason: '$r');
    }
  });

  test('tsm resolve against the real service: a rolled-back store answered '
      'from tsm only with the master password (protocol.md 6.8)', () async {
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final demo = await Demo.create(adminExecutables: [self.exe]);
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args, {String? password}) => demo.tsm(
      args,
      keychain: keychain,
      executableDirectory: serviceBin,
      password: password ?? primaryPassword,
    );
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });
    final older = File(demo.teamPath).readAsBytesSync();
    final team = await KdbxFormat().read(
      older,
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    tomSecretsSetVaultVersion(team, 4);
    File(demo.teamPath).writeAsBytesSync(await team.save());
    expect((await tsm(['start', '--unlock', '--service', serviceExe])).code, 0);
    File(demo.teamPath).writeAsBytesSync(older);
    expect((await tsm(['reload'])).code, 0);
    expect((await tsm(['status'])).text, contains('team  rolled_back'));

    var r = await tsm([
      'resolve',
      'team',
      '--keep',
    ], password: 'not-the-password');
    expect(r.code, 5, reason: '$r');
    expect(r.err, contains('bad_password'));
    expect((await tsm(['status'])).text, contains('team  rolled_back'));

    r = await tsm(['resolve', 'team', '--keep']);
    expect(r.code, 0, reason: '$r');
    expect((await tsm(['status'])).text, contains('team  current'));
  });

  test(
    'tsm remote against the real service: enable listens, pair prints a '
    'code a manager app device pairs with, which then administers and '
    'unlocks the service over the admin link; list, revoke, disable',
    () async {
      final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
      final demo = await Demo.create(adminExecutables: [self.exe]);
      final keychain = TomInMemorySecretStore();
      Future<TsmRun> tsm(List<String> args) => demo.tsm(
        args,
        keychain: keychain,
        executableDirectory: serviceBin,
        password: primaryPassword,
      );
      addTearDown(() async {
        await tsm(['stop']);
        await _gone(demo);
      });
      expect(
        (await tsm(['start', '--unlock', '--service', serviceExe])).code,
        0,
      );

      var r = await tsm(['status']);
      expect(r.text, contains('remote   off'));
      r = await tsm(['remote', 'pair']);
      expect(r.code, 11, reason: '$r');
      expect(r.err, contains('remote_admin_off'));
      r = await tsm(['remote', 'enable', '--listen', 'nowhere']);
      expect(r.code, 2, reason: '$r');

      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = probe.port;
      await probe.close();
      final address = '127.0.0.1:$port';
      r = await tsm(['remote', 'enable', '--listen', address]);
      expect(r.code, 0, reason: '$r');
      expect(r.text, contains('remote admin listens on $address'));
      expect((await tsm(['status'])).text, contains('remote   $address  0'));

      r = await tsm(['remote', 'pair', '--json']);
      expect(r.code, 0, reason: '$r');
      final window = (jsonDecode(r.text) as Map).cast<String, Object?>();
      expect(window['address'], address);

      final appKey = await TomLinkKey.fromSeeds(
        tomSecretsRandomBytes(32),
        tomSecretsRandomBytes(64),
      );
      final paired = await tomSecretsReceiveRemoteAdminPairingAt(
        '127.0.0.1',
        port,
        code: TomSecretsPairingCode.parse(window['code']! as String),
        device: 'desk',
        linkKey: appKey.publicKey,
      );
      expect(tomSecretsIdentityWords(paired.identityKey), window['identity']);

      Future<TomSecretsAdminClient> connect() async {
        final link = await TomSecretsAdminLink.connectTo(
          '127.0.0.1',
          port,
          me: appKey,
          serviceKey: paired.linkKey,
          device: 'desk',
        );
        final admin = await TomSecretsAdminClient.overChannel(
          link,
          link.adminKey,
          identity: paired.identityKey,
          crypto: const TomSecretsPqcIdentityCrypto(),
        );
        addTearDown(admin.close);
        return admin;
      }

      final remote = await connect();
      await remote.request('lock');
      expect((await tsm(['status'])).text, contains('locked'));
      await remote.unlock(primaryPassword);
      expect((await remote.request('status'))['locked'], isFalse);

      r = await tsm(['remote', 'list']);
      expect(r.text, contains('remote admin on $address'));
      expect(r.text, contains('desk  paired '));
      r = await tsm(['remote', 'revoke', 'desk']);
      expect(r.code, 0, reason: '$r');
      await expectLater(connect(), throwsA(isA<TomSecretsLinkException>()));
      r = await tsm(['remote', 'revoke', 'desk']);
      expect(r.code, 6, reason: '$r');

      r = await tsm(['remote', 'disable']);
      expect(r.code, 0, reason: '$r');
      expect((await tsm(['status'])).text, contains('remote   off'));
    },
  );

  test('tsm pair sets a machine up through the service\'s pairing mode, '
      'then starts and unlocks the service', () async {
    // The test process administers the service it starts: a `tsm` beside
    // the service that resolves to this process's executable.
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    // tsm beside the service as this process: a copy of the service's
    // bundle where `tsm` links this process's executable (the Dart VM).
    // Nothing is ever written into that folder (tsm_d23).
    final adminExe = await _besideThisProcess(build, serviceExe, self.exe);
    final adminBin = File(adminExe).parent.path;
    final demo = await Demo.create();
    File(demo.bootstrapPath).deleteSync();
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) =>
        demo.tsm(args, keychain: keychain, executableDirectory: adminBin);
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });

    final giver = TomSecretsTrust.create('mbp');
    final code = TomSecretsPairingCode.generate();
    final window = await TomSecretsPairingWindow.open(
      addresses: [InternetAddress.loopbackIPv4],
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => TomSecretsPairingBundle(
        vaults: [
          TomSecretsPairingVault(
            name: 'primary',
            locator: 'file:${demo.primaryPath}',
            primary: true,
          ),
        ],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: (await giver.approverKey()).publicKey,
        ),
      ),
    );

    // This machine's approval link: a free port on the loopback.
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final link = '127.0.0.1:${probe.port}';
    await probe.close();
    final r = await tsm([
      'pair',
      '127.0.0.1:${window.port}',
      code.text,
      '--service',
      adminExe,
      '--device',
      'bigbeast',
      '--device-key',
      'keyfile',
      '--link',
      link,
    ]);
    expect(r.code, 0, reason: '$r');
    // The identity of the service it started, as it pinned it.
    final identity = 'identity ${(await demo.pins.all()).first.words}\n';
    expect(
      r.text,
      'paired with mbp; it gave:\n'
      '  primary (primary)  file:${demo.primaryPath}\n'
      'set up (${demo.bootstrapPath})\n'
      'approval link on $link\n'
      'started\n'
      '$identity'
      'unlocked\n'
      '$identity',
    );
    final given = await window.result;
    expect(given.receiver, 'bigbeast');
    // The giver is told where the link listens, and the service listens
    // there once unlocked.
    expect(given.receiverKeys.linkAddress, link);
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      probe.port,
    );
    socket.destroy();
    expect(
      File(demo.bootstrapPath).readAsStringSync(),
      contains('host: "bigbeast"'),
    );
    final status = await tsm(['status']);
    expect(status.text, contains('service  running, unlocked'));

    // Set up already: a second pairing is refused before anything runs.
    final again = await tsm([
      'pair',
      '127.0.0.1:${window.port}',
      code.text,
      '--service',
      adminExe,
    ]);
    expect(again.code, 5);
    expect(again.err, contains('set up already'));
  }, testOn: '!windows');

  test('tsm pair --server (protocol.md 9.8): a server\'s bundle, set up in '
      'server mode with no master password, started and unlocked without '
      'one; it takes the key file the giver writes', () async {
    // Server mode needs the identity key behind DPAPI on Windows, which a
    // session without the user's credentials (a key-based SSH logon) lacks.
    if (Platform.isWindows && !await _dpapiAnswers()) {
      markTestSkipped('DPAPI does not answer in this session');
      return;
    }
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final adminExe = await _besideThisProcess(build, serviceExe, self.exe);
    final adminBin = File(adminExe).parent.path;
    final demo = await Demo.create();
    File(demo.bootstrapPath).deleteSync();
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) => demo.tsm(
      args,
      keychain: keychain,
      executableDirectory: adminBin,
      // No master password is asked: a prompt would fail the test.
      password: null,
    );
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });

    final giver = TomSecretsTrust.create('mbp');
    final giverApprover = await giver.approverKey();
    final keyFile = 'file:${demo.dir}/${tomSecretsHostKeysPath('srv')}';
    final code = TomSecretsPairingCode.generate();
    final window = await TomSecretsPairingWindow.open(
      addresses: [InternetAddress.loopbackIPv4],
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => null,
      serverBundleFor: (_) async => TomSecretsPairingBundle(
        vaults: const [],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: giverApprover.publicKey,
        ),
        hostKeys: keyFile,
      ),
    );
    final run = tsm([
      'pair',
      '127.0.0.1:${window.port}',
      code.text,
      '--service',
      adminExe,
      '--device',
      'srv',
      '--server',
      '--accept-admin-risk',
    ]);
    // The giver writes the server's key file once the pairing is done: the
    // team vault, sealed to the server's slot key, signed by mbp.
    final given = await window.result;
    expect(given.receiverServer, isTrue);
    final sealed = await tomSecretsSealHostKeys(
      TomSecretsHostKeys(host: 'srv').withVault(
        TomSecretsVaultKeys(
          name: 'team',
          locator: 'file:${demo.teamPath}',
          password: teamPassword,
        ),
      ),
      writer: 'mbp',
      signer: giverApprover,
      serverSlot: TomSecretsSlotPublicKey.fromBase64(
        given.receiverKeys.slotKey!,
      ),
      written: DateTime.now().toUtc(),
    );
    File('${demo.dir}/${tomSecretsHostKeysPath('srv')}')
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(sealed.file);

    final r = await run;
    expect(r.code, 0, reason: '$r');
    expect(r.text, contains('paired with mbp; it gave:\n'));
    expect(r.text, contains('  its key file $keyFile\n'));
    // The pairing mode names the file with the OS's separator.
    expect(
      r.text.replaceAll(r'\', '/'),
      contains('set up (${demo.bootstrapPath.replaceAll(r'\', '/')})\n'),
    );
    expect(r.text, contains('unlocked\n'));
    expect(r.text, contains('keyfile  $keyFile  current  version 1'));
    final bootstrap = File(demo.bootstrapPath).readAsStringSync();
    // Read as the service reads it (a Windows path's backslashes are
    // escaped in the file).
    expect(
      TomSecretsBootstrap.parse(
        bootstrap,
        dataDirectory: demo.dataDirectory,
      ).hostKeys,
      keyFile,
    );
    expect(bootstrap, isNot(contains('primary:')));
    // The admin-breach warning before the pairing (protocol.md 6.11): no
    // vaults yet, the acknowledgement kept in its data directory, which the
    // service reports.
    expect(r.err, contains('(none yet: the vaults its approvers give it)'));
    expect(
      tomSecretsReadAdminRisk(demo.dataDirectory),
      containsPair('acknowledged', true),
    );
    final status = await tsm(['status']);
    expect(status.text, contains('server mode'));
    expect(status.text, contains('store    team  current'));
    expect(status.text, isNot(contains('store    primary')));
  }, testOn: 'mac-os || windows');

  test('tsm server switch (protocol.md 6.11): a server paired before server '
      'mode, made a server by its approver, switches itself, forgets the '
      'primary\'s keys and is started and unlocked again without a '
      'password, serving its key file\'s vault', () async {
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final adminExe = await _besideThisProcess(build, serviceExe, self.exe);
    final adminBin = File(adminExe).parent.path;
    final demo = await Demo.create();
    File(demo.bootstrapPath).deleteSync();
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) =>
        demo.tsm(args, keychain: keychain, executableDirectory: adminBin);
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });

    // Paired the way a machine was paired before server mode: the primary.
    final giver = TomSecretsTrust.create('mbp');
    final giverApprover = await giver.approverKey();
    final code = TomSecretsPairingCode.generate();
    final window = await TomSecretsPairingWindow.open(
      addresses: [InternetAddress.loopbackIPv4],
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => TomSecretsPairingBundle(
        vaults: [
          TomSecretsPairingVault(
            name: 'primary',
            locator: 'file:${demo.primaryPath}',
            primary: true,
          ),
        ],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: giverApprover.publicKey,
        ),
      ),
    );
    var r = await tsm([
      'pair',
      '127.0.0.1:${window.port}',
      code.text,
      '--service',
      adminExe,
      '--device',
      'srv',
      '--device-key',
      'keyfile',
    ]);
    expect(r.code, 0, reason: '$r');
    final given = await window.result;
    final containerKey = '${demo.dataDirectory}/device-settings.kdbx.key';
    expect(File(containerKey).existsSync(), isTrue);

    // Its approver makes it a server, as host.serverMode does: the record
    // marked, the key file written with the team vault.
    final credentials = Credentials(ProtectedValue.fromString(primaryPassword));
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      credentials,
    );
    final records = TomSecretsDeviceRecords(primary);
    final record = records.byDevice('srv')!;
    expect(record.outerKey, given.receiverKeys.slotKey);
    records.put(
      record.copy(serverMode: true, heldPrimary: DateTime.now().toUtc()),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    final keyFile = 'file:${demo.dir}/${tomSecretsHostKeysPath('srv')}';
    final sealed = await tomSecretsSealHostKeys(
      TomSecretsHostKeys(host: 'srv').withVault(
        TomSecretsVaultKeys(
          name: 'team',
          locator: 'file:${demo.teamPath}',
          password: teamPassword,
        ),
      ),
      writer: 'mbp',
      signer: giverApprover,
      serverSlot: TomSecretsSlotPublicKey.fromBase64(record.outerKey!),
      written: DateTime.now().toUtc(),
    );
    File('${demo.dir}/${tomSecretsHostKeysPath('srv')}')
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(sealed.file);
    expect((await tsm(['reload'])).code, 0);

    r = await tsm([
      'server',
      'switch',
      '--service',
      adminExe,
      '--accept-admin-risk',
    ]);
    expect(r.code, 0, reason: '$r');
    // The admin-breach warning (protocol.md 6.11), acknowledged by the flag
    // and kept in the data directory for its audit.
    expect(r.err, contains('Anyone who gains root or administrator rights'));
    final ack = tomSecretsReadAdminRisk(
      tomSecretsDataDirectory(environment: demo.environment),
    );
    expect(ack, containsPair('acknowledged', true));
    expect(r.text, contains('switched to server mode: $keyFile\n'));
    expect(r.text, contains('started\n'));
    expect(r.text, contains('unlocked\n'));
    expect(r.text, contains('keyfile  $keyFile  current  version 1'));
    final bootstrap = File(demo.bootstrapPath).readAsStringSync();
    // Read as the service reads it (a Windows path's backslashes are
    // escaped in the file).
    expect(
      TomSecretsBootstrap.parse(
        bootstrap,
        dataDirectory: demo.dataDirectory,
      ).hostKeys,
      keyFile,
    );
    expect(bootstrap, isNot(contains('primary:')));
    expect(bootstrap, isNot(contains('device_key:')));
    expect(File(containerKey).existsSync(), isFalse);
    final status = await tsm(['status']);
    expect(status.text, contains('server mode'));
    expect(status.text, contains('store    team  current'));
    expect(status.text, isNot(contains('store    primary')));
  }, testOn: 'mac-os');

  test('tsm pair through a GitHub relay (part-relay): the real service\'s '
      'pairing mode reaches the repository with this machine\'s own token '
      'from --token-env; the machine set up, started and unlocked', () async {
    // The pairing mode keeps this machine's token for the repository in
    // the OS keychain, which a session without one (a server over SSH)
    // lacks: a machine there is set up without a token of its own.
    // Asked under a test's name: the probe never touches the user's items.
    if (!await TomDesktopSecretStore(
      service: 'tom-secrets-manager-test',
      // The `security` items, as the probe always read: no program item
      // of a test's service is left in the login keychain.
      macSecurityCommand: true,
    ).isAvailable()) {
      markTestSkipped('no keychain answers in this session');
      return;
    }
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    // tsm beside the service as this process: a copy of the service's
    // bundle where `tsm` links this process's executable (the Dart VM).
    // Nothing is ever written into that folder (tsm_d23).
    final adminExe = await _besideThisProcess(build, serviceExe, self.exe);
    final adminBin = File(adminExe).parent.path;
    final demo = await Demo.create();
    File(demo.bootstrapPath).deleteSync();
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) =>
        demo.tsm(args, keychain: keychain, executableDirectory: adminBin);
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });

    // The repository: the fake GitHub, reached by this process directly
    // and by the service executable over HTTP on the loopback.
    const slug = 'demo-owner/demo-vaults';
    final github = FakeGitHubServer()..commitFiles(slug, {'README.md': 'x'});
    final bridge = await _serveOverHttp(github);
    addTearDown(() => bridge.close(force: true));
    final id = TomSecretsRelayId.parse('github:$slug');
    final channel = await TomSecretsGitHubRelay.withToken(
      id,
      'demo-giver-token',
      device: 'mbp',
      httpClient: github.client,
      baseUrl: FakeGitHubServer.baseUrl,
      pollInterval: const Duration(milliseconds: 50),
    ).host();
    final code = TomSecretsPairingCode(int.parse(channel.nameplate), [
      'guitar',
      'orbit',
    ]);
    final giver = TomSecretsTrust.create('mbp');
    final window = await TomSecretsPairingWindow.open(
      addresses: const [],
      relayChannel: channel,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => TomSecretsPairingBundle(
        vaults: [
          TomSecretsPairingVault(
            name: 'primary',
            locator: 'file:${demo.primaryPath}',
            primary: true,
          ),
        ],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: (await giver.approverKey()).publicKey,
        ),
      ),
    );

    demo.environmentOverrides = {'TSM_PAIR_TOKEN': 'github_pat_demo_own'};
    final r = await tsm([
      'pair',
      code.text,
      '--relay',
      'github:$slug',
      '--token-env',
      'TSM_PAIR_TOKEN',
      '--relay-api',
      'http://127.0.0.1:${bridge.port}',
      '--service',
      adminExe,
      '--device',
      'bigbeast',
      '--device-key',
      'keyfile',
    ]);
    expect(r.code, 0, reason: '$r');
    final identity = 'identity ${(await demo.pins.all()).first.words}\n';
    expect(r.err, contains('pairing through github:$slug as bigbeast'));
    expect(
      r.text,
      'paired with mbp; it gave:\n'
      '  primary (primary)  file:${demo.primaryPath}\n'
      '  a GitHub token for $slug\n'
      'set up (${demo.bootstrapPath})\n'
      'started\n'
      '$identity'
      'unlocked\n'
      '$identity',
    );
    expect((await window.result).receiver, 'bigbeast');
    // The token never went on a command line: only in the handover line.
    expect(r.err, isNot(contains('github_pat_demo_own')));
    expect(r.text, isNot(contains('github_pat_demo_own')));
    // The service read and wrote the repository through the bridge.
    expect(
      github.requestLog.where((p) => p.contains('/repos/$slug/')),
      isNotEmpty,
    );
  }, testOn: '!windows');

  test(
    'git runs tsm as git-credential-tsm against the real service: the '
    'user picks the login once, git gets it, and then without asking',
    () async {
      if (Platform.isWindows) {
        markTestSkipped('the link is a symbolic link here');
        return;
      }
      // tsm built and put beside the service, where the service knows its
      // helpers; git-credential-tsm a link to it.
      final bin = await _placeTsm(build, serviceExe);
      final link = '$bin/git-credential-tsm';
      if (FileSystemEntity.typeSync(link, followLinks: false) !=
          FileSystemEntityType.notFound) {
        File(link).deleteSync();
      }
      Link(link).createSync('$bin/tsm');

      final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
      final demo = await Demo.create(adminExecutables: [self.exe]);
      final keychain = TomInMemorySecretStore();
      Future<TsmRun> tsm(List<String> args) =>
          demo.tsm(args, keychain: keychain, executableDirectory: serviceBin);
      addTearDown(() async {
        await tsm(['stop']);
        await _gone(demo);
      });
      final r = await tsm(['start', '--unlock', '--service', serviceExe]);
      expect(r.code, 0, reason: '$r');
      final start = (await demo.runtime.readInfo())!['start']! as int;
      final app = await TomSecretsAdminClient.connect(
        demo.runtime,
        base64.decode((await keychain.read(tomSecretsAdminKeyHandle(start)))!),
        trust: builtService,
      );
      addTearDown(app.close);
      await app.request('subscribe');

      Future<String> fill() async {
        final git = await Process.start(
          'git',
          [
            '-c',
            'credential.helper=',
            '-c',
            // As `tsm integrations install git` configures it: the helper
            // `tsm`, found as git-credential-tsm on PATH, so git starts it
            // itself (an absolute path would go through the shell).
            'credential.helper=tsm',
            'credential',
            'fill',
          ],
          environment: {
            ...demo.environment,
            'GIT_TERMINAL_PROMPT': '0',
            'PATH': '$bin:${Platform.environment['PATH']}',
          },
        );
        git.stdin.write('protocol=https\nhost=git.example.com\n\n');
        await git.stdin.close();
        final out = await git.stdout.transform(utf8.decoder).join();
        await git.stderr.drain<void>();
        await git.exitCode;
        return out;
      }

      final needed = app.events.firstWhere((e) => e['op'] == 'approval_needed');
      final first = fill();
      final event = await needed;
      final identity = (event['identity']! as Map).cast<String, Object?>();
      // Measured as tsm (the link resolved), started by git.
      expect(identity['exe'], File('$bin/tsm').resolveSymbolicLinksSync());
      expect((identity['parent']! as Map)['exe'], contains('git'));
      final pick = (event['pick']! as List).cast<Map>().single;
      await app.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
        'pick': pick['entryId'],
      });
      final out = await first;
      expect(out, contains('username=demo-git-user'));
      expect(out, contains('password=demo-git-token'));
      final grants = (await app.request('grants.list'))['grants']! as List;
      expect(
        grants.map((g) => (g as Map)['subject']),
        // A helper's call is granted with who started the tool (tsm_vuln6).
        contains(startsWith('exe-from-chain ')),
      );

      var prompted = false;
      final sub = app.events.listen((e) {
        if (e['op'] == 'approval_needed') prompted = true;
      });
      expect(await fill(), contains('password=demo-git-token'));
      await sub.cancel();
      expect(prompted, isFalse);
    },
  );

  test('kubectl runs tsm kube-credential as its exec plugin against the real '
      'service: the user approves once, kubectl sends the token', () async {
    final kubectl = Platform.isWindows
        ? null
        : (Process.runSync('sh', ['-c', 'command -v kubectl']).stdout as String)
              .trim();
    if (kubectl == null || kubectl.isEmpty) {
      markTestSkipped('kubectl is not installed here');
      return;
    }
    final bin = await _placeTsm(build, serviceExe);
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final demo = await Demo.create(adminExecutables: [self.exe]);
    final keychain = TomInMemorySecretStore();
    Future<TsmRun> tsm(List<String> args) =>
        demo.tsm(args, keychain: keychain, executableDirectory: serviceBin);
    addTearDown(() async {
      await tsm(['stop']);
      await _gone(demo);
    });
    final r = await tsm(['start', '--unlock', '--service', serviceExe]);
    expect(r.code, 0, reason: '$r');
    final start = (await demo.runtime.readInfo())!['start']! as int;
    final app = await TomSecretsAdminClient.connect(
      demo.runtime,
      base64.decode((await keychain.read(tomSecretsAdminKeyHandle(start)))!),
      trust: builtService,
    );
    addTearDown(app.close);
    await app.request('subscribe');

    // A Kubernetes API server that answers /version for its token only,
    // over TLS: kubectl runs an exec plugin only for an https server.
    final seen = <String?>[];
    final serverCert = tomSecretsGenerateCertificate(commonName: '127.0.0.1');
    final api = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      SecurityContext()
        ..useCertificateChainBytes(utf8.encode(serverCert.certificatePem))
        ..usePrivateKeyBytes(utf8.encode(serverCert.privateKeyPem)),
    );
    addTearDown(() => api.close(force: true));
    api.listen((request) async {
      final auth = request.headers.value('authorization');
      seen.add(auth);
      request.response.headers.contentType = ContentType.json;
      if (auth == 'Bearer demo-api-token') {
        request.response.write(
          jsonEncode({'major': '1', 'minor': '31', 'gitVersion': 'v1.31.0'}),
        );
      } else {
        request.response.statusCode = 401;
        request.response.write(jsonEncode({'kind': 'Status', 'code': 401}));
      }
      await request.response.close();
    });
    final kubeconfig = File('${demo.dir}/kubeconfig')
      ..writeAsStringSync("""
apiVersion: v1
kind: Config
clusters:
- name: demo
  cluster:
    server: https://127.0.0.1:${api.port}
    insecure-skip-tls-verify: true
users:
- name: demo
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: $bin/tsm
      args: [kube-credential, team/Api/Token]
      interactiveMode: Never
contexts:
- name: demo
  context: {cluster: demo, user: demo}
current-context: demo
""");
    Future<ProcessResult> version() => Process.run(kubectl, [
      '--kubeconfig',
      kubeconfig.path,
      'get',
      '--raw',
      '/version',
    ], environment: demo.environment);

    final needed = app.events.firstWhere((e) => e['op'] == 'approval_needed');
    final first = version();
    final event = await Future.any([
      needed,
      first.then<Map<String, Object?>>(
        (out) => fail(
          'kubectl ended before any approval: ${out.exitCode}\n'
          '${out.stdout}\n${out.stderr}',
        ),
      ),
    ]);
    final identity = (event['identity']! as Map).cast<String, Object?>();
    expect(identity['exe'], File('$bin/tsm').resolveSymbolicLinksSync());
    expect((identity['parent']! as Map)['exe'], contains('kubectl'));
    await app.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    final out = await first;
    expect(out.exitCode, 0, reason: '${out.stdout}\n${out.stderr}');
    expect(out.stdout, contains('v1.31.0'));
    expect(seen, contains('Bearer demo-api-token'));
  });
}

/// tsm built (`dart build cli`) and put beside the service [serviceExe],
/// where the service knows its helpers; answers that folder.
Future<String> _placeTsm(Directory build, String serviceExe) async {
  final tsmOut = Directory('${build.path}/tsm_out');
  if (!File('${tsmOut.path}/bundle/bin/tsm').existsSync()) {
    final built = await Process.run(Platform.resolvedExecutable, [
      'build',
      'cli',
      '--target',
      'bin/tsm.dart',
      '-o',
      tsmOut.path,
    ]);
    expect(built.exitCode, 0, reason: '${built.stdout}\n${built.stderr}');
  }
  final bin = File(serviceExe).parent.path;
  // Replaced, never written through: a file being run cannot be opened for
  // writing (Linux: text file busy), and a link would be followed onto
  // its target (a link to the Dart VM once wrote tsm over the SDK's dartvm,
  // tsm_d23). The link itself is deleted.
  final placed = '$bin/tsm';
  tsmRefuseSdkTarget(placed);
  if (FileSystemEntity.typeSync(placed, followLinks: false) !=
      FileSystemEntityType.notFound) {
    File(placed).deleteSync();
  }
  File('${tsmOut.path}/bundle/bin/tsm').copySync(placed);
  Process.runSync('chmod', ['755', '$bin/tsm']);
  final lib = Directory('${tsmOut.path}/bundle/lib');
  if (lib.existsSync()) {
    for (final f in lib.listSync().whereType<File>()) {
      f.copySync(
        '${File(serviceExe).parent.parent.path}/lib/'
        '${f.uri.pathSegments.last}',
      );
    }
  }
  return bin;
}

/// The service of [serviceExe] copied with its bundle into a folder of its
/// own, with `tsm` beside it a link to [exe] (this process's executable,
/// the Dart VM under `dart test`): the service then admits this process as
/// the `tsm` beside it. Made once per [build]; answers the copy's service
/// executable. Nothing writes into this folder after: a write to its `tsm`
/// would go through the link into the Dart SDK (tsm_d23).
Future<String> _besideThisProcess(
  Directory build,
  String serviceExe,
  String exe,
) async {
  final bundle = File(serviceExe).parent.parent;
  final copy = Directory('${build.path}/as_this_process/bundle');
  final copied = '${copy.path}/bin/${File(serviceExe).uri.pathSegments.last}';
  if (File(copied).existsSync()) return copied;
  for (final e in bundle.listSync(recursive: true)) {
    final relative = e.path.substring(bundle.path.length + 1);
    final target = '${copy.path}/$relative';
    // Only the service and its libraries: never a tsm placed beside it.
    final name = relative.split(RegExp(r'[/\\]')).last;
    if (name.startsWith('tsm') || name.contains('credential-tsm')) {
      continue;
    }
    if (e is Directory) {
      Directory(target).createSync(recursive: true);
    } else if (e is File) {
      File(target).parent.createSync(recursive: true);
      e.copySync(target);
    }
  }
  if (!Platform.isWindows) Process.runSync('chmod', ['755', copied]);
  // `tsm` beside the service, as the service looks for it (tsm.exe on
  // Windows).
  Link(
    '${copy.path}/bin/tsm${Platform.isWindows ? '.exe' : ''}',
  ).createSync(exe);
  return copied;
}

/// Whether DPAPI protects a secret in this session.
Future<bool> _dpapiAnswers() async {
  final dir = Directory.systemTemp.createTempSync('tsm_dpapi');
  try {
    await const TomSecretsDpapiIdentityStore().seal(
      Uint8List.fromList(List.filled(32, 7)),
      File('${dir.path}/probe'),
    );
    return true;
  } on TomSecretsIdentityKeyUnavailable {
    return false;
  } finally {
    dir.deleteSync(recursive: true);
  }
}

/// Waits until the service's runtime files are gone.
Future<void> _gone(Demo demo) async {
  final info = File('${demo.runtimeDirectory}/service.json');
  for (var i = 0; i < 100 && info.existsSync(); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
}

/// [github] served over HTTP on the loopback, so another process reaches it
/// as its GitHub API (`--relay-api`).
Future<HttpServer> _serveOverHttp(FakeGitHubServer github) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    final body = await request.fold<List<int>>([], (a, b) => a..addAll(b));
    final forwarded = http.Request(
      request.method,
      Uri.parse('${FakeGitHubServer.baseUrl}${request.uri}'),
    )..bodyBytes = body;
    request.headers.forEach((name, values) {
      if (name != 'host' && name != 'content-length') {
        forwarded.headers[name] = values.join(', ');
      }
    });
    final answer = github.handle(forwarded);
    request.response.statusCode = answer.statusCode;
    answer.headers.forEach((name, value) {
      if (name != 'content-length' && name != 'transfer-encoding') {
        request.response.headers.set(name, value);
      }
    });
    request.response.add(answer.bodyBytes);
    await request.response.close();
  });
  return server;
}
