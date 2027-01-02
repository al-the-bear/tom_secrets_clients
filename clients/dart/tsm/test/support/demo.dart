// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A demo installation for tsm's tests: a primary vault naming a team vault,
/// both `file:` vaults under demo keys, a bootstrap in a scratch data
/// directory, a runtime directory; tsm run over captured input and output.
/// Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_kdbx_store/tom_kdbx_store.dart'
    show KdbxArgon2, KdbxArgon2Type;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

/// The primary's demo master password.
const primaryPassword = 'primary-demo-pw';

/// The team vault's demo password.
const teamPassword = 'team-demo-pw';

/// When the demo AWS session keys expire.
final demoAwsExpiry = DateTime.utc(2031, 6, 1, 12, 30);

/// The floor's Argon2id (`tomSecretsKdfFloor`), the lightest a vault may
/// have, so a test opens a vault quickly.
const testArgon2 = KdbxArgon2(
  type: KdbxArgon2Type.argon2id,
  memory: 19 << 20,
  iterations: 2,
);

/// Allows every value (tsm's tests are not of the allow list).
final class AllowAll
    implements
        TomSecretsAccessPolicy,
        TomSecretsGenerationPolicy,
        TomSecretsEntryRequestPolicy {
  /// The policy.
  const AllowAll();

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async => [
    for (final _ in batch.items) const TomSecretsAccessAllowed(),
  ];

  @override
  Future<TomSecretsAccess> decideGeneration(
    TomSecretsAccessBatch batch,
    TomSecretsGenerationAsk ask,
  ) async => const TomSecretsAccessAllowed();

  @override
  Future<TomSecretsAccess> decideEntryRequest(
    TomSecretsAccessBatch batch, {
    required String reference,
    required String store,
  }) async => const TomSecretsAccessAllowed();
}

/// An idle source that is never idle: the in-process service of a test
/// does not lock because the machine's user is away.
final class _NeverIdle implements TomSecretsIdleSource {
  const _NeverIdle();

  @override
  Future<Duration?> idleTime() async => Duration.zero;
}

/// The identity of this process, for TCP runs on Linux and macOS.
final class SelfMeasurer implements TomSecretsPeerMeasurer {
  /// The measurer.
  const SelfMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async =>
      TomSecretsPeerMeasured(tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!));
}

void _add(KdbxFile file, String group, String title, Map<String, String> f) {
  final parent =
      file.body.rootGroup.groups
          .where((g) => g.name.get() == group)
          .firstOrNull ??
      file.createGroup(parent: file.body.rootGroup, name: group);
  final entry = KdbxEntry.create(file, parent)
    ..setString(KdbxKeyCommon.TITLE, PlainValue(title));
  for (final MapEntry(:key, :value) in f.entries) {
    entry.setString(
      KdbxKey(key),
      key == 'Password' ? ProtectedValue.fromString(value) : PlainValue(value),
    );
  }
  parent.addEntry(entry);
}

/// The output of one tsm run.
final class TsmRun {
  /// What it wrote and its exit [code].
  TsmRun(this.code, this.out, this.err);

  /// The exit code.
  final int code;

  /// Standard output, as bytes.
  final Uint8List out;

  /// Standard error.
  final String err;

  /// Standard output as text.
  String get text => utf8.decode(out);

  @override
  String toString() => 'TsmRun($code, out: "$text", err: "$err")';
}

/// A demo installation in a temporary directory (the system's: a Unix
/// socket path is limited to 104 bytes on macOS).
final class Demo {
  Demo._(this.dir);

  /// Makes the vaults and the bootstrap.
  static Future<Demo> create({List<String> adminExecutables = const []}) async {
    final dir = Directory.systemTemp.createTempSync('tsm');
    addTearDown(() {
      // A service started for this installation kept its identity key and
      // its own item in the login keychain (macOS): removed with it.
      tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
      return deleteWhenFree(dir);
    });
    final demo = Demo._(dir.path);
    // The tests' own admin connections (beside tsm's) pin the service they
    // started as it presents itself.
    TomSecretsServiceTrust.fallbackIdentity ??= TomSecretsIdentityTrust(
      pins: TomSecretsMemoryPins(),
      crypto: const TomSecretsPqcIdentityCrypto(),
      pinOnFirstUse: true,
    );
    final team = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(teamPassword)),
      'team',
      argon2: testArgon2,
    );
    _add(team, 'Api', 'Token', {'Password': 'demo-api-token'});
    // A login git's credential helper finds by its host.
    _add(team, 'Code', 'Example git', {
      'URL': 'https://git.example.com',
      'UserName': 'demo-git-user',
      'Password': 'demo-git-token',
    });
    // A registry login docker-credential-tsm finds by its host.
    _add(team, 'Code', 'Registry', {
      'URL': 'https://ghcr.io',
      'UserName': 'demo-docker-user',
      'Password': 'demo-docker-token',
    });
    // AWS keys (an api-token): temporary ones with a session token and an
    // expiry, and long-lived ones.
    _add(team, 'Cloud', 'AWS session', {
      'tsm.type': 'api-token',
      'UserName': 'AKIADEMOSESSION',
      'Password': 'demo-aws-secret',
      'SessionToken': 'demo-aws-session-token',
    });
    final session = team.body.rootGroup.groups
        .firstWhere((g) => g.name.get() == 'Cloud')
        .entries
        .single;
    session.times.expires.set(true);
    session.times.expiryTime.set(demoAwsExpiry);
    _add(team, 'Cloud', 'AWS static', {
      'tsm.type': 'api-token',
      'UserName': 'AKIADEMOSTATIC',
      'Password': 'demo-aws-static-secret',
    });
    final logo = KdbxEntry.create(team, team.body.rootGroup)
      ..setString(KdbxKeyCommon.TITLE, PlainValue('Logo'))
      ..setString(const KdbxKey('tsm.key'), PlainValue('demo.logo'));
    team.body.rootGroup.addEntry(logo);
    await File(demo.teamPath).writeAsBytes(await team.save());

    final primary = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(primaryPassword)),
      'primary',
      argon2: testArgon2,
    );
    _add(primary, 'Db', 'Main', {
      'Password': 'demo-db-pw',
      'UserName': 'demo-user',
    });
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: 'file:${demo.teamPath}',
        password: teamPassword,
      ),
    );
    await File(demo.primaryPath).writeAsBytes(await primary.save());
    Directory(demo.dataDirectory).createSync();
    File(demo.bootstrapPath).writeAsStringSync(
      'primary: file:${demo.primaryPath}\n'
      'device_key: keyfile\n'
      // The identity key in its file: no keychain item for a demo.
      'identity_key: file\n'
      'runtime_dir: ${demo.runtimeDirectory}\n'
      'host: demo-host\n'
      '${adminExecutables.isEmpty ? '' : 'admin_executables:\n${[for (final e in adminExecutables) '  - $e\n'].join()}'}',
    );
    return demo;
  }

  /// **[C]** Adds a typed certificate entry [title] to the vault file of
  /// [store] (`team`), before the service starts; answers it.
  Future<TomSecretsGeneratedCertificate> addCertificate(
    String store,
    String title,
  ) async {
    final path = store == 'team' ? teamPath : primaryPath;
    final credentials = Credentials(
      ProtectedValue.fromString(
        store == 'team' ? teamPassword : primaryPassword,
      ),
    );
    final file = await KdbxFormat().read(
      File(path).readAsBytesSync(),
      credentials,
    );
    final cert = tomSecretsGenerateCertificate(commonName: 'web.example');
    final entry = KdbxEntry.create(file, file.body.rootGroup)
      ..setString(KdbxKeyCommon.TITLE, PlainValue(title));
    file.body.rootGroup.addEntry(entry);
    tomSecretsWriteCertificate(
      entry,
      certificatePem: cert.certificatePem,
      privateKeyPem: cert.privateKeyPem,
    );
    File(path).writeAsBytesSync(await file.save());
    return cert;
  }

  /// **[D]** Adds entry [title] with [fields] to [store]'s vault (`team`
  /// or the primary), in group [group]; before the service starts.
  Future<void> addEntry(
    String store,
    String group,
    String title,
    Map<String, String> fields, {
    String password = '',
  }) async {
    final path = store == 'team' ? teamPath : primaryPath;
    final file = await KdbxFormat().read(
      File(path).readAsBytesSync(),
      Credentials(
        ProtectedValue.fromString(
          store == 'team' ? teamPassword : primaryPassword,
        ),
      ),
    );
    final parent =
        file.body.rootGroup.groups
            .where((g) => g.name.get() == group)
            .firstOrNull ??
        file.createGroup(parent: file.body.rootGroup, name: group);
    final entry = KdbxEntry.create(file, parent)
      ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
      ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(password));
    for (final MapEntry(:key, :value) in fields.entries) {
      entry.setString(KdbxKey(key), PlainValue(value));
    }
    parent.addEntry(entry);
    File(path).writeAsBytesSync(await file.save());
  }

  /// Moves the primary vault under outer encryption (`primary.kdbx.tsmx`,
  /// format 1) with a new repository key, which it answers, and names it
  /// in the bootstrap; before the service starts.
  Future<String> encryptPrimary() async {
    final key = TomSecretsRepositoryKey.generate().toBase64();
    final locator = 'file:$dir/primary.kdbx.tsmx';
    final primary = await KdbxFormat().read(
      File(primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    File('$dir/primary.kdbx.tsmx').writeAsBytesSync(
      await tomSecretsEncodeStored(locator, primary, outerKey: key),
    );
    File(primaryPath).deleteSync();
    final bootstrap = File(bootstrapPath);
    bootstrap.writeAsStringSync(
      bootstrap.readAsStringSync().replaceFirst(
        'primary: file:$primaryPath\n',
        'primary: $locator\n',
      ),
    );
    return key;
  }

  /// The directory.
  final String dir;

  /// The primary vault's file.
  String get primaryPath => '$dir/primary.kdbx';

  /// The team vault's file.
  String get teamPath => '$dir/team.kdbx';

  /// The data directory (`TSM_DATA_DIR`).
  String get dataDirectory => '$dir/data';

  /// The bootstrap file in it.
  String get bootstrapPath => '$dataDirectory/bootstrap.yaml';

  /// The runtime directory (`TSM_RUNTIME_DIR`).
  String get runtimeDirectory => '$dir/run';

  /// The runtime directory as the admin side reads it.
  TomSecretsRuntime get runtime =>
      TomSecretsRuntime(runtimeDirectory, transport: transport);

  /// The transport of this OS.
  TomSecretsTransport get transport =>
      Platform.isWindows ? TomSecretsTransport.tcp : TomSecretsTransport.unix;

  /// The pins of this installation's tsm runs.
  final TomSecretsMemoryPins pins = TomSecretsMemoryPins();

  /// Whether a service tsm has not met is pinned as it presents itself: the
  /// tests start their service in this process, not with `tsm start`,
  /// which is where tsm pins it.
  bool pinOnFirstUse = true;

  /// Whether tsm checks the service's identity as the command line does:
  /// with the pin file in its configuration directory and the service
  /// executable's helper mode (the integration suite, with the built
  /// service).
  bool commandLineIdentity = false;

  /// What tsm checks the service's identity key with: the real primitives
  /// over [pins].
  TomSecretsIdentityTrust get identityTrust => TomSecretsIdentityTrust(
    pins: pins,
    crypto: const TomSecretsPqcIdentityCrypto(),
    pinOnFirstUse: pinOnFirstUse,
  );

  /// Variables a test adds to tsm's environment (`HOME`, `PATH`).
  Map<String, String> environmentOverrides = const {};

  /// The environment tsm runs with.
  Map<String, String> get environment => {
    ...Platform.environment,
    'TSM_RUNTIME_DIR': runtimeDirectory,
    'TSM_DATA_DIR': dataDirectory,
    // Where tsm's own pin file is (never the user's).
    'TSM_CONFIG_DIR': '$dir/config',
    ...environmentOverrides,
  };

  /// Starts the service in this process (the in-process half of the tests;
  /// the integration suite starts the binary).
  Future<TomSecretsService> startInProcess({
    required Uint8List adminKey,
    TomSecretsAccessPolicy? policy = const AllowAll(),
    Set<String>? helperExecutables,
    TomSecretStore? keychain,
    http.Client? githubClient,
    String githubBaseUrl = 'https://api.github.com',
    // Derived credentials (protocol.md 5.2): the fake STS and GitHub.
    http.Client? deriveClient,
    Uri? stsEndpoint,
  }) async {
    final service = await TomSecretsService.launch(
      TomSecretsServiceConfig(
        runtime: TomSecretsRuntime(runtimeDirectory, transport: transport),
        bootstrap: await TomSecretsBootstrap.read(bootstrapPath),
        adminKey: adminKey,
        policy: policy,
        host: 'demo-host',
        // The ssh-agent's pipe is one name per Windows machine: each demo
        // has its own, as test files run side by side.
        agentPipe:
            '${TomSecretsRuntime.agentPipe}-${dir.split(RegExp(r'[\\/]')).last}',
        helperExecutables: helperExecutables,
        keychain: keychain,
        githubClient: githubClient,
        githubBaseUrl: githubBaseUrl,
        deriveClient: deriveClient,
        stsEndpoint: stsEndpoint,
        // Server mode with the tests' identity key, which is a file.
        serverModeIdentityFile: true,
        authDelay: (n) => Duration(milliseconds: 10 * n),
        idleSource: const _NeverIdle(),
        peerMeasurer:
            transport == TomSecretsTransport.tcp && !Platform.isWindows
            ? const SelfMeasurer()
            : null,
      ),
    );
    addTearDown(service.stop);
    return service;
  }

  /// Runs tsm with [args]: [keychain] (null: none answers), [stdinLines]
  /// for `--password-stdin` and `approve -`, [password] for the terminal
  /// prompt, [run] for `tsm run`'s command.
  Future<TsmRun> tsm(
    List<String> args, {
    TomSecretStore? keychain,
    List<String> stdinLines = const [],
    String? password = primaryPassword,
    Map<String, String> secrets = const {},
    bool terminal = true,
    Future<int> Function(List<String>, Map<String, String>)? run,
    String executableDirectory = '/nonexistent',
    DateTime Function()? clock,
    TomSecretsEndpointInspector endpointInspector =
        const TomSecretsSystemEndpointInspector(),
    TomSecretsIdentityTrust? identity,
  }) async {
    final out = BytesBuilder();
    final err = StringBuffer();
    final lines = [...stdinLines];
    var prompts = 0;
    final code = await tsmMain(
      args,
      TsmIo(
        writeOut: out.add,
        err: err,
        readSecret: (prompt) async {
          prompts++;
          err.write(prompt);
          for (final MapEntry(:key, :value) in secrets.entries) {
            if (prompt.startsWith(key)) return value;
          }
          return password;
        },
        readLine: () async => lines.isEmpty ? null : lines.removeAt(0),
        stdinIsTerminal: () => terminal,
        environment: environment,
        keychain: () async => keychain,
        executableDirectory: executableDirectory,
        runCommand: run ?? (command, env) async => 0,
        // A command of the demo that exists nowhere is found in the demo's
        // own bin folder, so the tests' fake commands run.
        resolveCommand: (name, env, cwd) =>
            tsmResolveCommand(name, Platform.environment, cwd) ??
            '/demo/bin/$name',
        endpointInspector: endpointInspector,
        identity: identity ?? (commandLineIdentity ? null : identityTrust),
        // No system install is taken from the machine the tests run on.
        systemInstall: () => null,
        userInstall: () => null,
        clock: clock,
      ),
    );
    passwordPrompts = prompts;
    return TsmRun(code, out.takeBytes(), err.toString());
  }

  /// Runs tsm as `git-credential-tsm` with [args], git's [input] lines on
  /// standard input.
  Future<TsmRun> gitCredential(List<String> args, List<String> input) async {
    final out = BytesBuilder();
    final err = StringBuffer();
    final lines = [...input];
    final code = await tsmGitCredential(
      args,
      TsmIo(
        writeOut: out.add,
        err: err,
        readSecret: (_) async => null,
        readLine: () async => lines.isEmpty ? null : lines.removeAt(0),
        environment: environment,
        keychain: () async => null,
        executableDirectory: '/nonexistent',
        runCommand: (command, env) async => 0,
      ),
    );
    return TsmRun(code, out.takeBytes(), err.toString());
  }

  /// **[C]** Runs tsm as `docker-credential-tsm` with [args], Docker's
  /// [input] on standard input.
  Future<TsmRun> dockerCredential(
    List<String> args, [
    List<String> input = const [],
  ]) async {
    final out = BytesBuilder();
    final err = StringBuffer();
    final lines = [...input];
    final code = await tsmDockerCredential(
      args,
      TsmIo(
        writeOut: out.add,
        err: err,
        readSecret: (_) async => null,
        readLine: () async => lines.isEmpty ? null : lines.removeAt(0),
        environment: environment,
        keychain: () async => null,
        executableDirectory: '/nonexistent',
        runCommand: (command, env) async => 0,
      ),
    );
    return TsmRun(code, out.takeBytes(), err.toString());
  }

  /// **[D]** Runs tsm as `office-credential-tsm` with [args], the office
  /// application's JSON [input] on standard input.
  Future<TsmRun> officeCredential(List<String> args, [String? input]) async {
    final out = BytesBuilder();
    final err = StringBuffer();
    final lines = [?input];
    final code = await tsmOfficeCredential(
      args,
      TsmIo(
        writeOut: out.add,
        err: err,
        readSecret: (_) async => null,
        readLine: () async => lines.isEmpty ? null : lines.removeAt(0),
        environment: environment,
        keychain: () async => null,
        executableDirectory: '/nonexistent',
        runCommand: (command, env) async => 0,
      ),
    );
    return TsmRun(code, out.takeBytes(), err.toString());
  }

  /// How often the last [tsm] run asked for the password on the terminal.
  int passwordPrompts = 0;
}

/// Deletes [dir], retrying while Windows still holds a file in it (a
/// service process that answered `shutdown` keeps its files until it has
/// exited).
Future<void> deleteWhenFree(Directory dir) async {
  for (var attempt = 0; ; attempt++) {
    if (!dir.existsSync()) return;
    try {
      dir.deleteSync(recursive: true);
      return;
    } on FileSystemException {
      if (attempt >= 100) rethrow;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
  }
}
