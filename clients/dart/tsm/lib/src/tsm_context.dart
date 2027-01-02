// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What every tsm command shares: its input and output, the runtime
/// directory, the admin connection (the admin key from the keychain, else
/// from the runtime directory where no keychain answers, else a `claim`
/// with the master password, DP-22), the exit codes, and the way errors are
/// told.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_core_storage/settings.dart' show TomSecretStoreException;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'tsm_io.dart';

/// The file in the runtime directory that holds the admin key of the
/// running service where no keychain answers (a server over SSH): written by
/// the tsm that started the service, removed when it stops. The runtime
/// directory is the user's alone (0700, on Linux tmpfs); the file is 0600.
/// The key alone administers nothing: the service also checks that the
/// program asking is its own tsm or the app (protocol.md 6.1).
const String tsmRuntimeAdminKeyFile = 'admin-key';

/// The admin key file in [runtimeDirectory].
String tsmRuntimeAdminKeyPath(String runtimeDirectory) =>
    '$runtimeDirectory${Platform.pathSeparator}$tsmRuntimeAdminKeyFile';

/// Keeps [key], the admin key of the service started at [start], in the
/// runtime directory: created empty, made the user's alone, then written.
Future<void> tsmWriteRuntimeAdminKey(
  String runtimeDirectory,
  int start,
  Uint8List key,
) async {
  final path = tsmRuntimeAdminKeyPath(runtimeDirectory);
  final tmp = File('$path.tmp');
  if (tmp.existsSync()) tmp.deleteSync();
  tmp.createSync(recursive: true);
  if (!Platform.isWindows) await Process.run('chmod', ['600', tmp.path]);
  tmp.writeAsStringSync(
    jsonEncode({'start': start, 'key': base64.encode(key)}),
    flush: true,
  );
  tmp.renameSync(path);
}

/// The admin key the runtime directory keeps for the service started at
/// [start], or null (none, another start's, unreadable).
Uint8List? tsmReadRuntimeAdminKey(String runtimeDirectory, int start) {
  final file = File(tsmRuntimeAdminKeyPath(runtimeDirectory));
  try {
    final json = jsonDecode(file.readAsStringSync());
    if (json is! Map || json['start'] != start) return null;
    return base64.decode(json['key'] as String);
  } on Object {
    return null;
  }
}

/// tsm's exit codes (part-clients): scripts can tell the cases apart.
abstract final class TsmExit {
  /// Success (for `run`, the command's own code).
  static const int ok = 0;

  /// **[D]** `tsm request --state`: a field of the entry is still empty.
  static const int empty = 1;

  /// A usage error.
  static const int usage = 2;

  /// The exit code of an error [kind] (protocol.md 10, or `not_running`).
  static int of(String kind) => switch (kind) {
    'not_running' => 3,
    'locked' => 4,
    'denied' => 5,
    'not_found' => 6,
    'ambiguous' => 7,
    'malformed' => 8,
    'timeout' || 'rate_limited' => 9,
    'unsupported' => 10,
    // The admin endpoint is not this user's service, or not one this
    // program knows: nothing was sent.
    'service_untrusted' || 'service_impostor' => 12,
    // The service presents another identity key than the one pinned.
    'service_key_changed' => 13,
    _ => 11, // internal, needs_unlock, unavailable, offline, token_expired
  };
}

/// A failure a command reports: its message on standard error and [code].
final class TsmFailure implements Exception {
  /// A failure with exit [code] and [message].
  TsmFailure(this.code, this.message);

  /// A usage error.
  factory TsmFailure.usage(String message) =>
      TsmFailure(TsmExit.usage, message);

  /// The exit code.
  final int code;

  /// What went wrong.
  final String message;

  @override
  String toString() => 'TsmFailure($code): $message';
}

/// The context of one tsm invocation.
final class TsmContext {
  /// A context over [io].
  TsmContext(this.io);

  /// The input and output.
  final TsmIo io;

  /// Whether passwords are read from standard input (`--password-stdin`).
  bool passwordFromStdin = false;

  /// The realm every reference of this call is read in (`--realm`, else
  /// `TSM_REALM`; protocol.md 4.8), or null: as each reference names it.
  String? realm;

  /// **[D]** Whether the admin requests of this call name [realm]
  /// (protocol.md 6.15): its requests then go to that realm's engine. Off
  /// for the commands whose own `--realm` names something else (a server's
  /// realm, the name of a realm to pair into).
  bool adminInRealm = true;

  /// The key file given (`--key-file`), with the master password.
  List<int>? keyFile;

  /// The exit code `tsm run` ends with, which may exceed what a tool
  /// result carries; the command line exits with it.
  int? processExitCode;

  String? _password;

  /// The service executable a command named (`--service`), which the
  /// check of who answers on the admin endpoint then expects too.
  String? namedService;

  /// The check an admin connection runs before it sends anything
  /// (protocol.md 6.0): the service expected is the one beside tsm, the
  /// one `TSM_SERVICE` names, or [namedService].
  TomSecretsServiceTrust get serviceTrust => TomSecretsServiceTrust(
    executables: tomSecretsExpectedServiceExecutables(
      // From its source: no service beside the Dart VM is expected (the
      // SDK's bin/ is never looked in), only TSM_SERVICE and the installs.
      ownExecutable: switch (io.executableDirectory) {
        final dir? => '$dir${Platform.pathSeparator}tsm',
        null => tsmNoExecutable,
      },
      environment: io.environment,
      configured: [?namedService],
      systemInstall: io.systemInstall,
      userInstall: io.userInstall,
    ),
    inspector: io.endpointInspector,
    identity: identityTrust,
  );

  TomSecretsIdentityTrust? _identityTrust;
  TomSecretsIdentityHelper? _helper;

  /// What the service's identity key is checked with (protocol.md 6.1):
  /// the pins in the file tsm shares with the app, and the two primitives
  /// run by the service executable's helper mode (tsm links no
  /// post-quantum code).
  TomSecretsIdentityTrust get identityTrust =>
      io.identity ??
      (_identityTrust ??= TomSecretsIdentityTrust(
        pins: TomSecretsPinFile(
          File(tomSecretsPinFile(environment: io.environment)),
        ),
        crypto: _HelperCrypto(this),
      ));

  /// The pins.
  TomSecretsServicePins get pins => identityTrust.pins;

  /// The helper mode of the service executable expected: the one named
  /// (`--service`, `TSM_SERVICE`), else the one beside tsm.
  TomSecretsIdentityHelper get _identityHelper {
    final found = _helper;
    if (found != null) return found;
    final executable = serviceTrust.expected
        .where((e) => File(e).existsSync())
        .firstOrNull;
    if (executable == null) {
      throw TsmFailure(
        TsmExit.of(tomSecretsServiceUntrusted),
        'no service executable to check the service\'s identity with: it is '
        'expected beside tsm; name it in TSM_SERVICE',
      );
    }
    return _helper = TomSecretsIdentityHelper(
      executable,
      environment: io.environment,
    );
  }

  /// **[D]** One request of the service executable's helper mode answered
  /// (`release.keygen`, `release.sign`, `release.hash`; protocol.md 6.31):
  /// tsm links no post-quantum code and hashes no folder as the service
  /// does. A process of its own, ended after the answer. Throws
  /// [TsmFailure] for a refusal.
  Future<Map<String, Object?>> helperAsk(Map<String, Object?> request) async {
    final executable = serviceTrust.expected
        .where((e) => File(e).existsSync())
        .firstOrNull;
    if (executable == null) {
      throw TsmFailure(
        TsmExit.of('unavailable'),
        'no service executable beside tsm to sign with: name it in '
        'TSM_SERVICE',
      );
    }
    final process = await Process.start(
      executable,
      const [tomSecretsIdentityHelperArgument],
      environment: io.environment,
    );
    final stderrDone = process.stderr.drain<void>();
    process.stdin
      ..writeln(jsonEncode({tomSecretsIdentityHelperHandover: 1}))
      ..writeln(jsonEncode(request));
    await process.stdin.close();
    final lines = await process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .toList();
    await process.exitCode;
    await stderrDone;
    final answer = lines.isEmpty ? null : jsonDecode(lines.first);
    if (answer is! Map || answer['error'] != null) {
      throw TsmFailure(
        TsmExit.of('unavailable'),
        'the service executable refused ${request['op']}: '
        '${answer is Map ? answer['error'] : 'no answer'}',
      );
    }
    return answer.cast<String, Object?>();
  }

  /// Ends what this invocation started (the identity helper).
  Future<void> close() async {
    await _helper?.close();
    _helper = null;
  }

  /// Pins the identity key the service this invocation started said on its
  /// standard output (first contact, protocol.md 6.1); answers its words.
  Future<String> pinStarted(List<int> identity) async {
    await pins.pin(
      identityTrust.host,
      runtime.directory,
      identity,
      TomSecretsPinSource.start,
    );
    return tomSecretsIdentityWords(identity);
  }

  /// The runtime directory (`TSM_RUNTIME_DIR`, else protocol.md 3.1): the
  /// first candidate holding the admin endpoint, else the first, where the
  /// service tsm starts binds.
  TomSecretsRuntime get runtime => TomSecretsRuntime.current(
    environment: io.environment,
    lookFor: TomSecretsEndpointKind.admin,
  );

  /// The master password: asked once per invocation (on the terminal
  /// without echo, or as the first line of standard input with
  /// `--password-stdin`).
  Future<String> password() async {
    if (_password != null) return _password!;
    final text = passwordFromStdin
        ? await io.readLine()
        : await io.readSecret('Master password: ');
    if (text == null || text.isEmpty) {
      throw TsmFailure.usage(
        passwordFromStdin
            ? 'no master password given on standard input'
            : 'no master password given: type it at a terminal, or pass it '
                  'on standard input with --password-stdin',
      );
    }
    return _password = text;
  }

  /// Forgets the master password read, so the next [password] asks again
  /// (a wrong one).
  void forgetPassword() => _password = null;

  /// Why no service answers: none runs, or the manager app's own service
  /// runs, which opens no endpoint (protocol.md 6.7).
  Future<String> notRunningMessage() async {
    if (await runtime.inAppRunning()) {
      return 'the service runs inside the manager app: manage it there; for '
          'programs to reach it, install a service of its own (tsm install)';
    }
    final elsewhere = tsmServiceElsewhere(io.environment, runtime.directory);
    if (elsewhere != null) {
      return 'the service runs (pid ${elsewhere.pid}) in ${elsewhere.directory}, '
          'but this tsm looks in ${runtime.directory}: set '
          'TSM_RUNTIME_DIR=${elsewhere.directory} (or unset it), or '
          'XDG_RUNTIME_DIR to the folder its runtime directory is in';
    }
    return 'the service is not running';
  }

  /// The admin key this tsm kept in this command, by the start of its
  /// service: a service it just started is administered with it even where
  /// no keychain answers.
  ({int start, Uint8List key})? _heldAdminKey;

  /// Connects to the admin endpoint: with the admin key this command holds,
  /// the keychain keeps or (no keychain) the runtime directory keeps for
  /// this start of the service, else by `claim` with the master password,
  /// keeping the new key.
  Future<TomSecretsAdminClient> admin() async {
    // A bad realm name is told before anything is sent.
    final inRealm = adminInRealm ? realm : null;
    if (inRealm != null && !tsmIsRealmName(inRealm)) {
      throw TsmFailure.usage(
        '--realm (or TSM_REALM) takes a realm name (lower-case letters, '
        'digits, _ and -, starting with a letter), not "$inRealm"',
      );
    }
    final client = await _admin();
    client.realm = inRealm;
    return client;
  }

  Future<TomSecretsAdminClient> _admin() async {
    final rt = runtime;
    final info = await rt.readInfo();
    final start = info?['start'];
    if (start is! int) {
      throw TsmFailure(TsmExit.of('not_running'), await notRunningMessage());
    }
    final keyring = await adminKeyring();
    final held = _heldAdminKey?.start == start
        ? _heldAdminKey!.key
        : keyring == null
        ? tsmReadRuntimeAdminKey(rt.directory, start)
        : null;
    if (held != null) {
      try {
        return await TomSecretsAdminClient.connect(
          rt,
          held,
          trust: serviceTrust,
        );
      } on TomSecretsAdminException catch (e) {
        // Another admin claimed the service since: claim again.
        if (const {
          'not_running',
          tomSecretsServiceUntrusted,
          tomSecretsServiceKeyChanged,
          'service_impostor',
        }.contains(e.kind)) {
          rethrow;
        }
      }
    }
    if (keyring != null) {
      Uint8List? stored;
      try {
        stored = await keyring.keyOf(start);
      } on TomSecretStoreException {
        stored = null;
      }
      if (stored != null) {
        try {
          final client = await TomSecretsAdminClient.connect(
            rt,
            stored,
            trust: serviceTrust,
          );
          await _pruneOthers(keyring, start);
          return client;
        } on TomSecretsAdminException catch (e) {
          // Another admin claimed the service since: claim again. An
          // endpoint that is not this user's service gets no claim.
          if (const {
            'not_running',
            tomSecretsServiceUntrusted,
            tomSecretsServiceKeyChanged,
            'service_impostor',
          }.contains(e.kind)) {
            rethrow;
          }
        }
      }
    }
    // Checked before the password is asked for, so it is never typed for
    // an endpoint that is not this user's service.
    await TomSecretsAdminClient.checkService(rt, trust: serviceTrust);
    final (client, key) = await TomSecretsAdminClient.claim(
      rt,
      password: await password(),
      keyFile: keyFile,
      trust: serviceTrust,
    );
    await keepAdminKey(start, key);
    return client;
  }

  /// The admin keys in the keychain, or null where there is none.
  Future<TomSecretsAdminKeyring?> adminKeyring() async {
    final keychain = await io.keychain();
    if (keychain == null) return null;
    return TomSecretsAdminKeyring(
      read: keychain.read,
      write: keychain.write,
      delete: keychain.delete,
    );
  }

  /// Keeps [key], the admin key of the service started at [start], in the
  /// keychain where there is one, and removes the keys of services that are
  /// gone.
  Future<void> keepAdminKey(int start, Uint8List key) async {
    _heldAdminKey = (start: start, key: key);
    final keyring = await adminKeyring();
    if (keyring == null) {
      await _keepInRuntime(start, key);
      return;
    }
    try {
      await keyring.keep(start, key);
    } on TomSecretStoreException {
      await _keepInRuntime(start, key);
      return;
    }
    await _pruneOthers(keyring, start);
  }

  /// Without a keychain: the runtime directory keeps the key, so a later
  /// command administers the service without a claim (a server in server
  /// mode refuses one).
  Future<void> _keepInRuntime(int start, Uint8List key) async {
    try {
      await tsmWriteRuntimeAdminKey(runtime.directory, start, key);
    } on FileSystemException {
      // Not kept: the next command claims again (DP-22).
    }
  }

  /// Removes the admin key of the service started at [start], which was
  /// stopped.
  Future<void> forgetAdminKey(int start) async {
    if (_heldAdminKey?.start == start) _heldAdminKey = null;
    if (tsmReadRuntimeAdminKey(runtime.directory, start) != null) {
      try {
        File(tsmRuntimeAdminKeyPath(runtime.directory)).deleteSync();
      } on FileSystemException {
        // Gone already.
      }
    }
    final keyring = await adminKeyring();
    if (keyring == null) return;
    try {
      await keyring.forget(start);
    } on TomSecretStoreException {
      // A key left behind is removed by the next prune.
    }
  }

  Future<void> _pruneOthers(TomSecretsAdminKeyring keyring, int start) async {
    try {
      await keyring.pruneOthers(start);
    } on TomSecretStoreException {
      // Tried again the next time a key is kept or used.
    }
  }

  /// Reads the key file at [path].
  Future<void> readKeyFile(String path) async {
    final file = File(path);
    if (!await file.exists()) {
      throw TsmFailure.usage('no key file at $path');
    }
    keyFile = await file.readAsBytes();
  }

  /// The exit code of an admin error, told on standard error.
  int adminError(TomSecretsAdminException e) =>
      _tell(e.kind, e.message, e.details);

  /// The exit code of a client error, told on standard error.
  int clientError(TomSecretsClientException e) =>
      _tell(e.kind.wireName, e.message, e.details);

  int _tell(String kind, String message, Map<String, Object?> details) {
    final extra = [
      if (details['reason'] != null) 'reason ${details['reason']}',
      if (details['stores'] is List)
        'stores ${(details['stores']! as List).join(', ')}',
      if (details['store'] != null) 'store ${details['store']}',
    ];
    io.err.writeln(
      'tsm: $kind: $message${extra.isEmpty ? '' : ' (${extra.join('; ')})'}',
    );
    if (kind == tomSecretsServiceUntrusted) {
      io.err.writeln(
        'tsm: ${tomSecretsUntrustedAdvice(details['reason'] as String?)}',
      );
    }
    if (kind == tomSecretsServiceKeyChanged) {
      io.err.writeln('tsm: $tomSecretsKeyChangedAdvice');
    }
    // A program started with an injection variable (protocol.md 7.1):
    // which ones, and what to do. The device setting lets them through for
    // development secrets on a development device only (decision 83).
    if (kind == 'denied' &&
        details['reason'] == 'injected' &&
        details['variables'] is List) {
      final names = (details['variables']! as List).join(',');
      io.err.writeln(
        'tsm: started with $names; start the program without them (a '
        'wrapper that unsets them, or the setting in the program\'s own '
        'configuration). Only for development secrets on a development '
        'device: tsm settings set allowedInjectionVariables=$names',
      );
    }
    // An unlock no held key opens (protocol.md 6.4): the emergency sheet's
    // repository key, or the key file, is what this device lost.
    if (kind == 'denied' && details['reason'] == 'needs_key') {
      io.err.writeln(
        'tsm: give the repository key (or recovery key) from the emergency '
        'sheet: tsm unlock at a terminal asks for it, or pipe it as the '
        'line after the master password: tsm --password-stdin unlock '
        '--repository-key-stdin',
      );
    }
    if (kind == 'denied' &&
        details['reason'] == 'bad_password' &&
        details['keyFileHeld'] == false) {
      io.err.writeln(
        'tsm: the master password is wrong, or the primary vault has a key '
        'file this device does not hold: give it from the emergency sheet '
        'with --key-file <path>',
      );
    }
    // A grant pinned to a systemd unit (protocol.md 7.3), asked for from
    // outside it.
    if (kind == 'denied' && details['reason'] == 'unit') {
      io.err.writeln(
        'tsm: the grant holds only when the program is started by its '
        'systemd unit; run it there (systemctl start <unit>)',
      );
    }
    // A node service's pod (K-A, protocol.md 6.29): its service account
    // needs a grant, its image the one a grant pins.
    if (kind == 'denied' && details['reason'] == 'pod') {
      io.err.writeln(
        'tsm: no grant names this pod\'s service account; an approver '
        'pre-approves it (tsm allow <host> "k8s <cluster>/<namespace>/'
        '<serviceAccount>" <ref>)',
      );
    }
    // A Docker host's container (D-A, protocol.md 6.34): its Compose
    // service needs a grant.
    if (kind == 'denied' && details['reason'] == 'container') {
      io.err.writeln(
        'tsm: no grant names this container\'s Compose service; an approver '
        'pre-approves it (tsm allow <host> "docker <host>/<project>/'
        '<service>" <ref>)',
      );
    }
    if (kind == 'denied' && details['reason'] == 'image') {
      io.err.writeln(
        'tsm: the grant holds for another image digest; the pod\'s or '
        'container\'s image changed, and an approver grants the new one',
      );
    }
    // A service installed on its own admits its own tsm and the programs
    // its record names: another copy of tsm is told which to use.
    if (kind == 'denied' && details['reason'] == 'wrong_executable') {
      final installed = io.userInstall();
      if (installed != null) {
        io.err.writeln(
          'tsm: the service installed for you admits its own tsm: run '
          '${installed.tsmExecutable}',
        );
      }
    }
    return TsmExit.of(kind);
  }
}

/// The identity primitives of the service executable's helper mode,
/// started when first asked.
final class _HelperCrypto implements TomSecretsIdentityCrypto {
  _HelperCrypto(this._context);

  final TsmContext _context;

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
    required Uint8List context,
  }) => _context._identityHelper.verify(
    publicKey: publicKey,
    message: message,
    signature: signature,
    context: context,
  );

  @override
  Future<({Uint8List ciphertext, Uint8List sharedSecret})> encapsulate(
    Uint8List publicKey,
  ) => _context._identityHelper.encapsulate(publicKey);
}

/// **[D]** Whether [name] is a realm's local name on a device (protocol.md
/// 6.15): a-z, then a-z, 0-9, `_` and `-`, at most 64 characters.
bool tsmIsRealmName(String name) =>
    RegExp(r'^[a-z][a-z0-9_-]{0,63}$').hasMatch(name);

/// A service of this user that runs in a runtime directory other than
/// [looked] (POSIX): its `service.json` in one of the directories protocol.md
/// 3.1 names (and `/run/user/<uid>/tsm`, `/tmp/tsm-<uid>`, [directories] in
/// tests) naming a process that is alive. Null when there is none, when
/// `TSM_RUNTIME_DIR` is set (the user chose where to look), on Windows, or
/// when it cannot be read.
({int pid, String directory})? tsmServiceElsewhere(
  Map<String, String> environment,
  String looked, {
  Iterable<String>? directories,
  bool Function(int pid)? alive,
}) {
  if (Platform.isWindows) return null;
  if ((environment['TSM_RUNTIME_DIR'] ?? '').isNotEmpty) return null;
  final uid = currentUid();
  final os = Platform.isMacOS ? 'macos' : 'linux';
  final places = {
    ...?directories,
    if (directories == null) ...[
      ...tomSecretsRuntimeCandidates(
        operatingSystem: os,
        environment: environment,
      ),
      if (uid != null && os == 'linux') '/run/user/$uid/tsm',
      if (uid != null) '/tmp/tsm-$uid',
    ],
  }..remove(looked);
  for (final directory in places) {
    try {
      final file = File('$directory/service.json');
      if (!file.existsSync()) continue;
      final info = jsonDecode(file.readAsStringSync());
      final pid = info is Map ? info['pid'] : null;
      if (pid is! int || pid <= 0) continue;
      if ((alive ?? _alive)(pid)) return (pid: pid, directory: directory);
    } on Object {
      // Unreadable or not JSON: not a service to point at.
    }
  }
  return null;
}

bool _alive(int pid) => Process.runSync('kill', ['-0', '$pid']).exitCode == 0;
