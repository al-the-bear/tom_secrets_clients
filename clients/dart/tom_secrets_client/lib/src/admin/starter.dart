// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Starting the service (part-service, Lifecycle): the app or `tsm start`
/// generates the admin key, starts the service detached so it outlives its
/// starter, and hands it one JSON line on its standard input — the admin
/// key, the bootstrap file, the starter's PID — then closes it. The key
/// never touches a file. The service answers one JSON line on its standard
/// output: `{"status":"ready"}`, `{"status":"already_running"}` (the
/// starter attaches to the running one) or `{"status":"error","code":…}`.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'admin_auth.dart';
import 'admin_client.dart';
import 'byte_channel.dart';
import 'service_identity.dart';
import 'runtime.dart';
import 'system_install.dart';

/// The handover line the service reads from its standard input.
final class TomSecretsHandover {
  /// A handover of [adminKey] and [bootstrap] from [starterPid].
  const TomSecretsHandover({
    required this.adminKey,
    required this.bootstrap,
    required this.starterPid,
    this.inApp = false,
  });

  /// From the JSON line.
  factory TomSecretsHandover.parse(String line) {
    final json = jsonDecode(line);
    if (json is! Map ||
        json['adminKey'] is! String ||
        json['bootstrap'] is! String) {
      throw const FormatException('the handover names adminKey and bootstrap');
    }
    final key = base64.decode(json['adminKey'] as String);
    if (key.length != tomSecretsKeyBytes) {
      throw const FormatException('the admin key is 32 bytes');
    }
    return TomSecretsHandover(
      adminKey: key,
      bootstrap: json['bootstrap'] as String,
      starterPid: json['starterPid'] is int ? json['starterPid'] as int : 0,
      inApp: json['inApp'] == true,
    );
  }

  /// The admin key.
  final Uint8List adminKey;

  /// The bootstrap file's path.
  final String bootstrap;

  /// The starter's PID.
  final int starterPid;

  /// An in-app service (protocol.md 6.7): the admin protocol runs over the
  /// service's standard input and output, and it opens no endpoint.
  final bool inApp;

  /// The JSON line.
  String toLine() => jsonEncode({
    'adminKey': base64.encode(adminKey),
    'bootstrap': bootstrap,
    'starterPid': starterPid,
    if (inApp) 'inApp': true,
  });
}

/// What a start found.
sealed class TomSecretsStartResult {
  const TomSecretsStartResult();
}

/// A new service runs with [adminKey].
final class TomSecretsStarted extends TomSecretsStartResult {
  /// Started, holding [adminKey]; the service said its [identity].
  const TomSecretsStarted(this.adminKey, {this.identity});

  /// The admin key the starter keeps (in the keychain, for the app).
  final Uint8List adminKey;

  /// The service's public identity key, as it wrote it on its standard
  /// output: said by the process this starter started, over a pipe nothing
  /// else writes to, so the starter pins it (protocol.md 6.1). Null from a
  /// service older than the identity key.
  final Uint8List? identity;
}

/// A service was already running: attach to it (with the key held, or by
/// `claim`).
final class TomSecretsAlreadyStarted extends TomSecretsStartResult {
  /// Already running.
  const TomSecretsAlreadyStarted();
}

/// Windows: the service control manager started the user's
/// system-installed service ([service], `tsm install --system`). Nobody
/// holds its admin key: every admin claims it with the master password, and
/// its identity is pinned by its words (protocol.md 6.1, 6.2).
final class TomSecretsStartedBySystem extends TomSecretsStartResult {
  /// Started as the Windows service [service].
  const TomSecretsStartedBySystem(this.service);

  /// The Windows service's name.
  final String service;
}

/// The service could not start, for [code].
final class TomSecretsStartFailed extends TomSecretsStartResult {
  /// Failed with [code] (`runtime`, `device_key`, `handover`, ...).
  const TomSecretsStartFailed(this.code, this.message);

  /// The failure's code.
  final String code;

  /// What happened (no secret).
  final String message;
}

Uint8List? _identityOf(Map<Object?, Object?> answer) {
  final text = answer['identity'];
  if (text is! String) return null;
  try {
    return base64.decode(text);
  } on FormatException {
    return null;
  }
}

/// **[D]** The environment the service is started with: this process's
/// with [environment] added, without an enrollment token or its file
/// (protocol.md 6.27), which `tsm` hands the service on its standard input
/// only.
Map<String, String> tomSecretsServiceEnvironment([
  Map<String, String>? environment,
]) => {
  for (final MapEntry(:key, :value) in {
    ...Platform.environment,
    ...?environment,
  }.entries)
    if (key != 'TSM_ENROLL_TOKEN' && key != 'TSM_ENROLL_TOKEN_FILE') key: value,
};

/// Starts the service [executable] (with [arguments]) for [bootstrap],
/// detached; waits up to [timeout] for its answer line.
Future<TomSecretsStartResult> tomSecretsStartService({
  required String executable,
  List<String> arguments = const [],
  required String bootstrap,
  Map<String, String>? environment,
  Duration timeout = const Duration(seconds: 60),
}) async {
  final key = tomSecretsRandomBytes();
  final process = await Process.start(
    executable,
    arguments,
    mode: ProcessStartMode.detachedWithStdio,
    // An enrollment token (protocol.md 6.27) never reaches the service's
    // environment, where every process of the user could read it.
    environment: tomSecretsServiceEnvironment(environment),
    includeParentEnvironment: false,
  );
  process.stdin.writeln(
    TomSecretsHandover(
      adminKey: key,
      bootstrap: bootstrap,
      starterPid: pid,
    ).toLine(),
  );
  await process.stdin.flush();
  await process.stdin.close();
  final String line;
  try {
    line = await process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(timeout);
  } on Object {
    return const TomSecretsStartFailed(
      'no_answer',
      'the service did not answer',
    );
  } finally {
    unawaited(process.stderr.drain<void>());
  }
  final Object? decoded;
  try {
    decoded = jsonDecode(line);
  } on FormatException {
    return const TomSecretsStartFailed(
      'no_answer',
      'the service answered something that is not its status line',
    );
  }
  if (decoded is! Map) {
    return const TomSecretsStartFailed(
      'no_answer',
      'the service answered something that is not its status line',
    );
  }
  final answer = decoded;
  return switch (answer['status']) {
    'ready' => TomSecretsStarted(key, identity: _identityOf(answer)),
    'already_running' => const TomSecretsAlreadyStarted(),
    _ => TomSecretsStartFailed(
      '${answer['code'] ?? 'error'}',
      '${answer['message'] ?? ''}',
    ),
  };
}

/// Windows: starts the system-installed service of [user] through the
/// service control manager (`sc.exe start`; the install grants the user
/// the right) and waits until it has written `service.json` in [runtime],
/// for at most [timeout]. A service already running is
/// [TomSecretsAlreadyStarted].
Future<TomSecretsStartResult> tomSecretsStartSystemService(
  TomSecretsSystemUser user,
  TomSecretsRuntime runtime, {
  Duration timeout = const Duration(seconds: 60),
  Future<ProcessResult> Function(String, List<String>)? run,
}) async {
  final result = await (run ?? Process.run)('sc.exe', ['start', user.service]);
  // ERROR_SERVICE_ALREADY_RUNNING.
  if (result.exitCode == 1056) return const TomSecretsAlreadyStarted();
  if (result.exitCode != 0) {
    return TomSecretsStartFailed(
      'system',
      'the Windows service ${user.service} could not be started '
          '(sc.exe exit ${result.exitCode}); its log is '
          '${tomSecretsWindowsServiceLog(user)}',
    );
  }
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    if (await runtime.readInfo() != null) {
      return TomSecretsStartedBySystem(user.service);
    }
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  return TomSecretsStartFailed(
    'no_answer',
    'the Windows service ${user.service} started but wrote no '
        'service.json in ${runtime.directory}; its log is '
        '${tomSecretsWindowsServiceLog(user)}',
  );
}

/// What starting an in-app service found.
sealed class TomSecretsInAppStart {
  const TomSecretsInAppStart();
}

/// The in-app service runs; [service] is the app's connection to it.
final class TomSecretsInAppStarted extends TomSecretsInAppStart {
  /// Started.
  const TomSecretsInAppStarted(this.service);

  /// The running service.
  final TomSecretsInAppService service;
}

/// The in-app service could not start, for [code] (as the status line of
/// [TomSecretsStartFailed]).
final class TomSecretsInAppFailed extends TomSecretsInAppStart {
  /// Failed with [code].
  const TomSecretsInAppFailed(this.code, this.message);

  /// The failure's code (`handover`, `device_key`, `identity`, `no_answer`,
  /// ...).
  final String code;

  /// What happened (no secret).
  final String message;
}

/// An in-app service (protocol.md 6.7): a child process of the app that
/// opens no endpoint; the app administers it over its standard input and
/// output, and it ends with the app.
final class TomSecretsInAppService {
  TomSecretsInAppService._(this.process, this.admin, this.identity);

  /// The service's process.
  final Process process;

  /// The authenticated admin connection over its standard input and output.
  final TomSecretsAdminClient admin;

  /// The service's public identity key, as its ready line named it.
  final Uint8List identity;

  /// Completes with the process's exit code when it has ended.
  Future<int> get exitCode => process.exitCode;

  /// Stops the service: its standard input closes, on which it ends; after
  /// [grace] it is killed.
  Future<void> stop({Duration grace = const Duration(seconds: 10)}) async {
    await admin.close();
    try {
      await process.exitCode.timeout(grace);
    } on TimeoutException {
      process.kill();
      await process.exitCode;
    }
  }
}

/// Starts [executable] (with [arguments]) as the in-app service of
/// [bootstrap] (protocol.md 6.7): a child process of this one, its handover
/// naming `inApp`. Its first line on standard output is its status line;
/// from then on its standard input and output carry the admin protocol,
/// over which the service proves it holds the identity key its status line
/// named ([crypto] checks it) and both sides the admin key of the handover.
/// Waits up to [timeout] for the status line.
Future<TomSecretsInAppStart> tomSecretsStartInAppService({
  required String executable,
  List<String> arguments = const [],
  required String bootstrap,
  required TomSecretsIdentityCrypto crypto,
  Map<String, String>? environment,
  Map<String, Object?> client = const {'name': 'tom_secrets_app'},
  Duration timeout = const Duration(seconds: 60),
  void Function(String line)? onLog,
}) async {
  final key = tomSecretsRandomBytes();
  final Process process;
  try {
    process = await Process.start(
      executable,
      arguments,
      environment: tomSecretsServiceEnvironment(environment),
      includeParentEnvironment: false,
    );
  } on ProcessException catch (e) {
    return TomSecretsInAppFailed('no_service', e.message);
  }
  unawaited(
    process.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .forEach((line) => onLog?.call(line))
        .catchError((Object _) {}),
  );
  final split = _FirstLineSplitter(process.stdout);
  process.stdin.writeln(
    TomSecretsHandover(
      adminKey: key,
      bootstrap: bootstrap,
      starterPid: pid,
      inApp: true,
    ).toLine(),
  );
  await process.stdin.flush();
  final String line;
  try {
    line = await split.firstLine.timeout(timeout);
  } on Object {
    process.kill();
    return const TomSecretsInAppFailed(
      'no_answer',
      'the service did not answer',
    );
  }
  final Object? answer;
  try {
    answer = jsonDecode(line);
  } on FormatException {
    process.kill();
    return const TomSecretsInAppFailed(
      'no_answer',
      'the service answered something that is not its status line',
    );
  }
  if (answer is! Map || answer['status'] != 'ready') {
    process.kill();
    return TomSecretsInAppFailed(
      answer is Map ? '${answer['code'] ?? 'error'}' : 'no_answer',
      answer is Map ? '${answer['message'] ?? ''}' : '',
    );
  }
  final identity = _identityOf(answer);
  if (identity == null) {
    process.kill();
    return const TomSecretsInAppFailed(
      'no_answer',
      'the service named no identity key',
    );
  }
  final channel = TomSecretsStreamByteChannel(
    split.rest,
    process.stdin,
    onDestroy: () {},
  );
  try {
    final admin = await TomSecretsAdminClient.overChannel(
      channel,
      key,
      identity: identity,
      crypto: crypto,
      client: client,
    );
    return TomSecretsInAppStarted(
      TomSecretsInAppService._(process, admin, identity),
    );
  } on TomSecretsAdminException catch (e) {
    process.kill();
    return TomSecretsInAppFailed(e.kind, e.message);
  } finally {
    key.fillRange(0, key.length, 0);
  }
}

/// The bytes of [source] split at the first line end: the line (UTF-8,
/// without its end) and the bytes after it, as they come.
final class _FirstLineSplitter {
  _FirstLineSplitter(Stream<List<int>> source) {
    _subscription = source.listen(
      _data,
      onDone: _done,
      onError: (Object e) => _done(),
    );
    _rest.onCancel = () => _subscription.cancel();
  }

  late final StreamSubscription<List<int>> _subscription;
  final Completer<String> _line = Completer();
  final StreamController<List<int>> _rest = StreamController();
  final BytesBuilder _buffer = BytesBuilder(copy: false);

  /// The first line.
  Future<String> get firstLine => _line.future;

  /// Every byte after the first line end.
  Stream<List<int>> get rest => _rest.stream;

  void _data(List<int> bytes) {
    if (_line.isCompleted) {
      _rest.add(bytes);
      return;
    }
    final end = bytes.indexOf(0x0a);
    if (end < 0) {
      _buffer.add(bytes);
      return;
    }
    _buffer.add(bytes.sublist(0, end));
    _line.complete(utf8.decode(_buffer.takeBytes(), allowMalformed: true));
    if (end + 1 < bytes.length) _rest.add(bytes.sublist(end + 1));
  }

  void _done() {
    if (!_line.isCompleted) {
      _line.completeError(const FormatException('no status line'));
    }
    unawaited(_rest.close());
  }
}
