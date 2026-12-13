// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What tsm reads from and writes to: standard output (bytes: a value goes
/// out as it is), standard error, the terminal for passwords, standard
/// input, the environment, the OS keychain, the clock, and the commands
/// `tsm run` starts. The command line uses the process's; tests pass their
/// own.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_build_base/tom_build_base_v2.dart' show ConsoleMarkdownSink;
import 'package:tom_core_storage/io.dart' show TomDesktopSecretStore;
import 'package:tom_core_storage/settings.dart'
    show
        TomSecretStore,
        TomSecretStoreAvailability,
        TomSecretStoreException,
        TomSecretStoreStep;
import 'package:tom_secrets_client/admin.dart'
    show
        TomSecretsKeychainBundle,
        TomSecretsLegacyKeychain,
        tomSecretsDataDirectory,
        tomSecretsIsAdminProgramHandle,
        tomSecretsKeychainFileFor,
        tomSecretsOsKeychainService,
        tomSecretsTsmKeychainAccount,
        TomSecretsEndpointInspector,
        TomSecretsIdentityTrust,
        TomSecretsSystemEndpointInspector,
        TomSecretsSystemInstall,
        TomSecretsUserInstall,
        tomSecretsKeychainService;

import 'command_path.dart';

/// The names of the Dart SDK's own executables: tsm running under one of
/// them runs from its source (`dart run bin/tsm.dart`, a test).
const Set<String> tsmDartExecutableNames = {
  'dart',
  'dartvm',
  'dartaotruntime',
  'dart.exe',
  'dartvm.exe',
  'dartaotruntime.exe',
};

/// The directory of tsm's executable [resolvedExecutable], or null when it
/// is the Dart VM's (tsm runs from its source): the folder beside it is the
/// Dart SDK's `bin/`, where tsm neither looks for its tools nor writes its
/// links. A `tsm` written there through a link once replaced the SDK's
/// `dartvm` and stopped every Dart process on the machine.
String? tsmExecutableDirectoryOf(String resolvedExecutable) {
  final cut = resolvedExecutable.lastIndexOf(RegExp(r'[/\\]'));
  final name = resolvedExecutable.substring(cut + 1).toLowerCase();
  if (tsmDartExecutableNames.contains(name)) return null;
  return cut <= 0
      ? (cut == 0 ? '/' : '.')
      : resolvedExecutable.substring(0, cut);
}

/// The executable tsm names as its own when it runs from its source: a path
/// in no folder, so nothing beside it is looked for.
const String tsmNoExecutable = '/nonexistent/tsm';

/// What tsm says when it needs the folder of its own executable but runs
/// from its source.
const String tsmFromSource =
    'tsm runs from its source (dart run): it has no folder of its own';

/// tsm's input and output.
final class TsmIo {
  /// The streams and services tsm uses.
  TsmIo({
    required this.writeOut,
    required this.err,
    required this.readSecret,
    required this.readLine,
    required this.environment,
    required this.keychain,
    required this.executableDirectory,
    required this.runCommand,
    this.resolveCommand = tsmResolveCommand,
    this.stdinIsTerminal = _noTerminal,
    this.endpointInspector = const TomSecretsSystemEndpointInspector(),
    this.identity,
    this.systemInstall = TomSecretsSystemInstall.read,
    TomSecretsUserInstall? Function()? userInstall,
    DateTime Function()? clock,
    StringSink? messages,
  }) : userInstall =
           userInstall ??
           (() => TomSecretsUserInstall.read(environment: environment)),
       clock = clock ?? DateTime.now,
       messages = messages ?? err;

  /// The process's own: standard output and error, the terminal without
  /// echo for passwords, the OS keychain where one answers, the directory of
  /// tsm's executable, and commands started with tsm's standard streams.
  factory TsmIo.system() {
    final lines = stdin
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .asBroadcastStream();
    Future<String?> line() async {
      try {
        return await lines.first;
      } on StateError {
        return null;
      }
    }

    TomSecretStore? keychain;
    var keychainChecked = false;
    // A reader that went (`tsm status | head -1`) ends tsm quietly with
    // 141; a write error of another kind stays loud.
    tsmWatchOutput(stdout);
    tsmWatchOutput(stderr);
    return TsmIo(
      writeOut: tsmGuardedWrite(stdout.add, onClosed: tsmEndAtClosedPipe),
      err: stderr,
      readSecret: (prompt) async {
        if (!stdin.hasTerminal) return line();
        final bool echo;
        try {
          echo = stdin.echoMode;
          stdin.echoMode = false;
        } on StdinException {
          // A terminal whose echo cannot be turned off (no controlling
          // terminal, as under `su -c` in a service): nothing is asked.
          return null;
        }
        stderr.write(prompt);
        try {
          return stdin.readLineSync();
        } finally {
          stdin.echoMode = echo;
          stderr.writeln();
        }
      },
      readLine: line,
      stdinIsTerminal: () => stdin.hasTerminal,
      environment: Platform.environment,
      keychain: () async {
        if (keychainChecked) return keychain;
        keychainChecked = true;
        final TomSecretStore store;
        if (Platform.isMacOS) {
          // tsm's own item, trusting tsm alone (configuration.md, The
          // keychain): its admin keys. The items an older version made with
          // the security command line move into it once, for this user's
          // own data directory only.
          // A scratch installation's (TSM_DATA_DIR) keychain file when
          // TSM_KEYCHAIN names one: the build's smoke test never touches
          // the user's own item.
          String? file;
          try {
            file = tomSecretsKeychainFileFor(
              tomSecretsDataDirectory(environment: Platform.environment),
            );
          } on StateError {
            file = null;
          }
          final own = TsmKeychainStore(
            TomSecretsKeychainBundle(
              account: tomSecretsTsmKeychainAccount,
              label: 'Tom Secrets Manager (tsm)',
              keychainPath: file,
            ),
          );
          if ((Platform.environment['TSM_DATA_DIR'] ?? '').isEmpty) {
            await own.migrate();
          }
          store = own;
        } else {
          store = tsmOsKeychainStore(Platform.environment);
        }
        keychain = await (store as TomSecretStoreAvailability).isAvailable()
            ? store
            : null;
        return keychain;
      },
      executableDirectory: tsmExecutableDirectoryOf(
        Platform.resolvedExecutable,
      ),
      runCommand: tsmRunInheriting,
      // The help and the runner's own messages, their markup rendered.
      messages: ConsoleMarkdownSink(stderr),
    );
  }

  /// Writes bytes to standard output.
  final void Function(List<int> bytes) writeOut;

  /// Standard error: messages, prompts, progress.
  final StringSink err;

  /// Where the help and the command line's own messages go (standard
  /// error, its console markup rendered).
  final StringSink messages;

  /// Reads a secret after [prompt], without echo on a terminal; null at the
  /// end of the input.
  final Future<String?> Function(String prompt) readSecret;

  /// Reads one line of standard input; null at its end.
  final Future<String?> Function() readLine;

  /// Whether standard input is a terminal, where [readSecret] asks without
  /// echo (otherwise it reads a line of standard input).
  final bool Function() stdinIsTerminal;

  /// The environment (`TSM_RUNTIME_DIR`, `TSM_DATA_DIR`, `TSM_SERVICE`).
  final Map<String, String> environment;

  /// The OS keychain, or null where none answers (an SSH session without a
  /// D-Bus session, ...).
  final Future<TomSecretStore?> Function() keychain;

  /// The directory of tsm's executable, where the service's is looked for
  /// and the helpers' links go; null when tsm runs from its source under
  /// the Dart VM ([tsmExecutableDirectoryOf]): nothing then reads or writes
  /// beside the VM.
  final String? executableDirectory;

  /// Reads who answers on the admin endpoint (protocol.md 6.0).
  final TomSecretsEndpointInspector endpointInspector;

  /// What the service's identity key is checked with (protocol.md 6.1);
  /// null (the command line): the pin file tsm shares with the app, and
  /// the primitives of the service executable's helper mode.
  final TomSecretsIdentityTrust? identity;

  /// The system install of this machine (`tsm install --system`), whose
  /// service tsm starts and expects; null where there is none.
  final TomSecretsSystemInstall? Function() systemInstall;

  /// The service installed on its own for this user (`tsm install`), which
  /// tsm starts and expects; null where there is none.
  final TomSecretsUserInstall? Function() userInstall;

  /// Starts [command] with [environment] added to tsm's own, its standard
  /// streams tsm's, and answers its exit code.
  final Future<int> Function(
    List<String> command,
    Map<String, String> environment,
  )
  runCommand;

  /// Finds the program `tsm run` starts (its real path), as the OS would,
  /// in the `PATH` of the environment given and from the working directory
  /// given; null when there is none.
  final String? Function(
    String name,
    Map<String, String> environment,
    String workingDirectory,
  )
  resolveCommand;

  /// The time.
  final DateTime Function() clock;

  /// Writes [text] to standard output.
  void out(String text) => writeOut(utf8.encode(text));

  /// Writes [text] and a line break to standard output.
  void outln([String text = '']) => out('$text\n');
}

/// The exit code of tsm whose output pipe closed: 128 + SIGPIPE, as a shell
/// tool that the signal ended.
const int tsmClosedPipeExitCode = 141;

/// Whether [error] is a write into a pipe whose reader has gone (EPIPE;
/// on Windows ERROR_BROKEN_PIPE and ERROR_NO_DATA).
bool tsmIsBrokenPipe(Object error) {
  final OSError? os = switch (error) {
    FileSystemException(:final osError) => osError,
    SocketException(:final osError) => osError,
    StdoutException(:final osError) => osError,
    _ => null,
  };
  final code = os?.errorCode;
  if (code == null) return false;
  return Platform.isWindows ? code == 109 || code == 232 : code == 32;
}

/// [write] that takes a broken pipe as the reader gone: [onClosed] instead
/// of the error. Every other error is thrown as it came.
void Function(List<int> bytes) tsmGuardedWrite(
  void Function(List<int> bytes) write, {
  required void Function() onClosed,
}) => (bytes) {
  try {
    write(bytes);
  } on Object catch (e) {
    if (!tsmIsBrokenPipe(e)) rethrow;
    onClosed();
  }
};

/// Ends tsm because its output's reader has gone (`tsm status | head -1`):
/// quietly, with [tsmClosedPipeExitCode].
Never tsmEndAtClosedPipe() => exit(tsmClosedPipeExitCode);

/// Watches [sink] (standard output or error): its writes fail later than
/// they are made (the sink writes in the background), so a broken pipe is
/// seen at its `done`; it ends tsm quietly. Any other failure is thrown on
/// as before, unhandled and loud.
void tsmWatchOutput(IOSink sink) {
  unawaited(
    sink.done.then<void>(
      (_) {},
      onError: (Object e, StackTrace stack) {
        if (tsmIsBrokenPipe(e)) tsmEndAtClosedPipe();
        Error.throwWithStackTrace(e, stack);
      },
    ),
  );
}

/// The signals `tsm run` passes on to its command instead of ending at
/// them, so it outlives the command and removes its temporary files: SIGINT,
/// SIGTERM and SIGHUP (a closed terminal); on Windows SIGINT (Ctrl-C and
/// Ctrl-Break). SIGKILL cannot be caught: the next `tsm run` removes what it
/// left (`tsmSweepRunDirectories`).
List<ProcessSignal> get tsmRunForwardedSignals => Platform.isWindows
    ? [ProcessSignal.sigint]
    : [ProcessSignal.sigint, ProcessSignal.sigterm, ProcessSignal.sighup];

/// Starts [command] with [environment] added, inheriting tsm's standard
/// streams; [tsmRunForwardedSignals] reach it, and its exit code is
/// answered.
Future<int> tsmRunInheriting(
  List<String> command,
  Map<String, String> environment,
) async {
  final process = await Process.start(
    command.first,
    command.sublist(1),
    environment: environment,
    mode: ProcessStartMode.inheritStdio,
    runInShell: Platform.isWindows,
  );
  final forwards = <StreamSubscription<ProcessSignal>>[
    for (final signal in tsmRunForwardedSignals)
      signal.watch().listen(process.kill),
  ];
  try {
    return await process.exitCode;
  } finally {
    for (final f in forwards) {
      await f.cancel();
    }
  }
}

/// tsm's one macOS keychain item as a secret store: made by tsm itself
/// (`SecItemAdd`), so its access list trusts tsm alone (configuration.md,
/// The keychain). tsm links no core, so it has its own adapter.
final class TsmKeychainStore
    implements TomSecretStore, TomSecretStoreAvailability {
  /// The store over [bundle].
  TsmKeychainStore(this.bundle);

  /// tsm's item.
  final TomSecretsKeychainBundle bundle;

  T _guard<T>(TomSecretStoreStep step, T Function() call) {
    try {
      return call();
    } on Object catch (e) {
      throw TomSecretStoreException(step, e);
    }
  }

  @override
  Future<String?> read(String handle) async =>
      _guard(TomSecretStoreStep.read, () => bundle.read(handle));

  @override
  Future<void> write(String handle, String secret) async =>
      _guard(TomSecretStoreStep.write, () => bundle.write(handle, secret));

  @override
  Future<void> delete(String handle) async =>
      _guard(TomSecretStoreStep.write, () => bundle.delete(handle));

  @override
  Future<bool> isAvailable() async {
    try {
      return bundle.isAvailable();
    } on Object {
      return false;
    }
  }

  /// Moves the legacy admin keys (made with the security command line by
  /// an older version) into the item and deletes them.
  Future<void> migrate() async {
    try {
      await bundle.migrate(
        const TomSecretsLegacyKeychain(),
        tomSecretsIsAdminProgramHandle,
      );
    } on Object {
      // A keychain that cannot be read now: the next run tries again.
    }
  }
}

/// `tsm`'s OS keychain on Windows and Linux: the Credential Manager or
/// libsecret under [tomSecretsOsKeychainService] of the data directory
/// [environment] names (`TSM_DATA_DIR`, else the user's own), so a test's or
/// the smoke run's `tsm` never touches the user's items (tsm_do16b).
TomDesktopSecretStore tsmOsKeychainStore(Map<String, String> environment) {
  String? dataDirectory;
  try {
    dataDirectory = tomSecretsDataDirectory(environment: environment);
  } on StateError {
    dataDirectory = null;
  }
  return TomDesktopSecretStore(
    service: dataDirectory == null
        ? tomSecretsKeychainService
        : tomSecretsOsKeychainService(
            dataDirectory: dataDirectory,
            environment: environment,
          ),
  );
}

bool _noTerminal() => false;
