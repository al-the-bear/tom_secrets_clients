// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A Nitro enclave's parent instance (security.md, Measured key
/// release; protocol.md 6.11):
///
/// - `tsm enclave parent <config.json>` starts the service executable's
///   parent mode (`--enclave-parent`) and waits for its ready line; with
///   `--foreground` it runs attached until it ends (a systemd unit);
/// - `tsm status` on the parent instance reads the enclave's status the
///   parent relays (`enclave-status.sock`): the enclave has no admin
///   endpoint;
/// - `tsm doctor` names an instance with Nitro Enclaves enabled that runs
///   no enclave, and an enclave whose PCRs the group's key file does not
///   expect (so no key policy `tsm server enclave-policy` writes names
///   them).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'admin_risk.dart';
import 'commands.dart';
import 'tsm_context.dart';

/// The Nitro Enclaves device of a parent instance with enclaves enabled.
const String tsmNitroEnclavesDevice = '/dev/nitro_enclaves';

/// Whether this instance has Nitro Enclaves enabled: its device is there
/// (`TSM_NITRO_ENCLAVES_DEVICE` names another path).
bool tsmNitroEnclavesEnabled(Map<String, String> env) {
  final path = env['TSM_NITRO_ENCLAVES_DEVICE'] ?? tsmNitroEnclavesDevice;
  return FileSystemEntity.typeSync(path) != FileSystemEntityType.notFound;
}

/// `tsm enclave parent CONFIG [--foreground] [--log FILE] [--service EXE]`.
Future<int> tsmEnclave(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'parent');
  if (action != 'parent') {
    throw TsmFailure.usage('enclave takes parent <config.json>');
  }
  final config = File(a.positionalAt(1, 'the parent\'s configuration file'));
  if (!await config.exists()) {
    throw TsmFailure(
      TsmExit.of('not_found'),
      'no parent configuration at ${config.path}',
    );
  }
  final running = await tomSecretsReadEnclaveStatus(c.runtime);
  if (running != null) {
    c.io.outln('already running (pid ${(running['parent'] as Map?)?['pid']})');
    return TsmExit.ok;
  }
  final service = await tsmServiceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final arguments = ['--enclave-parent', config.absolute.path];
  final env = tomSecretsServiceEnvironment(c.io.environment);
  if (a.flag('foreground')) {
    final process = await Process.start(
      service,
      arguments,
      mode: ProcessStartMode.inheritStdio,
      environment: env,
      includeParentEnvironment: false,
    );
    final signals = [
      for (final s in [ProcessSignal.sigint, ProcessSignal.sigterm])
        s.watch().listen((_) => process.kill(s)),
    ];
    final code = await process.exitCode;
    for (final s in signals) {
      await s.cancel();
    }
    return code;
  }
  // Detached: its log goes to a file, since nobody reads its stderr once
  // tsm has ended.
  final log =
      a.option('log') ??
      '${c.runtime.directory}${Platform.pathSeparator}enclave-parent.log';
  final process = await Process.start(
    service,
    arguments,
    mode: ProcessStartMode.detachedWithStdio,
    environment: {...env, 'TSM_ENCLAVE_PARENT_LOG': log},
    includeParentEnvironment: false,
  );
  unawaited(process.stderr.drain<void>());
  await process.stdin.close();
  final String line;
  try {
    line = await process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(const Duration(seconds: 60));
  } on Object {
    throw TsmFailure(
      TsmExit.of('internal'),
      'the enclave parent did not answer (its log: $log)',
    );
  }
  final Object? answer;
  try {
    answer = jsonDecode(line);
  } on FormatException {
    throw TsmFailure(
      TsmExit.of('internal'),
      'the enclave parent answered no status line (its log: $log)',
    );
  }
  if (answer is! Map || answer['status'] != 'ready') {
    throw TsmFailure(
      TsmExit.of('internal'),
      'the enclave parent did not start: '
      '${answer is Map ? answer['message'] ?? answer : line} (its log: $log)',
    );
  }
  c.io
    ..outln('enclave parent started (pid ${process.pid}), log $log')
    ..outln(
      'start the enclave: nitro-cli run-enclave --eif-path <the release\'s '
      'EIF> --cpu-count 2 --memory 2048; tsm status shows it',
    );
  return TsmExit.ok;
}

/// `tsm status` on a parent instance: the [relayed] answer of its status
/// socket. Answers the exit code.
int tsmPrintEnclaveStatus(
  TsmContext c,
  TsmArgs a,
  Map<String, Object?> relayed,
) {
  final parent = (relayed['parent'] as Map?) ?? const {};
  final enclave = (relayed['enclave'] as Map?)?.cast<String, Object?>();
  if (a.flag('ready')) {
    if (enclave == null) {
      c.io.err.writeln('tsm: not ready: no enclave runs (${relayed['error']})');
      return TsmExit.of('not_running');
    }
    final why = tsmNotReady(enclave);
    if (why == null) {
      c.io.outln('ready');
      return TsmExit.ok;
    }
    c.io.err.writeln('tsm: not ready: $why');
    return TsmExit.of('locked');
  }
  if (a.flag('json')) {
    tsmJson(c, {'enclaveParent': true, ...relayed});
    return enclave == null ? TsmExit.of('not_running') : TsmExit.ok;
  }
  c.io.outln(
    'parent   running (pid ${parent['pid']}), version ${parent['version']}'
    '${parent['connected'] == true ? ', enclave connected since ${parent['since']}' : ', no enclave connected'}',
  );
  if (enclave == null) {
    c.io.outln(
      'enclave  not running: start it with nitro-cli run-enclave '
      '(tsm doctor says more)',
    );
    return TsmExit.of('not_running');
  }
  final service = (enclave['service'] as Map?) ?? const {};
  c.io
    ..outln(
      'enclave  ${enclave['locked'] == true ? 'locked' : 'unlocked'}, '
      'version ${service['version']}'
      '${enclave['mode'] == 'server' ? ', server mode' : ''}',
    )
    ..outln(
      'note     relayed by the parent, which could alter it: it shows what '
      'runs, the KMS key policy decides',
    );
  if (enclave['hostKeys'] case final Map keys) {
    c.io.outln(tsmHostKeysLine(keys));
  }
  for (final w
      in (enclave['hardeningWarnings'] as List? ?? const []).cast<Map>()) {
    c.io.outln('warning  ${w['kind']}: ${w['message']}');
  }
  final identity = (enclave['identity'] as Map?) ?? const {};
  if (identity['words'] != null) c.io.outln('identity ${identity['words']}');
  if (identity['enclave'] case final Map e) {
    c.io.outln(
      'image    ${_pcr0(e['pcrs'])}'
      '${e['expected'] == true ? '  the image the group expects' : '  NOT an image the group\'s key file expects (tsm doctor)'}',
    );
  }
  for (final line in tsmAdminRiskLines(enclave)) {
    c.io.outln(line);
  }
  if (enclave['adminRisk'] case final Map risk) {
    c.io.outln('serves   ${risk['vaultCount']} vault(s)');
  }
  return TsmExit.ok;
}

String _pcr0(Object? state) {
  final first = '${state ?? ''}'.split(' ').first;
  return first.length > 21 ? '${first.substring(0, 21)}...' : first;
}

/// What `tsm doctor` names about a Nitro enclave on this instance:
/// `enclave_not_running` (Nitro Enclaves enabled, [relayed] null — no
/// parent — or no enclave connected), `enclave_unexpected` (the enclave's
/// PCRs not the image the group's key file expects, from which `tsm server
/// enclave-policy` writes the key policy).
List<TomSecretsControlFinding> tsmEnclaveFindings({
  required bool nitroEnabled,
  Map<String, Object?>? relayed,
}) {
  final enclave = (relayed?['enclave'] as Map?)?.cast<String, Object?>();
  final image = ((enclave?['identity'] as Map?)?['enclave'] as Map?)
      ?.cast<String, Object?>();
  return [
    if (nitroEnabled && enclave == null)
      TomSecretsControlFinding(
        kind: 'enclave_not_running',
        message: relayed == null
            ? 'this instance has Nitro Enclaves enabled but runs no enclave '
                  'parent: its secrets are not served from an enclave'
            : 'this instance has Nitro Enclaves enabled and its enclave '
                  'parent runs, but no enclave is connected '
                  '(${relayed['error']})',
        fix: relayed == null
            ? 'tsm enclave parent <config.json>, then nitro-cli run-enclave '
                  '--eif-path <the release\'s EIF>'
            : 'nitro-cli run-enclave --eif-path <the release\'s EIF>; '
                  'nitro-cli console shows why one stopped',
      ),
    if (image != null && image['expected'] != true)
      TomSecretsControlFinding(
        kind: 'enclave_unexpected',
        message:
            'the enclave runs PCR0 ${_pcr0(image['pcrs'])}, which the '
            'group\'s key file does not expect: no key policy tsm server '
            'enclave-policy writes names it, and KMS refuses it at its next '
            'start once the policy is written',
        fix:
            'on an approver: tsm server enclave-policy <group> --release '
            '<this image\'s release statement>, or run the image the group '
            'expects',
      ),
  ];
}

/// `tsm doctor` on an instance without a service of its own (a Nitro
/// enclave's parent, or an instance with enclaves enabled and nothing
/// running). Answers null when there is nothing of the kind here.
Future<int?> tsmDoctorEnclave(TsmContext c, TsmArgs a) async {
  final nitro = tsmNitroEnclavesEnabled(c.io.environment);
  final relayed = await tomSecretsReadEnclaveStatus(c.runtime);
  if (!nitro && relayed == null) return null;
  final enclave = (relayed?['enclave'] as Map?)?.cast<String, Object?>();
  final findings = [
    ...tsmEnclaveFindings(nitroEnabled: nitro, relayed: relayed),
    if (enclave != null) ...tsmAdminRiskFindings(status: enclave),
  ];
  final protection = (enclave?['identity'] as Map?)?['protection'];
  if (a.flag('json')) {
    tsmJson(c, {
      'enclaveParent': relayed != null,
      'identityProtection': ?protection,
      'findings': [for (final f in findings) f.toJson()],
    });
    return findings.isEmpty ? TsmExit.ok : 1;
  }
  if (protection != null) c.io.outln('identity protection $protection');
  if (findings.isEmpty) {
    c.io.outln('nothing to fix');
  } else {
    for (final f in findings) {
      c.io
        ..outln('${f.kind}: ${f.message}')
        ..outln('  fix: ${f.fix}');
    }
  }
  return findings.isEmpty ? TsmExit.ok : 1;
}
