// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State that survives a new image (protocol.md 6.31):
///
/// - `tsm state seal --to <kms key> --store <store>` asks a server group
///   member's service to seal its data directory under a cloud KMS key and
///   to seal it again after each change; `--remove` stops it; `tsm state
///   status` shows where and when;
/// - `tsm start --state-from <store>` restores a replaced instance's sealed
///   state into its empty data directory (the service executable's restore
///   mode, with this instance's cloud identity) before it starts;
/// - `tsm doctor --state` refuses a state directory on a container's own
///   layer or in memory (overlay, aufs, tmpfs, ramfs), unless `--ephemeral`
///   says that is meant (sealed state or members as cattle).
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'commands.dart';
import 'tsm_context.dart';

/// `tsm state seal|status|versions|rollback`.
Future<int> tsmState(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'seal, status, versions or rollback');
  switch (action) {
    case 'versions':
      return _stateVersions(c, a);
    case 'rollback':
      return _stateRollback(c, a);
    case 'seal':
      final remove = a.flag('remove');
      final to = a.option('to');
      final store = a.option('store');
      if (!remove && (to == null || store == null)) {
        throw TsmFailure.usage(
          'state seal takes --to <aws:|gcp:|azure:key> and --store '
          '<file:|s3://|ssm:|k8s-secret:>, or --remove',
        );
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await admin.request('state.seal', {
          if (remove) 'remove': true,
          'to': ?to,
          'store': ?store,
          'kmsEndpoint': ?a.option('kms-endpoint'),
        });
        c.io.outln(
          remove
              ? 'this member no longer seals its state (the sealed copy in '
                    'its store is left as it is)'
              : 'this member\'s state is sealed into $store under $to '
                    '(${answer['bytes']} bytes); it is sealed again after '
                    'each change',
        );
        return TsmExit.ok;
      });
    case 'status':
      return tsmWithAdmin(c, (admin) async {
        final status = await admin.request('status');
        final sealed = status['sealedState'];
        if (a.flag('json')) {
          tsmJson(c, {'sealedState': sealed});
        } else if (sealed is! Map) {
          c.io.outln('this service does not seal its state');
        } else {
          c.io.outln(
            'sealed into ${sealed['store']} under ${sealed['to']}'
            '${sealed['sealedAt'] == null ? '' : ', last at ${sealed['sealedAt']} (${sealed['bytes']} bytes)'}'
            '${sealed['allowed'] == true ? '' : ' — its group no longer allows it'}'
            '${sealed['error'] == null ? '' : ' — ${sealed['error']}'}',
          );
        }
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage(
        'state takes seal, status, versions or rollback, not $action',
      );
  }
}

/// `tsm state versions` (protocol.md 6.31): the state versions the service
/// executable reads and those this machine's data directory records, with
/// a migration not yet confirmed by a good start.
Future<int> _stateVersions(TsmContext c, TsmArgs a) async {
  final service = await tsmServiceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final dataDirectory = tomSecretsDataDirectory(environment: c.io.environment);
  final answer = await tsmServiceHelper(c, service, {
    'stateVersions': {'dataDirectory': dataDirectory},
  });
  if (answer == null || answer['error'] != null) {
    c.io.err.writeln(
      'tsm: the state versions could not be read: '
      '${answer?['message'] ?? 'no answer'}',
    );
    return TsmExit.of('unavailable');
  }
  if (a.flag('json')) {
    tsmJson(c, answer);
    return TsmExit.ok;
  }
  final known = (answer['known'] as Map? ?? const {}).cast<String, Object?>();
  final manifest = answer['manifest'] as Map?;
  final recorded = (manifest?['stateVersion'] as Map? ?? const {})
      .cast<String, Object?>();
  final versions = answer['versions'] as Map?;
  c.io.outln('service  ${versions?['service']} reads:');
  for (final MapEntry(:key, :value) in known.entries) {
    final at = manifest == null ? 'new' : '${recorded[key] ?? 0}';
    c.io.outln('  $key  $value  (this machine: $at)');
  }
  if (manifest?['previous'] case final Map previous) {
    c.io.outln(
      'migrated from ${previous['service']} at ${manifest!['migrated']}; '
      '`tsm state rollback` puts back the state before it until the next '
      'good start',
    );
  }
  return TsmExit.ok;
}

/// `tsm state rollback` (protocol.md 6.31): with the service stopped, the
/// backups of the last migration of this machine's state are put back, so
/// the service version before the update reads it again.
Future<int> _stateRollback(TsmContext c, TsmArgs a) async {
  final service = await tsmServiceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final dataDirectory = tomSecretsDataDirectory(environment: c.io.environment);
  final answer = await tsmServiceHelper(c, service, {
    'stateRollback': {'dataDirectory': dataDirectory},
  });
  if (answer != null && answer['rolledBack'] == true) {
    final restored = (answer['restored'] as List? ?? const []).length;
    final back = answer['service'];
    c.io.outln(
      'rolled back: $restored file(s) put back; the state is as '
      '${back == null ? 'before state versions' : 'service $back wrote it'}'
      ': install that version (or the release before the update) and run '
      'tsm start',
    );
    return TsmExit.ok;
  }
  c.io.err.writeln(
    'tsm: nothing rolled back: ${answer?['message'] ?? 'no answer'}',
  );
  return switch (answer?['error']) {
    'running' => TsmExit.of('unavailable'),
    'nothing' => TsmExit.of('not_found'),
    _ => TsmExit.of('internal'),
  };
}

/// Restores the sealed state at [from] into this machine's data directory
/// through the service executable [service]'s restore mode (with this
/// instance's cloud identity; the KMS at [endpoint] when named).
Future<int> tsmRestoreState(
  TsmContext c,
  String service, {
  required String from,
  String? endpoint,
}) async {
  final dataDirectory = tomSecretsDataDirectory(environment: c.io.environment);
  final process = await Process.start(
    service,
    const [],
    environment: c.io.environment,
  );
  final stderrDone = process.stderr.drain<void>();
  process.stdin.writeln(
    jsonEncode({
      'stateRestore': {
        'dataDirectory': dataDirectory,
        'from': from,
        'endpoint': ?endpoint,
      },
    }),
  );
  await process.stdin.close();
  final lines = await process.stdout
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .toList();
  await process.exitCode;
  await stderrDone;
  final answer = lines.isEmpty ? null : jsonDecode(lines.first);
  if (answer is Map && answer['restored'] == true) {
    c.io.outln(
      'restored the sealed state of ${answer['member']} '
      '(${answer['files']} files, sealed ${answer['sealedAt']}) from $from',
    );
    return TsmExit.ok;
  }
  final reason = answer is Map ? '${answer['error']}' : 'no answer';
  c.io.err.writeln(
    'tsm: the sealed state at $from was not restored ($reason'
    '${answer is Map && answer['message'] != null ? ': ${answer['message']}' : ''})',
  );
  return switch (reason) {
    'kms' => TsmExit.of('denied'),
    'store' => TsmExit.of('not_found'),
    'state_version' => TsmExit.of('unsupported'),
    _ => TsmExit.of('unavailable'),
  };
}

/// A finding of `tsm doctor --state`.
final class TsmStateFinding {
  /// A finding of [kind] with [message] and how to [fix] it.
  const TsmStateFinding(this.kind, this.message, this.fix);

  /// `state_ephemeral` (a container's own layer or memory) or
  /// `state_unchecked` (a note: this OS is not checked).
  final String kind;

  /// What is wrong.
  final String message;

  /// What to do.
  final String fix;

  /// Whether it is a note, not a fault.
  bool get note => kind == 'state_unchecked' || kind == 'state_meant';

  /// As JSON.
  Map<String, Object?> toJson() => {
    'kind': kind,
    'message': message,
    'fix': fix,
    if (note) 'note': true,
  };
}

/// The mount of [path] in [mountInfo] (`/proc/self/mountinfo`): the entry
/// with the longest mount point that holds [path], as `(mount point, file
/// system type)`, or null.
(String, String)? tsmMountOf(String path, String mountInfo) {
  (String, String)? best;
  for (final line in const LineSplitter().convert(mountInfo)) {
    final parts = line.split(' ');
    final dash = parts.indexOf('-');
    if (parts.length < 5 || dash < 0 || dash + 1 >= parts.length) continue;
    // Octal escapes of spaces and the like in the mount point.
    final point = parts[4].replaceAllMapped(
      RegExp(r'\\([0-7]{3})'),
      (m) => String.fromCharCode(int.parse(m.group(1)!, radix: 8)),
    );
    final inside = point == '/' || path == point || path.startsWith('$point/');
    if (!inside) continue;
    if (best == null || point.length >= best.$1.length) {
      best = (point, parts[dash + 1]);
    }
  }
  return best;
}

/// The findings of `tsm doctor --state` for the state directory [path]:
/// on a container's own layer (overlay, aufs, or the root of a container)
/// or in memory (tmpfs, ramfs) it is gone with the instance, which then
/// must pair or enroll again; [ephemeral] says that is meant. [mountInfo]
/// null: an OS without `/proc/self/mountinfo` (a note only).
List<TsmStateFinding> tsmStateFindings({
  required String path,
  required String? mountInfo,
  required bool inContainer,
  required bool ephemeral,
}) {
  if (mountInfo == null) {
    return [
      TsmStateFinding(
        'state_unchecked',
        'where $path lies is checked on Linux only',
        'keep it on a disk that outlives the machine\'s image',
      ),
    ];
  }
  final mount = tsmMountOf(path, mountInfo);
  if (mount == null) return const [];
  final (point, type) = mount;
  final layer =
      const {'overlay', 'aufs'}.contains(type) || (inContainer && point == '/');
  final memory = const {'tmpfs', 'ramfs'}.contains(type);
  if (!layer && !memory) return const [];
  final where = memory
      ? 'in memory ($type at $point)'
      : 'on the container\'s own layer ($type at $point)';
  if (ephemeral) {
    return [
      TsmStateFinding(
        'state_meant',
        'the state at $path is $where, as --ephemeral says is meant',
        'a replaced instance restores sealed state (tsm start --state-from) '
            'or enrolls again by its group\'s policy',
      ),
    ];
  }
  return [
    TsmStateFinding(
      'state_ephemeral',
      'the state at $path is $where: a new image or a restart loses this '
          'device\'s identity key, keys, pins and audit chain, and the '
          'machine must pair or enroll again',
      'mount a volume at $path (TSM_STATE_DIR; a Compose volume, a hostPath, '
          'a volume claim), or say --ephemeral where sealed state or members '
          'as cattle are meant',
    ),
  ];
}

/// Whether this process runs in a container: `/.dockerenv`, a cgroup of
/// Docker, containerd or Kubernetes, or a pod's environment.
bool tsmInContainer(Map<String, String> environment) {
  if (File('/.dockerenv').existsSync()) return true;
  if ((environment['KUBERNETES_SERVICE_HOST'] ?? '').isNotEmpty) return true;
  try {
    final cgroup = File('/proc/1/cgroup').readAsStringSync();
    return RegExp(r'docker|containerd|kubepods|libpod').hasMatch(cgroup);
  } on FileSystemException {
    return false;
  }
}

/// `tsm doctor --state [--ephemeral]`: the state directory's place checked
/// (exit 1 on a finding; the node image's entrypoint runs it first).
Future<int> tsmDoctorState(TsmContext c, TsmArgs a) async {
  final env = c.io.environment;
  final path = Directory(
    tomSecretsDataDirectory(environment: env),
  ).absolute.path;
  String? mountInfo;
  try {
    mountInfo = File('/proc/self/mountinfo').readAsStringSync();
  } on FileSystemException {
    mountInfo = null;
  }
  var real = path;
  try {
    real = Directory(path).resolveSymbolicLinksSync();
  } on FileSystemException {
    // Not made yet: its place is the parent's.
  }
  final findings = tsmStateFindings(
    path: real,
    mountInfo: mountInfo,
    inContainer: tsmInContainer(env),
    ephemeral: a.flag('ephemeral'),
  );
  if (a.flag('json')) {
    tsmJson(c, {
      'state': path,
      'findings': [for (final f in findings) f.toJson()],
    });
  } else if (findings.isEmpty) {
    c.io.outln('the state at $path outlives the machine\'s image');
  } else {
    for (final f in findings) {
      c.io.outln('${f.kind}: ${f.message}');
      c.io.outln('  fix: ${f.fix}');
    }
  }
  return findings.any((f) => !f.note) ? 1 : TsmExit.ok;
}
