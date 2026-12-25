// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Service upgrades (protocol.md 6.31):
///
/// - `tsm doctor` says what a sealed systemd credential is bound to (the
///   TPM alone, a signed PCR policy, raw PCR values, the host key) and what
///   a Windows system install's identity key is sealed to; a seal bound to
///   raw PCR values is a finding: a firmware, Secure Boot or kernel update
///   stops an unattended restart;
/// - `tsm doctor --update [--to <service>]` says what an update of this
///   machine would stop at: an ad-hoc signed service on macOS (its keychain
///   item trusts that one build, so the update asks once, and on a headless
///   Mac nobody answers), a seal bound to PCR values, and a state version
///   newer than the release about to be installed reads.
library;

import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'commands.dart';
import 'sealed_credential.dart';
import 'tsm_context.dart';

/// Where `tsm doctor` looks for sealed credentials when none is named: the
/// folder the tsm guide seals the master password into.
const String tsmCredentialFolder = '/etc/tsm';

/// A sealed credential found and what it is bound to (or why it could not
/// be read).
typedef TsmSeal = ({
  String file,
  TomSecretsSystemdCredential? seal,
  String? error,
});

/// The sealed credentials [files] (else every `*.cred` in
/// [tsmCredentialFolder] on Linux), read for their binding.
Future<List<TsmSeal>> tsmReadSeals(List<String> files) async {
  final named = [...files];
  if (named.isEmpty && Platform.isLinux) {
    final folder = Directory(tsmCredentialFolder);
    try {
      if (await folder.exists()) {
        await for (final f in folder.list()) {
          if (f is File && f.path.endsWith('.cred')) named.add(f.path);
        }
      }
    } on FileSystemException {
      // Not readable by this user (root's folder): named with --credential.
    }
  }
  named.sort();
  return [
    for (final f in named)
      await () async {
        try {
          return (
            file: f,
            seal: tomSecretsSystemdCredential(await File(f).readAsBytes()),
            error: null,
          );
        } on FileSystemException catch (e) {
          return (file: f, seal: null, error: e.osError?.message ?? e.message);
        } on FormatException catch (e) {
          return (file: f, seal: null, error: e.message);
        }
      }(),
  ];
}

/// The findings of [seals]: a seal bound to raw PCR values (`seal_pcrs`) and
/// one not sealed at all (`seal_none`).
List<TomSecretsControlFinding> tsmSealFindings(List<TsmSeal> seals) => [
  for (final s in seals)
    if (s.seal case final seal? when seal.boundToPcrValues)
      TomSecretsControlFinding(
        kind: 'seal_pcrs',
        message:
            '${s.file} is sealed to ${seal.describe()}: an update of the '
            'firmware, the Secure Boot keys or the kernel changes them, and '
            'an unattended restart then stops locked',
        fix:
            'seal it again to the TPM alone or to a signed PCR policy: '
            'systemd-ask-password -n | systemd-creds encrypt '
            '--name=tsm-master --with-key=tpm2 --tpm2-pcrs= - ${s.file} '
            '(or --tpm2-public-key=<key.pem> with --tpm2-signature=)',
      )
    else if (s.seal case final seal? when seal.unsealed)
      TomSecretsControlFinding(
        kind: 'seal_none',
        message: '${s.file} is not sealed to any key',
        fix:
            'seal it with --with-key=tpm2 --tpm2-pcrs= (or --with-key=host '
            'without a TPM)',
      ),
];

/// What an update would stop at (`tsm doctor --update`), from the facts
/// gathered: [macSignature] the service executable's `codesign -dv` output
/// on macOS (null elsewhere or unsigned), [headless] whether nobody is at
/// this Mac's screen, [seals], [manifest] this machine's state manifest
/// (`state.json`, null when it has none), [target] the state versions the
/// release about to be installed reads (null: not named), [targetService]
/// its version.
List<TomSecretsControlFinding> tsmUpdateFindings({
  String? macSignature,
  bool headless = false,
  List<TsmSeal> seals = const [],
  Map<String, Object?>? manifest,
  Map<String, Object?>? target,
  String? targetService,
}) {
  final findings = <TomSecretsControlFinding>[];
  if (macSignature != null && macSignature.contains('Signature=adhoc')) {
    findings.add(
      TomSecretsControlFinding(
        kind: 'adhoc_signature',
        message: headless
            ? 'the service is ad-hoc signed: its keychain item trusts this '
                  'build alone, so the updated service waits for a keychain '
                  'prompt nobody at this headless Mac answers'
            : 'the service is ad-hoc signed: its keychain item trusts this '
                  'build alone, so the updated service asks once at the '
                  'screen (Always Allow)',
        fix: headless
            ? 'update it with someone at the screen (or over screen sharing) '
                  'to answer the prompt once; a team-signed service needs '
                  'no answer'
            : 'answer the prompt with Always Allow after the update',
      ),
    );
  }
  findings.addAll(tsmSealFindings(seals));
  if (manifest != null && target != null) {
    final recorded = (manifest['stateVersion'] as Map? ?? const {})
        .cast<String, Object?>();
    final newer = [
      for (final MapEntry(:key, :value) in recorded.entries)
        if (value is int && value > ((target[key] as int?) ?? 0))
          '$key $value (it reads ${target[key] ?? 0})',
    ];
    if (newer.isNotEmpty) {
      findings.add(
        TomSecretsControlFinding(
          kind: 'state_newer',
          message:
              'this machine\'s state is newer than '
              '${targetService ?? 'the release about to be installed'} '
              'reads: ${newer.join(', ')}; it would refuse to start',
          fix: manifest['previous'] is Map
              ? 'install a release that reads it, or run tsm state rollback '
                    'first (the backups of the last migration are still '
                    'there)'
              : 'install a release that reads it (no backups are left to '
                    'roll back to)',
        ),
      );
    }
  }
  return findings;
}

/// `tsm doctor --update [--to <service>] [--credential <file>]`.
Future<int> tsmDoctorUpdate(TsmContext c, TsmArgs a) async {
  final service = await tsmServiceExecutable(c, a);
  final seals = await tsmReadSeals(a.all('credential'));
  String? signature;
  var headless = false;
  if (Platform.isMacOS && service != null) {
    final result = await Process.run('codesign', ['-dv', service]);
    signature = '${result.stderr}';
    headless = await _headlessMac(c);
  }
  Map<String, Object?>? manifest;
  if (service != null) {
    final answer = await tsmServiceHelper(c, service, {
      'stateVersions': {
        'dataDirectory': tomSecretsDataDirectory(environment: c.io.environment),
      },
    });
    manifest = (answer?['manifest'] as Map?)?.cast<String, Object?>();
  }
  Map<String, Object?>? target;
  String? targetService;
  if (a.option('to') case final to?) {
    final answer = await tsmServiceHelper(c, to, {'stateVersions': {}});
    if (answer == null || answer['known'] is! Map) {
      c.io.err.writeln(
        'tsm: $to answered no state versions (older than 0.100.0?)',
      );
      return TsmExit.of('unavailable');
    }
    target = (answer['known'] as Map).cast<String, Object?>();
    targetService = '${(answer['versions'] as Map?)?['service'] ?? to}';
  }
  final findings = tsmUpdateFindings(
    macSignature: signature,
    headless: headless,
    seals: seals,
    manifest: manifest,
    target: target,
    targetService: targetService,
  );
  if (a.flag('json')) {
    tsmJson(c, {
      'seals': [
        for (final s in seals)
          {'file': s.file, 'boundTo': s.seal?.describe(), 'error': ?s.error},
      ],
      'findings': [for (final f in findings) f.toJson()],
    });
  } else {
    tsmPrintSeals(c, seals);
    if (target == null) {
      c.io.outln(
        'state    not compared with a release: name its service with '
        '--to <service executable>',
      );
    }
    if (findings.isEmpty) {
      c.io.outln('nothing stops an update');
    } else {
      for (final f in findings) {
        c.io.outln('${f.kind}: ${f.message}');
        c.io.outln('  fix: ${f.fix}');
      }
    }
  }
  return findings.isEmpty ? TsmExit.ok : 1;
}

/// The `seal` lines: what each sealed credential is bound to.
void tsmPrintSeals(TsmContext c, List<TsmSeal> seals) {
  for (final s in seals) {
    c.io.outln(
      s.seal == null
          ? 'seal     ${s.file}: not read (${s.error})'
          : 'seal     ${s.file}: bound to ${s.seal!.describe()}',
    );
  }
}

/// Whether nobody of this user is at this Mac's screen: the console belongs
/// to someone else (or the login window), or tsm runs over SSH.
Future<bool> _headlessMac(TsmContext c) async {
  if ((c.io.environment['SSH_CONNECTION'] ?? '').isNotEmpty) return true;
  try {
    final owner = await Process.run('stat', ['-f%Su', '/dev/console']);
    final user = c.io.environment['USER'] ?? '';
    return '${owner.stdout}'.trim() != user;
  } on ProcessException {
    return true;
  }
}
