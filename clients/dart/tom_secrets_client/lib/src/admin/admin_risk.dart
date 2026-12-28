// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What root or an administrator of a server machine reaches
/// (protocol.md 6.11, security.md): the protection level of the service's
/// identity key (`status.identity.protection`), the admin-breach warning
/// every server setup shows (`tsm pair --server`, `tsm server make`, `tsm
/// server switch`, `tsm install --system`, the manager app's Pairing
/// screen), and when an acknowledgement of it is due again.
library;

import 'dart:convert';
import 'dart:io';

/// How the secret half of a service's identity key is protected, weakest
/// first (`status.identity.protection`).
enum TomSecretsIdentityProtection {
  /// A plain file the user's programs read (Linux without the system
  /// install).
  file,

  /// Behind the user's account only: Windows DPAPI in the user's scope,
  /// which any program of the user unseals.
  user,

  /// A macOS keychain item that trusts the service's code signature alone.
  signature,

  /// Sealed to the TPM by the Linux or Windows system install.
  tpm,

  /// Behind the system install's boundary: the Linux system install's
  /// directory, the Windows service account, or a root service's file.
  system,

  /// **[D]** On a confidential VM (SEV-SNP, TDX) whose slot key an approver
  /// releases only to the attested launch measurement: the cloud's
  /// hypervisor and a copy of its disk get no key, root inside the VM still
  /// reads its memory.
  confidential,

  /// Released only to the measured service (a measured key release).
  measured;

  /// The wire name.
  String get id => name;

  /// Whether only the user's account protects the key ([file], [user]).
  bool get weak => this == file || this == user;

  /// Whether this level is below [other].
  bool isBelow(TomSecretsIdentityProtection other) => index < other.index;

  /// The level written as [id], or null.
  static TomSecretsIdentityProtection? of(String? id) =>
      values.where((v) => v.name == id).firstOrNull;

  /// The level of an identity key kept in [kept] (`status.identity.kept`:
  /// `keychain`, `dpapi`, `tpm`, `system`, `measured`, `file`). A plain
  /// file a root service keeps only root reads ([rootKeepsFile]): `system`.
  static TomSecretsIdentityProtection fromKept(
    String? kept, {
    bool rootKeepsFile = false,
  }) => switch (kept) {
    'measured' => measured,
    'system' => system,
    'tpm' => tpm,
    'keychain' => signature,
    'dpapi' => user,
    _ => rootKeepsFile ? system : file,
  };
}

/// Why a setup weakens the protection further than root alone (the
/// stronger warning): the identity key behind the user's account only, an
/// ad-hoc signed macOS service, core dumps, attaching, unencrypted swap.
enum TomSecretsAdminRiskWeakening {
  /// The identity key in a plain file.
  identityFile,

  /// The identity key behind Windows DPAPI in the user's scope.
  identityUser,

  /// An ad-hoc signed macOS service.
  identitySignature,

  /// Core dumps are on.
  coreDumps,

  /// Another process of the user can attach.
  attach,

  /// Swap is not encrypted.
  swap;

  /// The wire name (`identity_file`, `core_dumps`, ...).
  String get id => switch (this) {
    identityFile => 'identity_file',
    identityUser => 'identity_user',
    identitySignature => 'identity_signature',
    coreDumps => 'core_dumps',
    attach => 'attach',
    swap => 'swap',
  };

  /// What it means, for the operator (tsm's wording; the app has its own,
  /// translated).
  String get text => switch (this) {
    identityFile =>
      'the identity key is a plain file any program of the user reads '
          '(Linux: sudo tsm install --system)',
    identityUser =>
      'the identity key is protected only by the user\'s account (Windows '
          'DPAPI): any program of the user unseals it (tsm install --system '
          '--user <name>, elevated)',
    identitySignature =>
      'the service is ad-hoc signed: an update asks the keychain again, and '
          'answering Allow hands the key to the asking program, until the '
          'team-signed service is installed',
    coreDumps => 'core dumps are on',
    attach => 'another process of the user can attach to the service',
    swap => 'swap is not encrypted',
  };
}

/// The admin-breach warning of a server [host] serving [vaults] (their
/// names), its identity key protected at [protection].
final class TomSecretsAdminRiskWarning {
  /// The warning; [adHocSigned] for an ad-hoc signed macOS service, the
  /// [hardening] warning kinds of `status.hardeningWarnings` (`core_dumps`,
  /// `attach`, `swap`, ...).
  TomSecretsAdminRiskWarning({
    required this.host,
    required Iterable<String> vaults,
    required this.protection,
    this.adHocSigned = false,
    Iterable<String> hardening = const [],
  }) : vaults = ({...vaults}.toList()..sort()),
       hardening = {...hardening};

  /// The server machine.
  final String host;

  /// The vaults it serves, sorted.
  final List<String> vaults;

  /// Its identity key's protection.
  final TomSecretsIdentityProtection protection;

  /// Whether the macOS service is ad-hoc signed.
  final bool adHocSigned;

  /// The hardening warning kinds.
  final Set<String> hardening;

  /// Whether the keys came through a measured key release (a Nitro
  /// enclave): the reduced warning, which names the values its grants give,
  /// not the vaults as wholly exposed.
  bool get measured => protection == TomSecretsIdentityProtection.measured;

  /// Whether the server runs on a confidential VM whose key an approver
  /// releases only to its attested launch measurement: root inside the VM
  /// still reads every vault, the hypervisor and a disk copy do not.
  bool get confidential =>
      protection == TomSecretsIdentityProtection.confidential;

  /// Always true: every server setup shows a warning, a measured key
  /// release the reduced one ([measured]).
  @Deprecated('every setup shows a warning; removed with 0.5.0')
  bool get required => true;

  /// What weakens the protection further (empty: the plain warning).
  List<TomSecretsAdminRiskWeakening> get weakenings => [
    if (protection == TomSecretsIdentityProtection.file)
      TomSecretsAdminRiskWeakening.identityFile,
    if (protection == TomSecretsIdentityProtection.user)
      TomSecretsAdminRiskWeakening.identityUser,
    if (adHocSigned && protection == TomSecretsIdentityProtection.signature)
      TomSecretsAdminRiskWeakening.identitySignature,
    if (hardening.contains('core_dumps'))
      TomSecretsAdminRiskWeakening.coreDumps,
    if (hardening.contains('attach')) TomSecretsAdminRiskWeakening.attach,
    if (hardening.contains('swap')) TomSecretsAdminRiskWeakening.swap,
  ];

  /// Whether the stronger warning applies.
  bool get strong => weakenings.isNotEmpty;

  /// `strong` or `standard`.
  String get level => strong ? 'strong' : 'standard';

  /// The warning as `tsm` prints it.
  String get text {
    final lines = <String>[
      if (confidential)
        'Anyone who gains root or administrator rights inside $host\'s '
            'confidential VM can read every secret in the vaults it serves:'
      else if (measured)
        'Anyone who gains root or administrator rights on $host reads the '
            'values its grants give the programs there, as they receive '
            'them. The vaults it serves stay sealed in its enclave, whose '
            'keys KMS releases only to the measured image:'
      else
        'Anyone who gains root or administrator rights on $host can read '
            'every secret in the vaults it serves:',
      if (vaults.isEmpty)
        '  (none yet: the vaults its approvers give it)'
      else
        for (final v in vaults) '  - $v',
      '',
      if (measured)
        'Safe even then: the secrets of these vaults no grant gives a '
            'program there, the vaults\' keys, the primary vault, other '
            'servers\' vaults and the approver keys.'
      else if (confidential)
        'Safe even then: the primary vault, other servers\' vaults and the '
            'approver keys. The cloud\'s hypervisor and its operators, and '
            'a copy of the VM\'s disk started elsewhere, get no key: an '
            'approver releases it only to the attested launch measurement.'
      else
        'Safe even then: the primary vault, other servers\' vaults and the '
            'approver keys.',
      'What limits the damage: per-server vaults, short-lived derived '
          'credentials, the lag and unusual-use alerts, "This device was '
          'compromised" and rotating its secrets.',
      if (measured || confidential)
        'It is asked again if the server\'s keys are ever protected less '
            'than by the release to its ${measured ? 'measured image' : 'attested launch measurement'}.'
      else
        'A measured key release, where this platform offers one (a Nitro '
            'enclave), reduces this warning to the values its grants give.',
    ];
    if (strong) {
      lines
        ..add('')
        ..add('WARNING: this setup weakens it further:');
      for (final w in weakenings) {
        lines.add('  - ${w.text}');
      }
    }
    return lines.join('\n');
  }

  /// The acknowledgement of this warning by [by] at [at], as the device
  /// record (`adminRisk`), the audit and `status.adminRisk` carry it.
  Map<String, Object?> acknowledgement({
    required String by,
    required DateTime at,
  }) => {
    'acknowledged': true,
    'by': by,
    'at': at.toUtc().toIso8601String(),
    'level': protection.id,
    'vaults': vaults,
    if (strong) 'warning': level,
  };

  /// Why an acknowledgement is due: null when [recorded] (an
  /// [acknowledgement]) covers this warning; `unacknowledged` without one,
  /// `vaults` when the served vaults grew beyond it, `level` when the
  /// protection dropped below it.
  String? raisedSince(Map<String, Object?>? recorded) =>
      tomSecretsAdminRiskRaised(
        recorded,
        vaults: vaults,
        protection: protection,
      );
}

/// Why the admin-breach warning is due again for a server serving [vaults]
/// at [protection], against its [recorded] acknowledgement: null when it
/// covers them; `unacknowledged`, `vaults` (a vault it did not name),
/// `level` (a protection below the one it named: an acknowledgement at
/// `measured` is asked again once the keys are protected less).
String? tomSecretsAdminRiskRaised(
  Map<String, Object?>? recorded, {
  required Iterable<String> vaults,
  required TomSecretsIdentityProtection protection,
}) {
  if (recorded == null || recorded['acknowledged'] != true) {
    return 'unacknowledged';
  }
  final named = {
    for (final v in (recorded['vaults'] as List? ?? const [])) '$v',
  };
  if (!vaults.every(named.contains)) return 'vaults';
  final level = TomSecretsIdentityProtection.of(recorded['level'] as String?);
  if (level == null || protection.isBelow(level)) return 'level';
  return null;
}

/// The file in a service's data directory holding the acknowledgement the
/// operator gave on the server machine itself (`tsm pair --server`, `tsm
/// server switch`, `tsm install --system`, `tsm server acknowledge-risk`):
/// the service reports it (`status.adminRisk`) and audits it (`admin_risk`),
/// and its approvers write it into the server's device record.
const String tomSecretsAdminRiskFile = 'admin-risk.json';

/// Writes [acknowledgement] into [dataDirectory]'s [tomSecretsAdminRiskFile]
/// (the user's alone).
void tomSecretsWriteAdminRisk(
  String dataDirectory,
  Map<String, Object?> acknowledgement,
) {
  final file = File(
    '$dataDirectory${Platform.pathSeparator}$tomSecretsAdminRiskFile',
  );
  file.parent.createSync(recursive: true);
  file.writeAsStringSync('${jsonEncode(acknowledgement)}\n');
  if (!Platform.isWindows) {
    Process.runSync('chmod', ['600', file.path]);
  }
}

/// The acknowledgement in [dataDirectory]'s [tomSecretsAdminRiskFile], or
/// null (none, or not readable as one).
Map<String, Object?>? tomSecretsReadAdminRisk(String dataDirectory) {
  final file = File(
    '$dataDirectory${Platform.pathSeparator}$tomSecretsAdminRiskFile',
  );
  try {
    final json = jsonDecode(file.readAsStringSync());
    return json is Map ? json.cast<String, Object?>() : null;
  } on Object {
    return null;
  }
}
