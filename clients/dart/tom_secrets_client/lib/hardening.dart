// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The process hardening of a Tom Secrets Manager process that holds
/// secrets — the secrets service at its start (part-service, Memory hygiene,
/// `status.hardening`) and the tsm server (`tom_secrets_relay`) — best
/// effort, through `tom_local_service`'s FFI calls:
///
/// - `noCoreDumps`: no core file (Linux and macOS: `setrlimit(RLIMIT_CORE,
///   0)`, read back with `getrlimit`); on Windows `SetErrorMode` keeps the
///   crash dialog and its dump from being offered;
/// - `notDumpable` (Linux): `prctl(PR_SET_DUMPABLE, 0)`, read back with
///   `PR_GET_DUMPABLE`; other users' and same-user debuggers cannot attach,
///   and `/proc/<pid>/` belongs to root;
/// - `notAttachable` (macOS): `ptrace(PT_DENY_ATTACH)`, so no debugger of
///   the user attaches to the running service;
/// - `privateFiles` (Linux and macOS): `umask(077)`, read back by setting it
///   again, so every file the service creates (its log, the offline cache,
///   the audit log, the agent's keys) is 0600 and every folder 0700: only
///   the user reads them, also where the data directory's own mode would
///   not stop it (a file moved elsewhere). On Windows the data directory's
///   ACL, inherited by what is inside, does this;
/// - `memoryAccessDenied` (Windows): the process DACL grants SYSTEM all
///   access and the owner only to wait for, query and end the process, so
///   nobody else reads or writes its memory (`PROCESS_VM_READ` /
///   `PROCESS_VM_WRITE`) or gets there another way.
///
/// The macOS hardened runtime is a signing flag of the build, not a call.
///
/// **Server mode** (tsm_vuln28, security.md, Process hardening): a server
/// on the `production` profile refuses to unlock while core dumps are on or
/// another process of the user could attach ([tomSecretsHardeningGaps]);
/// its memory is locked where the memory-lock limit allows it and swap is
/// checked ([tomSecretsHardenServer]), both warnings only.
///
/// What is measured and how is `tom_local_service`'s
/// (`tomLocalHardenProcess`, `tomLocalHardenServer`, `tomLocalHardeningGaps`);
/// this library keeps tsm's names and its wording for the operator.
library;

import 'package:tom_local_service/tom_local_service.dart';

/// Applies the hardening of this OS to the running process and answers what
/// it achieved, by measure. Never throws: a measure that fails is `false`.
Map<String, bool> tomSecretsHardenProcess() => tomLocalHardenProcess();

// ── Server mode: what a production server requires, and warns of ─────────

/// A protection a server-mode start on `production` requires and does not
/// have ([measure] `core_dumps` or `attach`), with the fix to name.
final class TomSecretsHardeningGap {
  /// [measure] missing; [fix] says what to change.
  const TomSecretsHardeningGap(this.measure, this.fix);

  /// `core_dumps` or `attach`.
  final String measure;

  /// What is wrong and how to fix it, for the operator.
  final String fix;

  /// As in `status.hardeningWarnings`.
  Map<String, Object?> toJson() => {'kind': measure, 'message': fix};
}

/// The protections missing from [hardening] (what
/// [tomSecretsHardenProcess] achieved) on [os] (`linux`, `macos`,
/// `windows`): core dumps off, and no other process of the user able to
/// attach (Linux: not dumpable, or a Yama [ptraceScope] of 2 or more;
/// macOS: `PT_DENY_ATTACH`; Windows: the process DACL). Empty when none is
/// missing; an OS without these measures misses both.
List<TomSecretsHardeningGap> tomSecretsHardeningGaps(
  Map<String, bool> hardening, {
  required String os,
  int? ptraceScope,
}) => [
  for (final gap in tomLocalHardeningGaps(
    hardening,
    os: os,
    ptraceScope: ptraceScope,
  ))
    TomSecretsHardeningGap(gap.measure, _serviceFix(gap, os) ?? gap.fix),
];

/// tsm's wording where the generic fix names "the program": the service,
/// and on Windows its system install.
String? _serviceFix(TomLocalHardeningGap gap, String os) =>
    switch ((gap.measure, os)) {
      ('core_dumps', 'windows') =>
        'crash dumps could not be turned off (SetErrorMode); turn '
            'off Windows Error Reporting\'s local dumps for the service',
      ('attach', 'macos') =>
        'another process of the user could attach (PT_DENY_ATTACH '
            'failed): start the service outside a debugger',
      ('attach', 'windows') =>
        'the process DACL could not be set: run the service as the user '
            'it serves (or tsm install --system)',
      _ => null,
    };

/// What a server-mode start measured beyond [tomSecretsHardenProcess]:
/// whether its memory is [memoryLocked] (and the memory-lock [memlockLimit]
/// in bytes, null: unlimited), the swap areas not known to be encrypted
/// ([unencryptedSwap]) and the Yama [ptraceScope] (Linux).
final class TomSecretsServerHardening {
  /// The measurements.
  const TomSecretsServerHardening({
    required this.memoryLocked,
    this.memlockLimit,
    this.memoryLockSupported = true,
    this.unencryptedSwap = const [],
    this.ptraceScope,
  });

  /// tsm's view of what `tom_local_service` measured.
  TomSecretsServerHardening.of(TomLocalServerHardening measured)
    : this(
        memoryLocked: measured.memoryLocked,
        memlockLimit: measured.memlockLimit,
        memoryLockSupported: measured.memoryLockSupported,
        unencryptedSwap: measured.unencryptedSwap,
        ptraceScope: measured.ptraceScope,
      );

  /// Whether the process's memory is locked (`mlockall`, Linux).
  final bool memoryLocked;

  /// The memory-lock limit in bytes; null: unlimited.
  final int? memlockLimit;

  /// Whether this OS's service locks its memory at all (Linux only).
  final bool memoryLockSupported;

  /// The swap areas not known to be encrypted.
  final List<String> unencryptedSwap;

  /// `/proc/sys/kernel/yama/ptrace_scope`, or null.
  final int? ptraceScope;

  /// The warnings it gives (`status.hardeningWarnings`): `memory_lock`
  /// while the memory is not locked, `swap` for an unencrypted swap.
  List<Map<String, Object?>> get warnings => [
    if (!memoryLocked)
      {
        'kind': 'memory_lock',
        'message': !memoryLockSupported
            ? 'the service does not lock its memory on this OS: pages '
                  'holding keys may be swapped out'
            : memlockLimit != null
            ? 'the memory-lock limit is too low ($memlockLimit bytes): pages '
                  'holding keys may be swapped out; set LimitMEMLOCK=infinity '
                  'in the systemd unit'
            : 'the memory could not be locked (mlockall): pages holding keys '
                  'may be swapped out',
        'limit': ?memlockLimit,
      },
    if (unencryptedSwap.isNotEmpty)
      {
        'kind': 'swap',
        'message':
            'swap not known to be encrypted (${unencryptedSwap.join(', ')}): '
            'memory written there, a hibernation image too, outlives the '
            'service; encrypt it (dm-crypt, zram) or turn it off',
        'areas': unencryptedSwap,
      },
  ];
}

/// Server mode: locks the process's memory, reads the ptrace scope and
/// checks swap. Linux locks all of it (`mlockall`, current and future pages
/// as they are touched: the Dart heap moves objects, so no single page holds
/// a key) only when the memory-lock limit is unlimited, since a finite one
/// would make a later allocation fail; other OSes lock nothing. Never
/// throws.
TomSecretsServerHardening tomSecretsHardenServer() =>
    TomSecretsServerHardening.of(tomLocalHardenServer());

/// The swap areas of a `/proc/swaps` [text] that [encrypted] does not call
/// encrypted; zram (memory) always is.
List<String> tomSecretsUnencryptedSwapIn(
  String text, {
  required bool Function(String area, String type) encrypted,
}) => tomLocalUnencryptedSwapIn(text, encrypted: encrypted);

/// Windows system install: lets [userSid], the user the service serves,
/// read who the service's process runs as, which its clients check before
/// they send anything (protocol.md 3.3): the process DACL grants the user
/// PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE (0x101000) and nothing
/// else, and the process token TOKEN_QUERY (0x8) beside the account
/// [serviceSid] and SYSTEM. Neither reaches the process's memory. Answers
/// whether both took.
bool tomSecretsAllowPeerQuery(String userSid, String serviceSid) =>
    tomLocalAllowPeerQuery(userSid, serviceSid);

/// Windows system install: enables SeDebugPrivilege in the service's token
/// (the install grants it to the service's account), so the service can
/// measure the programs of the user it serves, which run as another
/// account (their executable, arguments and working folder). Answers
/// whether it is enabled.
bool tomSecretsEnableDebugPrivilege() => tomLocalEnableDebugPrivilege();

/// Makes the socket files [paths] the user's alone (mode 0600), whatever
/// the umask they were bound under. Linux and macOS.
void tomSecretsOwnerOnly(List<String> paths) => tomLocalOwnerOnly(paths);
