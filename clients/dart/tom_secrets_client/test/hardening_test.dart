// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The process hardening (part-service, Memory hygiene; the service and the
/// tsm server share it), checked from
/// outside a hardened child process: Linux no core file and not dumpable
/// (`/proc/<pid>/` then belongs to root); Linux and macOS files written
/// 0600 (umask 077); macOS no core file; Windows the
/// process DACL refusing `PROCESS_VM_READ` to the same user, and the error
/// mode set.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_client/hardening.dart';

void main() {
  group('server mode (tsm_vuln28)', () {
    test('a production server requires core dumps off and attaching '
        'denied, each OS by its own measure', () {
      expect(
        tomSecretsHardeningGaps({
          'noCoreDumps': true,
          'notDumpable': true,
        }, os: 'linux'),
        isEmpty,
      );
      // Not dumpable failed: a Yama scope of 2 or more still denies it.
      expect(
        tomSecretsHardeningGaps(
          {'noCoreDumps': true, 'notDumpable': false},
          os: 'linux',
          ptraceScope: 2,
        ),
        isEmpty,
      );
      final linux = tomSecretsHardeningGaps(
        {'noCoreDumps': false, 'notDumpable': false},
        os: 'linux',
        ptraceScope: 1,
      );
      expect(linux.map((g) => g.measure), ['core_dumps', 'attach']);
      expect(linux.first.fix, contains('LimitCORE=0'));
      expect(linux.last.fix, contains('ptrace_scope'));
      expect(
        tomSecretsHardeningGaps({
          'noCoreDumps': true,
          'notAttachable': false,
        }, os: 'macos').map((g) => g.measure),
        ['attach'],
      );
      expect(
        tomSecretsHardeningGaps({
          'noCoreDumps': true,
          'memoryAccessDenied': true,
        }, os: 'windows'),
        isEmpty,
      );
      expect(
        tomSecretsHardeningGaps(const {}, os: 'windows').first.fix,
        contains('crash dumps'),
      );
    });

    test('the memory lock and swap are warnings naming the fix', () {
      const low = TomSecretsServerHardening(
        memoryLocked: false,
        memlockLimit: 8388608,
        unencryptedSwap: ['/dev/sda2'],
      );
      expect(low.warnings.map((w) => w['kind']), ['memory_lock', 'swap']);
      expect(low.warnings.first['message'], contains('LimitMEMLOCK=infinity'));
      expect(low.warnings.first['limit'], 8388608);
      expect(low.warnings.last['areas'], ['/dev/sda2']);
      expect(
        const TomSecretsServerHardening(memoryLocked: true).warnings,
        isEmpty,
      );
    });

    test('swap: zram and the areas on dm-crypt are encrypted', () {
      const swaps =
          'Filename\tType\tSize\tUsed\tPriority\n'
          '/dev/zram0  partition 4000 0 100\n'
          '/dev/dm-1   partition 8000 0 -2\n'
          '/dev/sda3   partition 8000 0 -3\n'
          '/swapfile   file      2000 0 -4\n';
      expect(
        tomSecretsUnencryptedSwapIn(
          swaps,
          encrypted: (area, _) => area == '/dev/dm-1',
        ),
        ['/dev/sda3', '/swapfile'],
      );
      expect(
        tomSecretsUnencryptedSwapIn(
          'Filename Type Size Used Priority\n',
          encrypted: (_, _) => false,
        ),
        isEmpty,
      );
    });
  });

  test('a hardened process is what status.hardening says, seen from '
      'outside', () async {
    final scratch = Directory('.dart_tool/hardening_test')
      ..createSync(recursive: true);
    final written = '${scratch.createTempSync('run').path}/written.txt';
    final child = await Process.start(Platform.resolvedExecutable, [
      'test/support/harden_child.dart',
      written,
    ]);
    addTearDown(() async {
      await child.stdin.close();
      child.kill();
    });
    final line = await child.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first;
    final report = jsonDecode(line) as Map;
    final achieved = (report['achieved'] as Map).cast<String, bool>();
    // The hardened process: on Windows dart.exe runs the script in a child.
    final hardened = report['pid'] as int;

    if (!Platform.isWindows) {
      expect(
        report['fileMode'],
        0x180,
        reason: 'a file the service writes is 0600 (umask 077)',
      );
    }
    if (Platform.isLinux) {
      expect(achieved, {
        'noCoreDumps': true,
        'notDumpable': true,
        'privateFiles': true,
      });
      final limits = File('/proc/$hardened/limits').readAsStringSync();
      expect(
        limits,
        matches(RegExp(r'Max core file size\s+0\s+0\s', multiLine: true)),
      );
      // A process that is not dumpable has its /proc files owned by root.
      final owner = await Process.run('stat', [
        '-c',
        '%u',
        '/proc/$hardened/environ',
      ]);
      expect((owner.stdout as String).trim(), '0');
      // Server mode: memory locked exactly where the limit is unlimited
      // (a finite one would fail later allocations), else the warning.
      final server = report['server'] as Map;
      expect(server['memoryLockSupported'], isTrue);
      expect(server['memoryLocked'], server['memlockLimit'] == null);
      if (server['memoryLocked'] != true) {
        expect(server['warnings'], contains('memory_lock'));
        final locked = RegExp(
          r'VmLck:\s+(\d+)',
        ).firstMatch(File('/proc/$hardened/status').readAsStringSync());
        expect(locked?.group(1), '0');
      }
      if (File('/proc/sys/kernel/yama/ptrace_scope').existsSync()) {
        expect(server['ptraceScope'], isA<int>());
      }
    } else if (Platform.isMacOS) {
      expect(achieved, {
        'noCoreDumps': true,
        'notAttachable': true,
        'privateFiles': true,
      });
      // macOS locks no memory and encrypts its own swap.
      final server = report['server'] as Map;
      expect(server['memoryLockSupported'], isFalse);
      expect(server['warnings'], ['memory_lock']);
    } else if (Platform.isWindows) {
      expect(achieved, {'noCoreDumps': true, 'memoryAccessDenied': true});
      final kernel32 = DynamicLibrary.open('kernel32.dll');
      final openProcess = kernel32
          .lookupFunction<
            IntPtr Function(Uint32, Int32, Uint32),
            int Function(int, int, int)
          >('OpenProcess');
      final closeHandle = kernel32
          .lookupFunction<Int32 Function(IntPtr), int Function(int)>(
            'CloseHandle',
          );
      // An elevated session (an administrator over SSH) may hold
      // SeDebugPrivilege enabled, which opens any process whatever its
      // DACL; the check is what an ordinary process of the same user can
      // do, so this process drops it first.
      _disableDebugPrivilege();
      const processVmRead = 0x0010;
      const processQueryLimited = 0x1000;
      expect(
        openProcess(processVmRead, 0, hardened),
        0,
        reason: 'the same user may not read its memory',
      );
      const processDupHandle = 0x0040;
      const processCreateThread = 0x0002;
      const writeDac = 0x40000;
      for (final right in [processDupHandle, processCreateThread, writeDac]) {
        expect(
          openProcess(right, 0, hardened),
          0,
          reason: 'no way around it: right 0x${right.toRadixString(16)}',
        );
      }
      final query = openProcess(processQueryLimited, 0, hardened);
      expect(query, isNot(0), reason: 'waiting for and querying it stays');
      closeHandle(query);
    }
  });
}

/// Disables SeDebugPrivilege in this process's token (Windows).
void _disableDebugPrivilege() {
  final advapi32 = DynamicLibrary.open('advapi32.dll');
  final kernel32 = DynamicLibrary.open('kernel32.dll');
  final currentProcess = kernel32
      .lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');
  final openToken = advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
        int Function(int, int, Pointer<IntPtr>)
      >('OpenProcessToken');
  final lookup = advapi32
      .lookupFunction<
        Int32 Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>),
        int Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>)
      >('LookupPrivilegeValueW');
  final adjust = advapi32
      .lookupFunction<
        Int32 Function(
          IntPtr,
          Int32,
          Pointer<Uint32>,
          Uint32,
          Pointer<Void>,
          Pointer<Void>,
        ),
        int Function(
          int,
          int,
          Pointer<Uint32>,
          int,
          Pointer<Void>,
          Pointer<Void>,
        )
      >('AdjustTokenPrivileges');
  const tokenAdjustPrivileges = 0x0020;
  const tokenQuery = 0x0008;
  final token = calloc<IntPtr>();
  final name = 'SeDebugPrivilege'.toNativeUtf16();
  // TOKEN_PRIVILEGES with one LUID_AND_ATTRIBUTES: count, LUID (low, high),
  // attributes 0 (disabled).
  final privileges = calloc<Uint32>(4);
  try {
    expect(
      openToken(currentProcess(), tokenAdjustPrivileges | tokenQuery, token),
      isNot(0),
    );
    expect(lookup(nullptr, name, privileges + 1), isNot(0));
    privileges[0] = 1;
    privileges[3] = 0;
    expect(adjust(token.value, 0, privileges, 0, nullptr, nullptr), isNot(0));
  } finally {
    calloc
      ..free(token)
      ..free(name)
      ..free(privileges);
  }
}
