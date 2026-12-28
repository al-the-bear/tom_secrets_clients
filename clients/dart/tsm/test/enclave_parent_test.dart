// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A Nitro enclave's parent instance (security.md, Measured key
/// release): `tsm status` reads the enclave's status through the parent's
/// status socket, `tsm doctor` names an instance with Nitro Enclaves
/// enabled that runs no enclave and an enclave the group does not expect,
/// and `tsm enclave parent` starts the parent mode and waits for it. A
/// stand-in parent answers on the socket; the service executable is a
/// script. Demo values only.
@TestOn('linux || mac-os')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

import 'support/demo.dart';

/// The enclave's status as the service answers its parent, abridged.
Map<String, Object?> _enclave({bool expected = true}) => {
  'locked': false,
  'mode': 'server',
  'service': {'version': '0.127.0'},
  'hostKeys': {'state': 'current', 'version': 4},
  'identity': {
    'kept': 'measured',
    'protection': 'measured',
    'words': 'apple banana cherry delta echo foxtrot golf hotel',
    'enclave': {
      'pcrs': 'pcr0:${'11' * 48} pcr1:${'21' * 48}',
      'expected': expected,
    },
  },
  'adminRisk': {'needed': false, 'level': 'measured', 'vaultCount': 2},
};

void main() {
  late Demo demo;
  ServerSocket? parent;

  setUp(() async {
    demo = await Demo.create();
    Directory(demo.runtimeDirectory).createSync(recursive: true);
    Process.runSync('chmod', ['700', demo.runtimeDirectory]);
  });
  tearDown(() async => parent?.close());

  /// A stand-in parent answering [answer] on the status socket.
  Future<void> serve(Map<String, Object?> answer) async {
    final path = demo.runtime.enclaveStatusSocket;
    parent = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    Process.runSync('chmod', ['600', path]);
    parent!.listen((s) async {
      s.writeln(jsonEncode(answer));
      await s.flush();
      await s.close();
    });
  }

  final parentFacts = {
    'version': '0.127.0',
    'pid': 4242,
    'connected': true,
    'since': '2026-12-28T10:00:00.000Z',
  };

  test('tsm status reads the enclave through its parent: the level '
      'measured, the image, the vaults counted', () async {
    await serve({'parent': parentFacts, 'enclave': _enclave()});
    final run = await demo.tsm(['status']);
    expect(run.code, 0, reason: run.err);
    expect(run.text, contains('parent   running (pid 4242)'));
    expect(run.text, contains('enclave  unlocked, version 0.127.0'));
    expect(
      run.text,
      contains(
        'identity protection measured — its keys released only to the '
        'measured enclave image',
      ),
    );
    expect(run.text, contains('the image the group expects'));
    expect(run.text, contains('serves   2 vault(s)'));
    expect(run.text, contains('relayed by the parent'));
    final ready = await demo.tsm(['status', '--ready']);
    expect(ready.code, 0, reason: ready.err);
    expect(ready.text.trim(), 'ready');
    final json = await demo.tsm(['status', '--json']);
    expect((jsonDecode(json.text) as Map)['enclaveParent'], isTrue);
  });

  test('without an enclave: not running, and doctor says so', () async {
    await serve({
      'parent': {...parentFacts, 'connected': false},
      'error': 'no_enclave',
    });
    final run = await demo.tsm(['status']);
    expect(run.code, isNot(0));
    expect(run.text, contains('no enclave connected'));
    expect((await demo.tsm(['status', '--ready'])).code, isNot(0));
    final device = File('${demo.dir}/nitro_enclaves')..writeAsStringSync('');
    demo.environmentOverrides = {'TSM_NITRO_ENCLAVES_DEVICE': device.path};
    final doctor = await demo.tsm(['doctor']);
    expect(doctor.code, 1);
    expect(doctor.text, contains('enclave_not_running'));
    expect(doctor.text, contains('no enclave is connected'));
  });

  test('doctor: Nitro Enclaves enabled and no parent at all', () async {
    final device = File('${demo.dir}/nitro_enclaves')..writeAsStringSync('');
    demo.environmentOverrides = {'TSM_NITRO_ENCLAVES_DEVICE': device.path};
    final doctor = await demo.tsm(['doctor', '--json']);
    expect(doctor.code, 1);
    final findings = (jsonDecode(doctor.text) as Map)['findings'] as List;
    expect(
      [for (final f in findings) (f as Map)['kind']],
      ['enclave_not_running'],
    );
    expect('${findings.single}', contains('tsm enclave parent'));
  });

  test('doctor: an enclave whose image the group does not expect', () async {
    await serve({'parent': parentFacts, 'enclave': _enclave(expected: false)});
    final doctor = await demo.tsm(['doctor']);
    expect(doctor.code, 1);
    expect(doctor.text, contains('identity protection measured'));
    expect(doctor.text, contains('enclave_unexpected'));
    expect(doctor.text, contains('tsm server enclave-policy'));
    final status = await demo.tsm(['status']);
    expect(status.text, contains('NOT an image the group\'s key file'));
    // The expected image and no device: nothing to fix.
    await parent!.close();
    await serve({'parent': parentFacts, 'enclave': _enclave()});
    final fine = await demo.tsm(['doctor']);
    expect(fine.code, 0, reason: fine.text);
    expect(fine.text, contains('nothing to fix'));
  });

  test('tsm enclave parent starts the parent mode and waits for it', () async {
    final config = File('${demo.dir}/parent.json')..writeAsStringSync('{}');
    final service = File('${demo.dir}/service.sh')
      ..writeAsStringSync(
        '#!/bin/sh\n'
        'echo "\$1 \$2 \$TSM_ENCLAVE_PARENT_LOG" > "${demo.dir}/args"\n'
        'echo \'{"status":"ready","mode":"enclave-parent"}\'\n'
        'exec sleep 30\n',
      );
    Process.runSync('chmod', ['700', service.path]);
    final run = await demo.tsm([
      'enclave', 'parent', config.path, '--service', service.path, //
    ]);
    expect(run.code, 0, reason: run.err);
    expect(run.text, contains('enclave parent started (pid '));
    final pid = int.parse(RegExp(r'pid (\d+)').firstMatch(run.text)![1]!);
    addTearDown(() => Process.killPid(pid));
    expect(
      File('${demo.dir}/args').readAsStringSync().trim(),
      '--enclave-parent ${config.path} '
      '${demo.runtimeDirectory}/enclave-parent.log',
    );
    // A parent that does not start says why.
    final failing = File('${demo.dir}/failing.sh')
      ..writeAsStringSync(
        '#!/bin/sh\n'
        'echo \'{"status":"error","message":"no sealed state"}\'\n',
      );
    Process.runSync('chmod', ['700', failing.path]);
    final failed = await demo.tsm([
      'enclave', 'parent', config.path, '--service', failing.path, //
    ]);
    expect(failed.code, isNot(0));
    expect(failed.err, contains('no sealed state'));
    // A missing configuration file.
    final missing = await demo.tsm(['enclave', 'parent', '${demo.dir}/none']);
    expect(missing.code, isNot(0));
    expect(missing.err, contains('no parent configuration'));
  });
}
