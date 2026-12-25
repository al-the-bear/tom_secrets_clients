// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm`'s side of state that survives a new image (protocol.md
/// 6.31):
///
/// - `doctor --state`: a state directory on an overlay, in tmpfs or on a
///   container's root is a finding; a volume is not; `--ephemeral` says it
///   is meant;
/// - `TSM_STATE_DIR`: the data and pin directories below one folder;
/// - `start --state-from`: an empty data directory restored through the
///   service executable's restore mode (here a fake that records what it
///   is asked), a refusal mapped to its exit code, a set-up machine left
///   alone.
///
/// Sealing itself runs in the service (its sealed_state_test). Demo values
/// only.
@TestOn('vm && !windows')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/src/state.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

const _mountInfo = '''
22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u
23 22 0:22 / /proc rw - proc proc rw
24 22 8:1 /srv/tsm /var/lib/tsm rw,relatime - ext4 /dev/sda1 rw
25 22 0:23 / /run/tsm-service rw - tmpfs tmpfs rw
26 22 0:24 / /var/lib/tsm/memory rw - tmpfs tmpfs rw
27 22 8:2 / /data\\040disk rw - xfs /dev/sdb1 rw
''';

/// The fake service executable: the restore handover, recorded beside it,
/// answered as `answer.json` says.
const _fakeService = r'''#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
first = json.loads(sys.stdin.readline())
with open(os.path.join(here, "asked.jsonl"), "a") as f:
    f.write(json.dumps(first) + "\n")
with open(os.path.join(here, "answer.json")) as f:
    answer = json.load(f)
if "stateRestore" not in first:
    print(json.dumps({"status": "error", "code": "fake"}), flush=True)
    sys.exit(1)
if answer.get("restored"):
    d = first["stateRestore"]["dataDirectory"]
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "bootstrap.yaml"), "w") as f:
        f.write("host_keys: file:/control/hosts/groups/web-api.tsmx\n")
print(json.dumps(answer), flush=True)
''';

Future<({int code, String out, String err})> tsm(
  List<String> args,
  Map<String, String> environment,
) async {
  final out = BytesBuilder();
  final err = StringBuffer();
  final code = await tsmMain(
    args,
    TsmIo(
      writeOut: out.add,
      err: err,
      readSecret: (_) async => null,
      readLine: () async => null,
      environment: environment,
      keychain: () async => null,
      executableDirectory: '/nonexistent',
      runCommand: (command, env) async => 0,
    ),
  );
  return (code: code, out: utf8.decode(out.takeBytes()), err: '$err');
}

void main() {
  test('the mount of a path: the longest mount point holding it', () {
    expect(tsmMountOf('/var/lib/tsm', _mountInfo), ('/var/lib/tsm', 'ext4'));
    expect(tsmMountOf('/var/lib/tsm/memory/x', _mountInfo), (
      '/var/lib/tsm/memory',
      'tmpfs',
    ));
    expect(tsmMountOf('/opt/app', _mountInfo), ('/', 'overlay'));
    expect(tsmMountOf('/data disk/tsm', _mountInfo), ('/data disk', 'xfs'));
    expect(tsmMountOf('/var/lib/tsmx', _mountInfo), ('/', 'overlay'));
  });

  test('doctor --state findings: overlay, tmpfs and a container root are; '
      'a volume is not; --ephemeral makes them a note', () {
    List<String> kinds(String path, {bool container = true, bool e = false}) =>
        [
          for (final f in tsmStateFindings(
            path: path,
            mountInfo: _mountInfo,
            inContainer: container,
            ephemeral: e,
          ))
            f.kind,
        ];
    expect(kinds('/var/lib/tsm'), isEmpty);
    expect(kinds('/opt/app/state'), ['state_ephemeral']);
    expect(kinds('/var/lib/tsm/memory'), ['state_ephemeral']);
    expect(kinds('/run/tsm-service'), ['state_ephemeral']);
    expect(kinds('/opt/app/state', e: true), ['state_meant']);
    // The root of a machine (not a container) on a plain file system.
    const host = '1 0 8:1 / / rw - ext4 /dev/sda1 rw\n';
    expect(
      tsmStateFindings(
        path: '/var/lib/tsm',
        mountInfo: host,
        inContainer: false,
        ephemeral: false,
      ),
      isEmpty,
    );
    expect(
      tsmStateFindings(
        path: '/var/lib/tsm',
        mountInfo: host,
        inContainer: true,
        ephemeral: false,
      ).single.kind,
      'state_ephemeral',
    );
    final unchecked = tsmStateFindings(
      path: '/x',
      mountInfo: null,
      inContainer: false,
      ephemeral: false,
    ).single;
    expect(unchecked.note, isTrue);
  });

  test('doctor --state runs here: a finding exits 1, a note 0', () async {
    final dir = Directory.systemTemp.createTempSync('tsm_state_doctor');
    addTearDown(() => dir.deleteSync(recursive: true));
    final r = await tsm(
      ['doctor', '--state', '--json'],
      {...Platform.environment, 'TSM_DATA_DIR': dir.path},
    );
    final json = jsonDecode(r.out) as Map;
    final findings = (json['findings'] as List).cast<Map>();
    expect(
      r.code,
      findings.any((f) => f['note'] != true) ? 1 : 0,
      reason: r.err,
    );
  });

  test('TSM_STATE_DIR: the data directory and the pins below it; an '
      'explicit TSM_DATA_DIR wins', () {
    expect(tsmStateEnvironment({'HOME': '/h'}), {'HOME': '/h'});
    final env = tsmStateEnvironment({'TSM_STATE_DIR': '/var/lib/tsm'});
    expect(env['TSM_DATA_DIR'], '/var/lib/tsm');
    expect(env['TSM_CONFIG_DIR'], '/var/lib/tsm/config');
    expect(
      tsmStateEnvironment({
        'TSM_STATE_DIR': '/var/lib/tsm',
        'TSM_DATA_DIR': '/elsewhere',
      })['TSM_DATA_DIR'],
      '/elsewhere',
    );
  });

  group('start --state-from', () {
    late Directory root;
    late Map<String, String> env;
    setUp(() {
      root = Directory.systemTemp.createTempSync('tsm_state_from');
      final service = File('${root.path}/tom_secrets_service')
        ..writeAsStringSync(_fakeService);
      Process.runSync('chmod', ['755', service.path]);
      env = {
        ...Platform.environment,
        'TSM_DATA_DIR': '${root.path}/data',
        'TSM_RUNTIME_DIR': '${root.path}/run',
        'TSM_SERVICE': service.path,
      };
    });
    tearDown(() => root.deleteSync(recursive: true));

    List<Map> asked() => [
      if (File('${root.path}/asked.jsonl').existsSync())
        for (final l in File('${root.path}/asked.jsonl').readAsLinesSync())
          jsonDecode(l) as Map,
    ];

    void answer(Map<String, Object?> a) =>
        File('${root.path}/answer.json').writeAsStringSync(jsonEncode(a));

    test('an empty data directory: restored through the restore mode, '
        'then started', () async {
      answer({
        'restored': true,
        'member': 'web-api-7f3k',
        'files': 6,
        'sealedAt': '2026-12-25T10:00:00.000Z',
      });
      final r = await tsm([
        'start',
        '--state-from',
        's3://acme-tsm-state/web-api/web-api-7f3k.tsmstate',
        '--kms-endpoint',
        'https://kms.vpce.example',
      ], env);
      expect(r.out, contains('restored the sealed state of web-api-7f3k'));
      final restore = asked().first['stateRestore'] as Map;
      expect(restore['dataDirectory'], '${root.path}/data');
      expect(
        restore['from'],
        's3://acme-tsm-state/web-api/web-api-7f3k.tsmstate',
      );
      expect(restore['endpoint'], 'https://kms.vpce.example');
      // Then the service is started (the fake is no service: that fails,
      // after the restore).
      expect(File('${root.path}/data/bootstrap.yaml').existsSync(), isTrue);
    });

    test('a refusal: the KMS refused this identity', () async {
      answer({'error': 'kms', 'message': 'not authorized to use the key'});
      final r = await tsm([
        'start',
        '--state-from',
        'file:${root.path}/state.tsmstate',
      ], env);
      expect(r.code, 5);
      expect(r.err, contains('not authorized to use the key'));
    });

    test('a machine set up already is left alone (its volume wins)', () async {
      Directory('${root.path}/data').createSync();
      File('${root.path}/data/bootstrap.yaml').writeAsStringSync('x: 1\n');
      answer({'error': 'should not be asked'});
      await tsm([
        'start',
        '--state-from',
        'file:${root.path}/state.tsmstate',
      ], env);
      expect(asked().where((a) => a.containsKey('stateRestore')), isEmpty);
    });
  });
}
