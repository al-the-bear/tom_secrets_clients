// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm`'s side of server groups and enrollment (protocol.md 6.27):
/// `doctor --image` finding a planted key file and passing a clean folder,
/// `--ttl`, `enroll --import` putting the key file carried back where the
/// bootstrap names it, and `start` ignoring a token on a machine set up
/// already. The flows with a running service are in integration_test.dart.
/// Demo values only.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/src/groups.dart' show tsmTtl;
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

const _token =
    'tsmenroll1.web-api.y77tjflv753tzhze.'
    '0iZfiiDtbH8RfWxVojChKxJU9fbyMKoRgS6t55l6lvo';

/// Runs `tsm` [args] with [environment]; answers the exit code and what it
/// wrote.
Future<({int code, String out, String err})> tsm(
  List<String> args, {
  Map<String, String> environment = const {},
}) async {
  final out = BytesBuilder();
  final err = StringBuffer();
  final printed = StringBuffer();
  final code = await runZoned(
    () => tsmMain(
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
    ),
    zoneSpecification: ZoneSpecification(
      print: (self, parent, zone, line) => printed.writeln(line),
    ),
  );
  return (
    code: code,
    out: '${utf8.decode(out.takeBytes())}$printed',
    err: '$err',
  );
}

void main() {
  late Directory root;
  setUp(() => root = Directory.systemTemp.createTempSync('tsm_groups'));
  tearDown(() => root.deleteSync(recursive: true));

  void write(String path, String text) => File('${root.path}/$path')
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(text);

  test('--ttl reads minutes, hours and days', () {
    expect(tsmTtl('90'), const Duration(minutes: 90));
    expect(tsmTtl('30m'), const Duration(minutes: 30));
    expect(tsmTtl('1h'), const Duration(hours: 1));
    expect(tsmTtl('1d'), const Duration(days: 1));
    expect(() => tsmTtl('soon'), throwsA(anything));
  });

  test('doctor --image: a clean folder passes, a planted key file and '
      'token fail', () async {
    write('rootfs/app/bin/server', 'binary');
    write('rootfs/etc/app.yaml', 'port: 8080\n');
    final clean = await tsm(['doctor', '--image', '${root.path}/rootfs']);
    expect(clean.code, 0, reason: clean.err);
    expect(clean.out, contains('no key, key file or token'));

    write('rootfs/srv/tsm/device-settings.kdbx', 'x');
    write('rootfs/srv/env', 'TSM_ENROLL_TOKEN=$_token\n');
    final planted = await tsm([
      'doctor',
      '--image',
      '${root.path}/rootfs',
      '--json',
    ]);
    expect(planted.code, 1);
    final findings =
        (jsonDecode(planted.out) as Map)['findings']! as List<Object?>;
    expect(
      [for (final f in findings) (f! as Map)['kind']],
      ['an enrollment token', 'a device settings container (device keys)'],
    );
  });

  test('enroll --import: the key file carried back goes where the '
      'bootstrap names it, or into the data directory', () async {
    final data = '${root.path}/data';
    write(
      'data/bootstrap.yaml',
      'host_keys: "github:demo/ctl/hosts/groups/web-api.tsmx"\n',
    );
    write('carried/web-api.tsmx', 'sealed key file');
    final imported = await tsm(
      ['enroll', '--import', '${root.path}/carried/web-api.tsmx'],
      environment: {'TSM_DATA_DIR': data},
    );
    expect(imported.code, 0, reason: imported.err);
    final target = '$data/control/hosts/groups/web-api.tsmx';
    expect(File(target).readAsStringSync(), 'sealed key file');
    expect(
      File('$data/bootstrap.yaml').readAsStringSync(),
      contains('host_keys: "file:$target"'),
    );
    // Once more: now into the file the bootstrap names.
    write('carried/web-api.tsmx', 'a newer key file');
    await tsm(
      ['enroll', '--import', '${root.path}/carried/web-api.tsmx'],
      environment: {'TSM_DATA_DIR': data},
    );
    expect(File(target).readAsStringSync(), 'a newer key file');
  });

  test('enroll --import refuses a machine that is no group member', () async {
    final data = '${root.path}/data';
    write(
      'data/bootstrap.yaml',
      'host_keys: "file:/srv/ctl/hosts/srv1.tsmx"\n',
    );
    write('carried/web-api.tsmx', 'x');
    final r = await tsm(
      ['enroll', '--import', '${root.path}/carried/web-api.tsmx'],
      environment: {'TSM_DATA_DIR': data},
    );
    expect(r.code, isNot(0));
    expect(r.err, contains('no member of a server group'));
  });

  test('start on a machine set up already ignores a token (a token '
      'enrolls once)', () async {
    final data = '${root.path}/data';
    write(
      'data/bootstrap.yaml',
      'host_keys: "file:/x/hosts/groups/web-api.tsmx"\n',
    );
    final r = await tsm(
      ['start'],
      environment: {'TSM_DATA_DIR': data, 'TSM_ENROLL_TOKEN': _token},
    );
    expect(r.err, contains('the token is not used'));
    expect('${r.out}${r.err}', isNot(contains(_token)));
  });

  test('[E4] start refuses a platform proof it does not know, before '
      'anything is set up', () async {
    final data = '${root.path}/data';
    final r = await tsm(
      ['start'],
      environment: {'TSM_DATA_DIR': data, 'TSM_ENROLL_PROOF': 'nonsense'},
    );
    expect(r.code, 2, reason: '$r');
    expect(r.err, contains('TSM_ENROLL_PROOF is one of aws-sts, aws-iid'));
    expect(Directory(data).existsSync(), isFalse);
  });
}
