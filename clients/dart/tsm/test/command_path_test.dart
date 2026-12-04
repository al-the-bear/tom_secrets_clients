// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The program `tsm run` starts is found as the OS finds it (protocol.md
// 7.3): its real path goes to the service, which binds a lasting grant to
// it, and tsm starts that very file. Demo files only.

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

void main() {
  late Directory root;
  late String bin;
  late String work;

  setUp(() {
    root = Directory.systemTemp.createTempSync('tsm_command_path');
    addTearDown(() => root.deleteSync(recursive: true));
    final real = root.resolveSymbolicLinksSync();
    bin = '$real/bin';
    work = '$real/work';
    Directory(bin).createSync();
    Directory(work).createSync();
  });

  File program(String path, {bool executable = true}) {
    final f = File(path)..writeAsStringSync('#!/bin/sh\n');
    if (!Platform.isWindows) {
      Process.runSync('chmod', [executable ? '755' : '644', path]);
    }
    return f;
  }

  test('a bare name is found on the PATH, the first executable one', () {
    program('$bin/deploy', executable: false);
    final other = '${root.resolveSymbolicLinksSync()}/other';
    Directory(other).createSync();
    program('$other/deploy');
    expect(
      tsmResolveCommand('deploy', {'PATH': '$bin:$other'}, work),
      '$other/deploy',
    );
    expect(tsmResolveCommand('deploy', {'PATH': bin}, work), isNull);
  }, testOn: '!windows');

  test('a name with a separator is relative to the working directory, '
      'and a link is followed to its file', () {
    program('$work/deploy.sh');
    expect(tsmResolveCommand('./deploy.sh', const {}, work), '$work/deploy.sh');
    Link('$bin/d').createSync('$work/deploy.sh');
    expect(tsmResolveCommand('d', {'PATH': bin}, work), '$work/deploy.sh');
    expect(tsmResolveCommand('./missing', const {}, work), isNull);
  }, testOn: '!windows');

  test('Windows: the working directory first, then the PATH, each '
      'extension of PATHEXT', () {
    program('$bin/deploy.CMD');
    expect(
      tsmResolveCommand(
        'deploy',
        {'Path': bin, 'PATHEXT': '.EXE;.CMD'},
        work,
        operatingSystem: 'windows',
      ),
      endsWith('deploy.CMD'),
    );
    program('$work/deploy.EXE');
    expect(
      tsmResolveCommand(
        'deploy',
        {'Path': bin, 'PATHEXT': '.EXE;.CMD'},
        work,
        operatingSystem: 'windows',
      ),
      endsWith('deploy.EXE'),
    );
  }, testOn: 'windows');
}
