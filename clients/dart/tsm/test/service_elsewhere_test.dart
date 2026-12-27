// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A service running where this tsm does not look (protocol.md 3.1): its
/// `service.json` naming a live process in another runtime directory is
/// named, so `tsm status` says where it runs. Demo folders only.
@TestOn('linux || mac-os')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_tsm/src/tsm_context.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('tsm_elsewhere_'));
  tearDown(() => dir.deleteSync(recursive: true));

  String serviceAt(String name, int pid) {
    final run = Directory('${dir.path}/$name')..createSync();
    File('${run.path}/service.json')
        .writeAsStringSync(jsonEncode({'pid': pid, 'start': 1}));
    return run.path;
  }

  test('a live service in another directory is named', () {
    final looked = '${dir.path}/looked';
    final other = serviceAt('other', pid);
    expect(
      tsmServiceElsewhere(const {}, looked, directories: [looked, other]),
      (pid: pid, directory: other),
    );
  });

  test('a dead one, the directory looked in, or TSM_RUNTIME_DIR set: none', () {
    final dead = serviceAt('dead', 1 << 30);
    expect(
      tsmServiceElsewhere(
        const {},
        '${dir.path}/looked',
        directories: [dead],
        alive: (_) => false,
      ),
      isNull,
    );
    final here = serviceAt('here', pid);
    expect(tsmServiceElsewhere(const {}, here, directories: [here]), isNull);
    expect(
      tsmServiceElsewhere(
        {'TSM_RUNTIME_DIR': '${dir.path}/chosen'},
        '${dir.path}/chosen',
        directories: [serviceAt('chosen-not', pid)],
      ),
      isNull,
    );
  });
}
