// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm server confidential <host>` (protocol.md 6.11; security.md,
/// Measured key release, M2): on an approver, what it expects of a server
/// on a confidential VM (AMD SEV-SNP, Intel TDX) and the escrow of its
/// slot key.
///
/// - Without options: what its key file expects (`host.confidential.get`).
/// - `--platform sev-snp|tdx` starts it; `--release <statement>` (`tsm
///   release sign --cvm-measurement`) gives the next image, the current one
///   when there is none; `--finish` and `--cancel-next` as for an enclave;
///   `--host-data <hex>` the host data its launcher sets (empty: not
///   checked); `--escrow` asks the server over its approval link for its
///   slot key, which it keeps nowhere at rest from then on; `--remove`
///   gives the key back and ends it. Changes ask for the master password.
library;

import 'dart:convert';
import 'dart:io';

import 'commands.dart';
import 'tsm_context.dart';

/// `tsm server confidential <host>`.
Future<int> tsmServerConfidential(TsmContext c, TsmArgs a) async {
  final host = a.positionalAt(1, 'the server');
  final release = a.option('release');
  final fields = <String, Object?>{
    'host': host,
    'platform': ?a.option('platform'),
    if (release != null) 'release': _readStatement(release),
    if (a.flag('finish')) 'finish': true,
    if (a.flag('cancel-next')) 'cancelNext': true,
    'hostData': ?a.option('host-data'),
    if (a.flag('escrow')) 'escrow': true,
    if (a.flag('remove')) 'remove': true,
  };
  return tsmWithAdmin(c, (admin) async {
    final Map<String, Object?> answer;
    if (fields.length == 1) {
      answer = await admin.request('host.confidential.get', {'host': host});
    } else {
      answer = admin.claimed
          ? await admin.request('host.confidential.set', fields)
          : await admin.requestSealed(
              'host.confidential.set',
              fields: fields,
              sealed: {'password': utf8.encode(await c.password())},
            );
    }
    final e = (answer['confidential'] as Map?)?.cast<String, Object?>();
    if (a.flag('json')) {
      tsmJson(c, {'host': host, 'confidential': ?e});
      return TsmExit.ok;
    }
    if (e == null) {
      c.io.outln(
        '$host: no confidential release'
        '${a.flag('remove') ? ' any more: it keeps its slot key at rest' : ''}',
      );
      return TsmExit.ok;
    }
    String state(Object? s) {
      final text = '${s ?? ''}';
      final first = text.split(' ').first;
      return first.length > 32 ? '${first.substring(0, 32)}...' : first;
    }

    c.io
      ..outln('platform ${e['platform']}')
      ..outln(
        'current  ${e['current'] == null ? 'none yet' : state(e['current'])}'
        '${e['currentVersion'] == null ? '' : ' (${e['currentVersion']})'}',
      );
    if (e['next'] != null) {
      c.io.outln(
        'next     ${state(e['next'])}'
        '${e['nextVersion'] == null ? '' : ' (${e['nextVersion']})'}',
      );
    }
    if (e['hostData'] != null) c.io.outln('hostData ${e['hostData']}');
    c.io.outln(
      e['escrowed'] == true
          ? 'escrow   its slot key is escrowed: released to its attested '
                'launch measurement at each start'
          : 'escrow   not yet: tsm server confidential $host --escrow '
                '(the server linked)',
    );
    return TsmExit.ok;
  });
}

Map<String, Object?> _readStatement(String path) {
  try {
    return (jsonDecode(File(path).readAsStringSync()) as Map).cast();
  } on Object catch (e) {
    throw TsmFailure.usage('$path holds no release statement: $e');
  }
}
