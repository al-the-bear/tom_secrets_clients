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
///   checked); `--minimum-tcb bl=4,snp=22` (SEV-SNP; `""` none),
///   `--accept-tcb-status UpToDate,...` (TDX; `""` every status but
///   `Revoked`) and `--require-collateral yes|no` what its approvers accept
///   of the platform; `--escrow` asks the server over its approval link
///   for its slot key, which it keeps nowhere at rest from then on;
///   `--remove` gives the key back and ends it;
///   `--release-server <url>`, `--release-client <client>` and
///   `--release-realm <realm>` name a tsm server
///   that releases the key too when no approver answers, the escrow kept
///   in that realm of the client (this machine its admin; the server's
///   words compared, or `--release-identity` / `--release-words`), and
///   `--release-server none` takes it off. Changes ask for the master
///   password.
library;

import 'dart:convert';
import 'dart:io';

import 'commands.dart';
import 'tsm_context.dart';

/// `tsm server confidential <host>`.
Future<int> tsmServerConfidential(TsmContext c, TsmArgs a) async {
  final host = a.positionalAt(1, 'the server');
  final release = a.option('release');
  final releaseServer = await _releaseServer(c, a);
  final fields = <String, Object?>{
    'host': host,
    'platform': ?a.option('platform'),
    if (release != null) 'release': _readStatement(release),
    if (a.flag('finish')) 'finish': true,
    if (a.flag('cancel-next')) 'cancelNext': true,
    'hostData': ?a.option('host-data'),
    if (a.option('minimum-tcb') case final m?) 'minimumTcb': _minimumTcb(m),
    if (a.option('accept-tcb-status') case final s?)
      'acceptedTcbStatuses': [
        for (final x in s.split(','))
          if (x.trim().isNotEmpty) x.trim(),
      ],
    if (a.option('require-collateral') case final r?)
      'requireCollateral': switch (r) {
        'yes' || 'true' => true,
        'no' || 'false' => false,
        _ => throw TsmFailure.usage('--require-collateral is yes or no'),
      },
    if (a.flag('escrow')) 'escrow': true,
    if (a.flag('remove')) 'remove': true,
    'releaseServer': ?releaseServer,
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
    if (e['releaseServer'] case final Map r) {
      c.io.outln(
        'server   ${r['address']} (${r['client']}/${r['realm']}) releases '
        'it too when no approver answers',
      );
    }
    if (e['tcb'] case final Map tcb) {
      final minimum = (tcb['minimum'] as Map?) ?? const {};
      final accepted = (tcb['accepted'] as List?) ?? const [];
      c.io.outln(
        'tcb      '
                '${minimum.isEmpty ? '' : 'minimum ${[for (final MapEntry(:key, :value) in minimum.entries) '$key=$value'].join(',')}  '}'
                '${accepted.isEmpty ? '' : 'accepted ${accepted.join(',')}  '}'
                '${tcb['required'] == true ? 'collateral required' : ''}'
            .trimRight(),
      );
    }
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

/// `--release-server` with its client and realm as `releaseServer`, the
/// server's identity key checked by its words; `none` as `false`; null
/// without the option.
Future<Object?> _releaseServer(TsmContext c, TsmArgs a) async {
  final server = a.option('release-server')?.trim();
  if (server == null) return null;
  if (server == 'none') return false;
  final client = a.option('release-client')?.trim();
  final realm = a.option('release-realm')?.trim();
  final url = Uri.tryParse(server);
  if (client == null ||
      realm == null ||
      url == null ||
      !const {'https', 'http'}.contains(url.scheme) ||
      url.host.isEmpty) {
    throw TsmFailure.usage(
      '--release-server takes the tsm server\'s https:// address, '
      '--release-client and --release-realm (or none)',
    );
  }
  final address = server.endsWith('/')
      ? server.substring(0, server.length - 1)
      : server;
  return {
    'address': address,
    'client': client,
    'realm': realm,
    'serverIdentity': await tsmServerIdentity(
      c,
      'tsm:$address/$client/$realm/confidential',
      a.option('release-identity')?.trim(),
      a.option('release-words')?.trim(),
      wordsOption: '--release-words',
    ),
  };
}

/// `bl=4,snp=22` as a map; `""` none.
Map<String, int> _minimumTcb(String text) {
  final out = <String, int>{};
  for (final part in text.split(',')) {
    if (part.trim().isEmpty) continue;
    final kv = part.split('=');
    final value = kv.length == 2 ? int.tryParse(kv[1].trim()) : null;
    if (value == null) {
      throw TsmFailure.usage(
        '--minimum-tcb takes component=number pairs (bl, tee, snp, ucode, '
        'fmc), e.g. bl=4,snp=22',
      );
    }
    out[kv[0].trim()] = value;
  }
  return out;
}

Map<String, Object?> _readStatement(String path) {
  try {
    return (jsonDecode(File(path).readAsStringSync()) as Map).cast();
  } on Object catch (e) {
    throw TsmFailure.usage('$path holds no release statement: $e');
  }
}
