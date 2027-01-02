// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Release keys and release statements from the command line
/// (protocol.md 6.31): a pinned grant carried to a program's new version
/// without a prompt.
///
/// - In the program's pipeline: `tsm release keygen` (the release key, a
///   secret the pipeline keeps) and `tsm release sign` (a statement for a
///   build).
/// - On an approver: `tsm release keys add|remove|list` (the key
///   registered for a server group with the programs it may speak for) and
///   `tsm release publish` (a statement written into the group's control
///   location, where its members read it).
///
/// tsm links no post-quantum code: the key is made and the statement
/// signed by the service executable's helper mode.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'commands.dart';
import 'groups.dart' show tsmTtl;
import 'tsm_context.dart';

final RegExp _groupId = RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$');

String _group(TsmArgs a, int at) {
  final group = a.positionalAt(at, 'the group');
  if (!_groupId.hasMatch(group)) {
    throw TsmFailure.usage('a group is 3 to 32 of a-z 0-9 -: $group');
  }
  return group;
}

/// Where an approver's release command goes: a group (the positional at
/// [at]) or, with `--host`, a host outside a group (protocol.md 6.31).
({String prefix, Map<String, Object?> field, String name, int next}) _target(
  TsmArgs a,
  int at,
) {
  // [D] Every host whose release keys live in the primary (host `*`).
  final host = a.flag('all-hosts') ? '*' : a.option('host');
  if (a.flag('all-hosts') && a.option('host') != null) {
    throw TsmFailure.usage('name --host or --all-hosts, not both');
  }
  if (host != null) {
    return (prefix: 'host.', field: {'host': host}, name: host, next: at);
  }
  final group = _group(a, at);
  return (prefix: 'group.', field: {'group': group}, name: group, next: at + 1);
}

Map<String, Object?> _readJson(String path, String what) {
  try {
    return (jsonDecode(File(path).readAsStringSync()) as Map).cast();
  } on Object {
    throw TsmFailure.usage('$what: no JSON object in $path');
  }
}

/// **[D]** The release key to sign with: the file of `--key`, or the
/// vault entry `--key-ref` names (a `release-key` generation, protocol.md
/// 5.10), read through the service under this `tsm`'s grant with the
/// purpose `tsm release sign <version>` and kept in memory only.
Future<Object?> _releaseKeyOf(TsmContext c, TsmArgs a, String path) async {
  final ref = a.option('key-ref');
  if (ref == null) return _readJson(path, 'the release key')['key'];
  final client = await TomSecretsClient.connect(
    clientName: 'tsm',
    environment: c.io.environment,
  );
  try {
    final value = await client.get(
      ref,
      purpose:
          'tsm release sign ${a.option('version') ?? ''}'.trimRight(),
    );
    try {
      final Object? decoded;
      try {
        decoded = jsonDecode(value.text);
      } on FormatException {
        throw TsmFailure.usage('$ref holds no release key');
      }
      final key = decoded is Map ? decoded['key'] : null;
      if (key is! Map) throw TsmFailure.usage('$ref holds no release key');
      return key;
    } finally {
      value.dispose();
    }
  } finally {
    await client.close();
  }
}

/// The platform of this machine as a statement names it: `<os>-<arch>`.
String tsmReleasePlatform() {
  final os = Platform.isMacOS
      ? 'macos'
      : Platform.isWindows
      ? 'windows'
      : 'linux';
  final v = Platform.version;
  final arch = v.contains('arm64')
      ? 'arm64'
      : v.contains('x64')
      ? 'x64'
      : v.split('_').last.split(' ').first;
  return '$os-$arch';
}

/// `tsm release <action> ...`.
Future<int> tsmRelease(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'keygen, sign, keys or publish');
  switch (action) {
    case 'keygen':
      return _keygen(c, a);
    case 'sign':
      return _sign(c, a);
    case 'keys':
      return _keys(c, a);
    case 'publish':
      return _publish(c, a);
    default:
      throw TsmFailure.usage(
        'release takes keygen, sign, keys or publish, not $action',
      );
  }
}

/// `tsm release keygen --out <file> [--public <file>]`: a new release key
/// (its secret in `--out`, readable by this user alone), its public half
/// printed (and written to `--public`) for an approver to register.
Future<int> _keygen(TsmContext c, TsmArgs a) async {
  final out = a.option('out');
  if (out == null) throw TsmFailure.usage('release keygen takes --out <file>');
  if (File(out).existsSync()) {
    throw TsmFailure.usage('$out exists: a release key is never overwritten');
  }
  final made = await c.helperAsk({'op': 'release.keygen'});
  final file = File(out);
  file.writeAsStringSync('${jsonEncode(made)}\n');
  if (!Platform.isWindows) {
    await Process.run('chmod', ['600', file.path]);
  }
  final public = {'keyId': made['keyId'], 'key': made['publicKey']};
  if (a.option('public') case final String path) {
    File(path).writeAsStringSync('${jsonEncode(public)}\n');
  }
  if (a.flag('json')) {
    tsmJson(c, public);
  } else {
    c.io.outln('release key ${made['keyId']} written to $out (keep it secret');
    c.io.outln('in the pipeline). Its public half, for tsm release keys add:');
    c.io.outln(jsonEncode(public));
  }
  return TsmExit.ok;
}

/// `tsm release sign`: the statement for a build (`--file`), signed with
/// the release key (`--key`) at `--version`, for the program's deployed
/// path (`--program`) on a platform (`--platform`), following the version
/// it names (`--previous`, `--previous-file`); printed, or written to
/// `--out`.
Future<int> _sign(TsmContext c, TsmArgs a) async {
  final keyRef = a.option('key-ref');
  if (keyRef != null && a.option('key') != null) {
    throw TsmFailure.usage('name --key or --key-ref, not both');
  }
  final keyFile = a.option('key') ?? (keyRef == null ? null : '');
  final build = a.option('file');
  final version = a.option('version');
  // An image release (protocol.md 6.31): its digests instead of a file.
  final digests = a.all('digest');
  // An enclave release (protocol.md 6.11): the image's measurements.
  final pcrsFile = a.option('enclave-pcrs');
  // [D] A confidential VM's release (security.md, Measured key release,
  // M2): the image's launch measurement state.
  final cvm = a.option('cvm-measurement');
  final kinds = [build, if (digests.isNotEmpty) 'digest', pcrsFile, cvm]
      .whereType<String>()
      .length;
  if (keyFile == null || version == null || kinds != 1) {
    throw TsmFailure.usage(
      'release sign takes --key <file> (or --key-ref <reference>), '
      '--version V and --file <build>, '
      '--digest sha256:<hex> (an image, repeatable) with --program '
      '<repository>, --enclave-pcrs <enclave.pcrs.json> (an enclave '
      'image), or --cvm-measurement <state> (a confidential VM image)',
    );
  }
  if (pcrsFile != null) {
    return _signEnclave(c, a, keyFile, version, pcrsFile);
  }
  if (cvm != null) {
    return _signConfidential(c, a, keyFile, version, cvm);
  }
  if (digests.isNotEmpty) {
    final digest = RegExp(r'^sha256:[0-9a-f]{64}$');
    final program = a.option('program');
    if (program == null || digests.any((d) => !digest.hasMatch(d))) {
      throw TsmFailure.usage(
        'an image release names --program <image repository> and '
        '--digest sha256:<64 hex>',
      );
    }
  }
  final key = await _releaseKeyOf(c, a, keyFile);
  if (key is! Map) throw TsmFailure.usage('$keyFile holds no release key');
  final withFolder = a.flag('with-folder');
  Future<String> hashOf(String path) async =>
      (await c.helperAsk({
            'op': 'release.hash',
            'file': path,
            'withFolder': withFolder,
          }))['hash']!
          as String;
  final hash = build == null ? digests.first : await hashOf(build);
  String? previous = a.option('previous');
  if (a.option('previous-file') case final String old) {
    previous = await hashOf(old);
  }
  final program = a.option('program') ?? File(build!).absolute.path;
  final platform = build == null
      ? 'oci'
      : a.option('platform') ?? tsmReleasePlatform();
  final id =
      a.option('id') ??
      '${program.split(RegExp(r'[/\\]')).last}-$version-$platform'.replaceAll(
        RegExp(r'[^A-Za-z0-9._-]'),
        '-',
      );
  final group = a.option('group');
  final answer = await c.helperAsk({
    'op': 'release.sign',
    'key': key,
    'statement': {
      'id': id,
      'program': program,
      'platform': platform,
      'version': version,
      'hash': hash,
      'previousHash': ?previous,
      if (digests.length > 1) 'images': digests.sublist(1),
      'scope': ?(group == null
          ? (a.option('host') == null ? null : 'host:${a.option('host')}')
          : 'group:$group'),
      'released': DateTime.now().toUtc().toIso8601String(),
    },
  });
  final text = '${jsonEncode(answer['statement'])}\n';
  if (a.option('out') case final String path) {
    File(path).writeAsStringSync(text);
    c.io.outln('release $id ($program $version, $platform) written to $path');
  } else {
    c.io.out(text);
  }
  return TsmExit.ok;
}

Future<Map<String, Object?>> _withPassword(
  TsmContext c,
  TomSecretsAdminClient admin,
  String op,
  Map<String, Object?> fields,
) async => admin.claimed
    ? admin.request(op, fields)
    : admin.requestSealed(
        op,
        fields: fields,
        sealed: {'password': utf8.encode(await c.password())},
      );

/// `tsm release keys add|remove|list` on an approver: a release key
/// registered for a group with the program patterns it may speak for
/// (`--public`, `--program`, `--expires`), removed (`--key-id`), listed.
Future<int> _keys(TsmContext c, TsmArgs a) async {
  final what = a.positionalAt(1, 'add, remove or list');
  final t = _target(a, 2);
  final group = t.name;
  String where(Map<String, Object?> answer) => answer['where'] != null
      ? 'in the ${answer['where']}'
      : 'key file version ${answer['version']}';
  switch (what) {
    case 'add':
      final publicFile = a.option('public');
      final programs = a.all('program');
      if (publicFile == null || programs.isEmpty) {
        throw TsmFailure.usage(
          'release keys add takes --public <file> and --program PATTERN '
          '(repeatable)',
        );
      }
      final public = _readJson(publicFile, 'the public half');
      final expires = a.option('expires');
      return tsmWithAdmin(c, (admin) async {
        final answer = await _withPassword(
          c,
          admin,
          '${t.prefix}releaseKey.set',
          {
            ...t.field,
            'keyId': public['keyId'],
            'key': public['key'],
            'scope': {
              'programs': programs,
              'expires': ?(expires == null
                  ? null
                  : DateTime.now()
                        .toUtc()
                        .add(tsmTtl(expires))
                        .toIso8601String()),
            },
          },
        );
        c.io.outln(
          'release key ${public['keyId']} speaks for ${programs.join(', ')} '
          'for $group (${where(answer)})',
        );
        return TsmExit.ok;
      });
    case 'remove':
      final keyId = a.option('key-id');
      if (keyId == null) {
        throw TsmFailure.usage('release keys remove takes --key-id ID');
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await _withPassword(
          c,
          admin,
          '${t.prefix}releaseKey.set',
          {...t.field, 'keyId': keyId, 'remove': true},
        );
        c.io.outln(
          'release key $keyId removed for $group (${where(answer)}); its '
          'statements stop counting at the next refresh',
        );
        return TsmExit.ok;
      });
    case 'list':
      return tsmWithAdmin(c, (admin) async {
        final listed = await admin.request('releaseKeys.list');
        final key = t.prefix == 'host.' ? 'host' : 'group';
        final keys = [
          for (final k in (listed['keys'] as List? ?? const []).cast<Map>())
            if (k[key] == group) k,
        ];
        if (a.flag('json')) {
          tsmJson(c, {key: group, 'releaseKeys': keys});
        } else if (keys.isEmpty) {
          c.io.outln('$group has no release key');
        }
        for (final k in keys.cast<Map>()) {
          if (a.flag('json')) break;
          c.io.outln(
            '${k['keyId']}  ${(k['programs'] as List).join(', ')}'
            '${k['expires'] == null ? '' : '  until ${k['expires']}'}'
            '${k['addedBy'] == null ? '' : '  by ${k['addedBy']}'}',
          );
        }
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage('release keys takes add, remove or list');
  }
}

/// `tsm release publish <group> <statement file>`, on an approver: the
/// statement checked against the group's release keys and written into its
/// control location.
Future<int> _publish(TsmContext c, TsmArgs a) async {
  final t = _target(a, 1);
  final group = t.name;
  final statement = _readJson(
    a.positionalAt(t.next, 'the statement file'),
    'the statement',
  );
  return tsmWithAdmin(c, (admin) async {
    final answer = await _withPassword(c, admin, '${t.prefix}release.publish', {
      ...t.field,
      'release': statement,
    });
    c.io.outln(
      'release ${statement['id']} published for $group: ${answer['path']}',
    );
    return TsmExit.ok;
  });
}

/// `tsm release sign --enclave-pcrs <file>`: an enclave release statement
/// (platform `nitro`, protocol.md 6.11, 6.31): the measurements of the
/// enclave image the build recorded (`enclave.pcrs.json`, or nitro-cli's
/// answer) as its hash, following `--previous-pcrs <file>` when named.
Future<int> _signEnclave(
  TsmContext c,
  TsmArgs a,
  String keyFile,
  String version,
  String pcrsFile,
) async {
  String state(String path) {
    try {
      return tomSecretsNitroPcrState(
        tomSecretsNitroPcrsOfJson(_readJson(path, 'the measurements')),
      );
    } on FormatException catch (e) {
      throw TsmFailure.usage('$path: ${e.message}');
    }
  }

  return _signMeasured(
    c,
    a,
    keyFile,
    version,
    platform: tomSecretsEnclavePlatform,
    program: a.option('program') ?? tomSecretsEnclaveProgram,
    hash: state(pcrsFile),
    previous: switch (a.option('previous-pcrs')) {
      final String path => state(path),
      _ => null,
    },
    what: 'enclave',
  );
}

const String _pcr = r'pcr([0-9]|1[0-9]|2[0-3]):[0-9a-f]{64}';

/// The pattern of a confidential VM's launch measurement state: SEV-SNP
/// `measurement:<96 hex>`, TDX `mrtd:<96 hex>` with any of `rtmr0` to
/// `rtmr2`; under Azure's paravisor the vTPM's PCRs `pcr<n>:<64 hex>`,
/// after either or alone (protocol.md 6.11).
final RegExp _cvmState = RegExp(
  '^((measurement:[0-9a-f]{96}|mrtd:[0-9a-f]{96}( rtmr[0-2]:[0-9a-f]{96})*)'
  '( $_pcr)*|$_pcr( $_pcr)*)\$',
);

/// The platform of [state]: `--platform` when given (it must fit the
/// state), else SEV-SNP or TDX by its first measurement; a state of PCRs
/// needs `--platform azure-snp` or `azure-tdx`.
String _cvmPlatform(String state, String? named) {
  final pcrs = state.contains('pcr');
  final snp = state.startsWith('measurement:');
  final tdx = state.startsWith('mrtd:');
  final platform = named ?? (pcrs ? null : (snp ? 'sev-snp' : 'tdx'));
  final fits = switch (platform) {
    'sev-snp' => snp && !pcrs,
    'tdx' => tdx && !pcrs,
    'azure-snp' => pcrs && !tdx,
    'azure-tdx' => pcrs && !snp,
    _ => false,
  };
  if (!fits) {
    throw TsmFailure.usage(
      platform == null
          ? 'a state of PCRs is an Azure confidential VM\'s: name '
                '--platform azure-snp or azure-tdx'
          : '$state is no $platform launch measurement state',
    );
  }
  return platform!;
}

/// `tsm release sign --cvm-measurement <state>`: a confidential VM's
/// release statement (security.md, Measured key release, M2; platform
/// `sev-snp` for `measurement:<hex>`, `tdx` for `mrtd:<hex> ...`,
/// `--platform azure-snp|azure-tdx` for the vTPM's `pcr<n>:<hex>`), its
/// version the service version the image runs, following
/// `--previous-measurement <state>` when named.
Future<int> _signConfidential(
  TsmContext c,
  TsmArgs a,
  String keyFile,
  String version,
  String state,
) async {
  final previous = a.option('previous-measurement');
  for (final s in [state, ?previous]) {
    if (!_cvmState.hasMatch(s)) {
      throw TsmFailure.usage(
        '$s is no launch measurement state (measurement:<96 hex>, '
        'mrtd:<96 hex> rtmr0:<96 hex> ..., or on Azure pcr<n>:<64 hex> ...)',
      );
    }
  }
  final platform = _cvmPlatform(state, a.option('platform'));
  if (previous != null) {
    try {
      _cvmPlatform(previous, platform);
    } on TsmFailure {
      throw TsmFailure.usage('--previous-measurement is another platform\'s');
    }
  }
  return _signMeasured(
    c,
    a,
    keyFile,
    version,
    platform: platform,
    program: a.option('program') ?? 'tom-secrets-cvm',
    hash: state,
    previous: previous,
    what: 'confidential VM',
  );
}

/// Signs a measured image's release statement (an enclave, a confidential
/// VM) through the service executable's helper mode.
Future<int> _signMeasured(
  TsmContext c,
  TsmArgs a,
  String keyFile,
  String version, {
  required String platform,
  required String program,
  required String hash,
  required String? previous,
  required String what,
}) async {
  final key = await _releaseKeyOf(c, a, keyFile);
  if (key is! Map) throw TsmFailure.usage('$keyFile holds no release key');
  final id =
      a.option('id') ??
      '$program-$version-$platform'.replaceAll(
        RegExp(r'[^A-Za-z0-9._-]'),
        '-',
      );
  final group = a.option('group');
  final answer = await c.helperAsk({
    'op': 'release.sign',
    'key': key,
    'statement': {
      'id': id,
      'program': program,
      'platform': platform,
      'version': version,
      'hash': hash,
      'previousHash': ?previous,
      'scope': ?(group == null ? null : 'group:$group'),
      'released': DateTime.now().toUtc().toIso8601String(),
    },
  });
  final text = '${jsonEncode(answer['statement'])}\n';
  if (a.option('out') case final String path) {
    File(path).writeAsStringSync(text);
    c.io.outln('$what release $id ($program $version) written to $path');
  } else {
    c.io.out(text);
  }
  return TsmExit.ok;
}
