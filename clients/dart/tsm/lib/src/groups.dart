// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Server groups and enrollment from the command line (protocol.md
/// 6.27, 6.28):
///
/// - `tsm groups ...` on an approver: list, create, vaults, members,
///   remove, token, bundle, requests, answer, admit, member-token, move,
///   policy, pins, pin, profile;
/// - `tsm enroll --request` (E2) and `tsm enroll --import` on a machine
///   joining a group;
/// - `tsm start` with an enrollment token (E3);
/// - `tsm doctor --image`: no key, key file or token in an image.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

import 'commands.dart';
import 'tsm_context.dart';

/// The group key file's path in a control location.
String _groupPath(String group) => 'hosts/groups/$group.tsmx';

final RegExp _groupId = RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$');

String _group(TsmArgs a, int at) {
  final group = a.positionalAt(at, 'the group');
  if (!_groupId.hasMatch(group)) {
    throw TsmFailure.usage('a group is 3 to 32 of a-z 0-9 -: $group');
  }
  return group;
}

/// A duration as `--ttl` takes it: `90` (minutes), `30m`, `1h`, `1d`.
Duration tsmTtl(String text) {
  final m = RegExp(r'^(\d+)([mhd]?)$').firstMatch(text.trim());
  if (m == null) throw TsmFailure.usage('--ttl is 90, 30m, 1h or 1d: $text');
  final n = int.parse(m.group(1)!);
  return switch (m.group(2)) {
    'h' => Duration(hours: n),
    'd' => Duration(days: n),
    _ => Duration(minutes: n),
  };
}

/// `tsm groups <action> ...` on an approver (protocol.md 6.28). Changes ask
/// for the master password; answering a machine's request needs
/// command-line approvals on (as `tsm approvals --answer`).
Future<int> tsmGroups(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(
    0,
    'list, create, vaults, members, remove, token, bundle, requests, '
    'answer, admit, member-token, move, policy, pins, pin or profile',
  );
  Future<Map<String, Object?>> withPassword(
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
  switch (action) {
    case 'list':
      return tsmWithAdmin(c, (admin) async {
        final groups = (await admin.request('groups.list'))['groups']! as List;
        if (a.flag('json')) {
          tsmJson(c, {'groups': groups});
        } else if (groups.isEmpty) {
          c.io.outln('no server groups');
        }
        for (final g in groups.cast<Map>()) {
          if (a.flag('json')) break;
          c.io.outln(
            '${g['group']}  ${g['members']} member(s)  '
            '${(g['vaults'] as List).join(', ')}  ${g['control']}'
            '${g['profile'] == null ? '' : '  profile ${g['profile']}'}',
          );
        }
        return TsmExit.ok;
      });
    case 'create':
      final group = _group(a, 1);
      final vaults = a.all('vault');
      if (vaults.isEmpty) {
        throw TsmFailure.usage(
          'groups create takes --vault NAME, once a vault',
        );
      }
      Map<String, Object?>? store;
      if (a.option('store-server') case final String server) {
        final client = a.option('store-client');
        final realm = a.option('store-realm');
        if (client == null || realm == null) {
          throw TsmFailure.usage(
            '--store-server takes --store-client and --store-realm',
          );
        }
        store = {
          'server': server,
          'client': client,
          'realm': realm,
          'serverIdentity': await tsmServerIdentity(
            c,
            'tsm:$server/$client/$realm/enroll',
            a.option('store-identity')?.trim(),
            a.option('store-words')?.trim(),
            wordsOption: '--store-words',
          ),
        };
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await withPassword(admin, 'group.create', {
          'group': group,
          'vaults': vaults,
          'store': ?store,
          'control': ?a.option('control'),
          'layout': ?a.option('layout'),
          'relays': a.all('relay'),
          'readOnly': !a.flag('writable'),
        });
        c.io.outln(
          'the server group $group serves ${vaults.join(', ')} (its key '
          'file version ${answer['version']})',
        );
        c.io.outln(
          'machines join with tsm pair --server --group $group (E1), '
          'tsm enroll --request (E2) or an enrollment token (E3)',
        );
        return TsmExit.ok;
      });
    case 'vaults':
      final group = _group(a, 1);
      final vaults = a.all('vault');
      return tsmWithAdmin(c, (admin) async {
        final answer = await withPassword(admin, 'group.vaults.set', {
          'group': group,
          'vaults': vaults,
        });
        c.io.outln(
          '$group serves ${vaults.isEmpty ? 'no vault' : vaults.join(', ')} '
          '(version ${answer['version']})',
        );
        return TsmExit.ok;
      });
    case 'members':
      final group = _group(a, 1);
      return tsmWithAdmin(c, (admin) async {
        final members =
            (await admin.request('group.members', {'group': group}))['members']!
                as List;
        if (a.flag('json')) {
          tsmJson(c, {'group': group, 'members': members});
          return TsmExit.ok;
        }
        if (members.isEmpty) c.io.outln('$group has no member yet');
        for (final m in members.cast<Map>()) {
          final token = m['token'] as Map?;
          final reach = token == null
              ? ''
              : '  own token reaching '
                    '${(token['repositories'] as List? ?? const []).join(', ')}'
                    '${token['expires'] == null ? '' : ' until ${'${token['expires']}'.substring(0, 10)}'}';
          c.io.outln(
            '${m['device']}  ${m['state']}  added ${m['added']} by '
            '${m['addedBy']}  identity ${m['identity']}$reach',
          );
        }
        return TsmExit.ok;
      });
    // The pins of the group's grants (protocol.md 6.31): what a member
    // compares a program with, written by the approvers.
    case 'pins':
      final group = _group(a, 1);
      return tsmWithAdmin(c, (admin) async {
        final groups = (await admin.request('groups.list'))['groups']! as List;
        final g = groups.cast<Map>().where((g) => g['group'] == group);
        if (g.isEmpty) throw TsmFailure.usage('no group $group');
        final pins = (g.first['pins'] as List? ?? const []).cast<Map>();
        if (a.flag('json')) {
          tsmJson(c, {'group': group, 'pins': pins});
        } else if (pins.isEmpty) {
          c.io.outln(
            '$group has no pins: its members ask before a pinned group '
            'grant serves',
          );
        }
        for (final p in pins) {
          if (a.flag('json')) break;
          c.io.outln(
            '${p['grantId']}  ${p['state']}'
            '${p['by'] == null ? '' : '  by ${p['by']}'}'
            '${p['at'] == null ? '' : ' at ${p['at']}'}',
          );
        }
        return TsmExit.ok;
      });
    case 'pin':
      final group = _group(a, 1);
      final grant = a.positionalAt(2, 'the grant id');
      final remove = a.flag('remove');
      final state = remove ? null : a.positionalAt(3, 'the pinned state');
      if (state != null &&
          !RegExp(r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$').hasMatch(state)) {
        throw TsmFailure.usage(
          'a pinned state is the program\'s SHA-256, and " folder:<sha256>" '
          'with its folder: $state',
        );
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await withPassword(admin, 'group.pin.set', {
          'group': group,
          'grantId': grant,
          'state': ?state,
          if (remove) 'remove': true,
        });
        c.io.outln(
          remove
              ? 'the pin of $grant is removed: $group\'s members ask before '
                    'it serves (version ${answer['version']})'
              : '$grant is pinned to $state on every member of $group '
                    '(version ${answer['version']})',
        );
        return TsmExit.ok;
      });
    case 'member-token':
      return _memberToken(c, a, _group(a, 1), a.positionalAt(2, 'the member'));
    case 'policy':
      return _policy(c, a, _group(a, 1), withPassword);
    case 'profile':
      // The security profile every member takes (protocol.md 6.12, 6.28):
      // a development profile with the master password typed again.
      final group = _group(a, 1);
      final profile = a.positionalAt(
        2,
        'the profile (production, dev-server, dev-workstation)',
      );
      const profiles = ['production', 'dev-server', 'dev-workstation'];
      if (!profiles.contains(profile)) {
        throw TsmFailure.usage(
          'the profile is one of ${profiles.join(', ')}, not "$profile"',
        );
      }
      return tsmWithAdmin(c, (admin) async {
        final fields = {'group': group, 'profile': profile};
        final answer = profile == 'production'
            ? await admin.request('group.profile', fields)
            : await admin.requestSealed(
                'group.profile',
                fields: fields,
                sealed: {'password': utf8.encode(await c.password())},
              );
        c.io.outln(
          '$group: its members take the profile $profile (version '
          '${answer['version']})',
        );
        final removed = [...?(answer['removed'] as List?)];
        if (removed.isNotEmpty) {
          c.io.outln(
            'taken off its key file, the profile may not serve them: '
            '${removed.join(', ')}',
          );
        }
        return TsmExit.ok;
      });
    case 'move':
      final group = _group(a, 1);
      final to = a.option('control');
      if (to == null) {
        throw TsmFailure.usage('groups move takes --control <locator>');
      }
      final layout = tsmLayoutOption(a, 'per_type')!;
      return tsmWithAdmin(c, (admin) async {
        try {
          final answer = await withPassword(admin, 'group.control.move', {
            'group': group,
            'control': to,
            'layout': layout,
          });
          c.io.outln(
            '$group\'s key file is written at $to (version '
            '${answer['version']}); the old one points there.',
          );
          c.io.outln(
            'Its members follow at their next fetch, without enrolling '
            'again; the old file is deleted once every member reported the '
            'new place.',
          );
          return TsmExit.ok;
        } on TomSecretsAdminException catch (e) {
          if (e.details['problem'] != 'token_missing_repository') rethrow;
          c.io.err.writeln(
            'tsm: the own tokens of '
            '${(e.details['members'] as List? ?? const []).join(', ')} do '
            'not reach '
            '${(e.details['repositories'] as List? ?? const []).join(', ')}: '
            'set them again with that repository first (tsm groups '
            'member-token) (token_missing_repository)',
          );
          return TsmExit.of('malformed');
        }
      });
    case 'remove':
      final group = _group(a, 1);
      final device = a.positionalAt(2, 'the member');
      return tsmWithAdmin(c, (admin) async {
        // A revocation: the master password typed again, always.
        final answer = await admin.requestSealed(
          'group.member.remove',
          fields: {'group': group, 'device': device},
          sealed: {'password': utf8.encode(await c.password())},
        );
        c.io.outln(
          answer['state'] == 'done'
              ? '$device removed: the group\'s key file is written without '
                    'its slot'
              : '$device: the removal waits for another device\'s approval',
        );
        return TsmExit.ok;
      });
    case 'token':
      final group = _group(a, 1);
      final ttl = tsmTtl(a.option('ttl') ?? '1h');
      final uses = int.tryParse(a.option('uses') ?? '1');
      if (uses != 1) {
        throw TsmFailure.usage(
          'a token enrolls one machine (--uses 1): make one per machine',
        );
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await withPassword(admin, 'group.token.create', {
          'group': group,
          'ttlMinutes': ttl.inMinutes,
        });
        c.io.outln('${answer['token']}');
        c.io.err.writeln(
          'expires ${answer['expires']}; shown once. Give it to the '
          'deployment as TSM_ENROLL_TOKEN (or a file named by '
          'TSM_ENROLL_TOKEN_FILE) with the group\'s bundle (tsm groups '
          'bundle $group); never bake it into an image.',
        );
        return TsmExit.ok;
      });
    case 'bundle':
      final group = _group(a, 1);
      final readTokenEnv = a.option('read-token-env');
      String? readToken;
      if (readTokenEnv != null) {
        readToken = c.io.environment[readTokenEnv]?.trim();
        if (readToken == null || readToken.isEmpty) {
          throw TsmFailure.usage(
            'the environment variable $readTokenEnv holds no token',
          );
        }
      }
      return tsmWithAdmin(c, (admin) async {
        final answer = await admin.request('group.bundle', {
          'group': group,
          'readToken': ?readToken,
        });
        final text = const JsonEncoder.withIndent(
          '  ',
        ).convert(answer['bundle']);
        final out = a.option('out');
        if (out == null) {
          c.io.outln(text);
        } else {
          await File(out).writeAsString('$text\n', flush: true);
          if (!Platform.isWindows) {
            await Process.run('chmod', ['600', out]);
          }
          c.io.outln('the bundle of $group is written to $out');
        }
        return TsmExit.ok;
      });
    case 'requests':
      final group = a.positional.length > 1 ? _group(a, 1) : null;
      return tsmWithAdmin(c, (admin) async {
        final requests =
            (await admin.request('group.enrollments', {
                  'group': ?group,
                }))['requests']!
                as List;
        if (a.flag('json')) {
          tsmJson(c, {'requests': requests});
          return TsmExit.ok;
        }
        if (requests.isEmpty) c.io.outln('no machine waits to join');
        for (final r in requests.cast<Map>()) {
          c.io.outln(
            '${r['id']}  ${r['group']}  ${r['device']}  proof ${r['proof']}  '
            '${r['platform']}  ${r['created']}  via ${r['via']}',
          );
          c.io.outln('  its words: ${r['words']}');
        }
        return TsmExit.ok;
      });
    case 'answer':
      final group = _group(a, 1);
      final id = a.positionalAt(2, 'the request\'s id');
      final decision = a.positionalAt(3, 'approve or refuse');
      if (decision != 'approve' && decision != 'refuse') {
        throw TsmFailure.usage('the answer is approve or refuse');
      }
      return tsmWithAdmin(c, (admin) async {
        await admin.request('group.enroll.answer', {
          'group': group,
          'request': id,
          'decision': decision,
        });
        c.io.outln(
          decision == 'approve' ? '$id added to $group' : '$id refused',
        );
        return TsmExit.ok;
      });
    case 'admit':
      final file = a.positionalAt(1, 'the request file (.tsm-enroll)');
      final text = await File(file).readAsString();
      final Object? json;
      try {
        json = jsonDecode(text);
      } on FormatException {
        throw TsmFailure.usage('$file is no enrollment request');
      }
      if (json is! Map || json['format'] != 'tsm-enrollment-request') {
        throw TsmFailure.usage('$file is no enrollment request');
      }
      final request = json.cast<String, Object?>();
      final group = '${request['group']}';
      return tsmWithAdmin(c, (admin) async {
        c.io
          ..outln('$file asks to add ${request['device']} to $group.')
          ..outln('Compare its words with what the machine showed:')
          ..outln(
            '  ${tomSecretsIdentityWords(base64.decode('${request['identity']}'))}',
          );
        c.io.out('Are they the same? [y/N] ');
        final same = await c.io.readLine();
        if ((same ?? '').trim().toLowerCase() != 'y') {
          c.io.err.writeln('tsm: not admitted: the words were not confirmed');
          return TsmExit.of('denied');
        }
        final answer = await admin.request('group.enroll.answer', {
          'group': group,
          'request': text,
          'decision': 'approve',
        });
        c.io.outln(
          '${request['device']} added to $group (key file version '
          '${answer['version']}); the machine reads it from the control '
          'location, or a copy you carry back (tsm enroll --import)',
        );
        return TsmExit.ok;
      });
  }
  throw TsmFailure.usage('groups: unknown action $action');
}

/// The enrollment bundle of [path] (or `TSM_ENROLL_BUNDLE_FILE`).
Future<Map<String, Object?>> _bundle(TsmContext c, String? path) async {
  final file = path ?? c.io.environment[tomSecretsEnrollBundleFileVariable];
  if (file == null || file.isEmpty) {
    throw TsmFailure.usage(
      'the group\'s bundle: --bundle <file> or TSM_ENROLL_BUNDLE_FILE '
      '(tsm groups bundle <group> on an approver)',
    );
  }
  final Object? json;
  try {
    json = jsonDecode(await File(file).readAsString());
  } on Object {
    throw TsmFailure.usage('$file is no enrollment bundle');
  }
  if (json is! Map || json['format'] != 'tsm-enrollment-bundle') {
    throw TsmFailure.usage('$file is no enrollment bundle');
  }
  return json.cast<String, Object?>();
}

/// A policy rule from its command-line form
/// `<platform>:<name>=<value>,...` (`proof=` and `stsRegion=` for AWS), as
/// `group.policy.set` takes it; the service checks the names.
Map<String, Object?> tsmPolicyRule(String text) {
  final colon = text.indexOf(':');
  if (colon < 1) {
    throw TsmFailure.usage(
      'a rule is <platform>:<name>=<value>,... (e.g. kubernetes:issuer='
      'https://…,namespace=web): $text',
    );
  }
  final match = <String, String>{};
  final proofs = <String>[];
  final regions = <String>[];
  for (final part in text.substring(colon + 1).split(',')) {
    if (part.trim().isEmpty) continue;
    final eq = part.indexOf('=');
    if (eq < 1) throw TsmFailure.usage('a rule\'s value is name=value: $part');
    final name = part.substring(0, eq).trim();
    final value = part.substring(eq + 1).trim();
    switch (name) {
      case 'proof':
        proofs.add(value);
      case 'stsRegion':
        regions.add(value);
      default:
        match[name] = value;
    }
  }
  return {
    'platform': text.substring(0, colon).trim(),
    'match': match,
    if (proofs.isNotEmpty) 'proofs': proofs,
    if (regions.isNotEmpty) 'regions': regions,
  };
}

/// `tsm groups policy <group>` (protocol.md 6.27, E4): without options the
/// group's policy; with `--rule` the policy signed by this device and
/// written into the group key file; `--remove` removes it.
Future<int> _policy(
  TsmContext c,
  TsmArgs a,
  String group,
  Future<Map<String, Object?>> Function(
    TomSecretsAdminClient admin,
    String op,
    Map<String, Object?> fields,
  )
  withPassword,
) async {
  final rules = [for (final r in a.all('rule')) tsmPolicyRule(r)];
  if (rules.isEmpty && !a.flag('remove')) {
    return tsmWithAdmin(c, (admin) async {
      final groups = (await admin.request('groups.list'))['groups']! as List;
      final g = groups.cast<Map>().where((g) => g['group'] == group);
      if (g.isEmpty) {
        throw TsmFailure.usage('this device keeps no group $group');
      }
      final id = g.first['policy'];
      c.io.outln(
        id == null
            ? '$group has no enrollment policy: machines join by a person\'s '
                  'answer (E1, E2, E3)'
            : '$group joins machines under the policy $id',
      );
      return TsmExit.ok;
    });
  }
  // The trust material a rule's proofs need, read from files.
  final certificates = [
    for (final f in a.all('aws-certificate')) await File(f).readAsString(),
  ];
  final jwksFile = a.option('jwks');
  final jwks = jwksFile == null
      ? null
      : jsonDecode(await File(jwksFile).readAsString());
  for (final r in rules) {
    if (r['platform'] == 'aws' && certificates.isNotEmpty) {
      r['certificates'] = certificates;
    }
    if (r['platform'] == 'kubernetes' && jwks != null) r['jwks'] = jwks;
  }
  Duration? span(String name) {
    final text = a.option(name);
    if (text == null) return null;
    return tsmDuration(text) ??
        (throw TsmFailure.usage('--$name is <n>h, <n>d or <n>w: $text'));
  }

  final max = a.option('max');
  final maxMembers = int.tryParse(max ?? '');
  if (rules.isNotEmpty && (maxMembers == null || maxMembers < 1)) {
    throw TsmFailure.usage('a policy names its member limit: --max <n>');
  }
  final expires = span('expires');
  final stale = span('stale-after');
  final confirm = a.flag('confirm')
      ? true
      : a.flag('no-confirm')
      ? false
      : null;
  return tsmWithAdmin(c, (admin) async {
    try {
      final answer = await withPassword(admin, 'group.policy.set', {
        'group': group,
        if (rules.isNotEmpty)
          'policy': {
            'rules': rules,
            'maxMembers': maxMembers,
            if (expires != null)
              'expires': DateTime.now().toUtc().add(expires).toIso8601String(),
            'tokens': ?a.option('tokens'),
            if (a.all('agent').isNotEmpty) 'agents': a.all('agent'),
            'confirm': ?confirm,
            if (a.flag('autoscaling')) 'autoscaling': true,
            if (a.flag('sealed-state')) 'sealedState': true,
            if (stale != null) 'staleAfter': stale.inSeconds,
          },
      });
      c.io.outln(
        rules.isEmpty
            ? '$group has no enrollment policy any more (key file version '
                  '${answer['version']})'
            : '$group joins machines under the policy ${answer['policy']} '
                  '(key file version ${answer['version']}): no token or key in '
                  'a deployment; give the machines TSM_ENROLL_PROOF and the '
                  'group\'s bundle',
      );
      return TsmExit.ok;
    } on TomSecretsAdminException catch (e) {
      if (e.details['reason'] != 'enroll_policy') rethrow;
      c.io.err.writeln('tsm: the policy is refused: ${e.message}');
      return TsmExit.of('malformed');
    }
  });
}

/// `tsm groups member-token <group> <device>` with `[--token-env VAR]`,
/// `[--allow-write]` or `[--clear]` (protocol.md 6.28): without
/// `--token-env`,
/// what the member's own token must be and GitHub's page that creates it;
/// with it, the token read from that variable (never an argument), checked
/// by the service and sealed to that member in the group's key file;
/// `--clear` takes it out again.
Future<int> _memberToken(
  TsmContext c,
  TsmArgs a,
  String group,
  String device,
) async {
  final tokenEnv = a.option('token-env')?.trim();
  return tsmWithAdmin(c, (admin) async {
    if (a.flag('clear')) {
      final fields = {'group': group, 'device': device, 'clear': true};
      final answer = admin.claimed
          ? await admin.request('group.member.token.set', fields)
          : await admin.requestSealed(
              'group.member.token.set',
              fields: fields,
              sealed: {'password': utf8.encode(await c.password())},
            );
      c.io.outln(
        '$device reads with the vaults\' tokens again (key file version '
        '${answer['version']}).',
      );
      return TsmExit.ok;
    }
    final groups = (await admin.request('groups.list'))['groups']! as List;
    final record = groups.cast<Map>().where((g) => g['group'] == group);
    if (record.isEmpty) {
      throw TsmFailure.usage('this device keeps no group $group');
    }
    final guide = TomSecretsServerTokenGuide(
      host: device,
      repositories: [
        for (final r
            in (record.first['tokenRepositories'] as List? ?? const []))
          '$r',
      ],
      readOnly: record.first['readOnly'] != false,
    );
    if (tokenEnv == null) {
      c.io.outln('$device needs a fine-grained GitHub token of its own:');
      for (final (i, step) in guide.steps.indexed) {
        c.io.outln('  ${i + 1}. $step');
      }
      c.io.outln(
        'Then: tsm groups member-token $group $device --token-env <VAR>, '
        'the token in that environment variable.',
      );
      return TsmExit.ok;
    }
    final token = c.io.environment[tokenEnv]?.trim();
    if (token == null || token.isEmpty) {
      throw TsmFailure.usage(
        'the environment variable $tokenEnv holds no token',
      );
    }
    try {
      final answer = await admin.requestSealed(
        'group.member.token.set',
        fields: {
          'group': group,
          'device': device,
          if (a.flag('allow-write')) 'allowWrite': true,
        },
        sealed: {
          'token': utf8.encode(token),
          if (!admin.claimed) 'password': utf8.encode(await c.password()),
        },
      );
      final reached = (answer['repositories'] as List? ?? const []).join(', ');
      final until = answer['expires'] == null
          ? ''
          : ', until ${'${answer['expires']}'.substring(0, 10)}';
      c.io.outln(
        '${guide.name} is $device\'s own token now (key file version '
        '${answer['version']}): it reaches $reached, '
        '${answer['readOnly'] == true ? 'read-only' : 'and can write'}'
        '$until; sealed to $device alone.',
      );
      return TsmExit.ok;
    } on TomSecretsAdminException catch (e) {
      if (e.kind != 'malformed' || e.details['reason'] != 'token') rethrow;
      final named = (e.details['repositories'] as List? ?? const []).join(', ');
      c.io.err.writeln(switch (e.details['problem']) {
        'token_missing_repository' =>
          'tsm: the token does not reach $named: grant it these repositories '
              '(token_missing_repository)',
        'token_reaches_primary' =>
          'tsm: the token reaches the primary vault\'s repository $named: a '
              'member\'s token never may (token_reaches_primary)',
        'token_writes' =>
          'tsm: this token can write, and $group is read-only: give it '
              'Contents: Read-only, or take it anyway with --allow-write '
              '(token_writes)',
        'token_cannot_write' =>
          'tsm: $group\'s members write, and the token cannot: give it '
              'Contents: Read and write (token_cannot_write)',
        _ => 'tsm: ${e.message}',
      });
      return TsmExit.of('malformed');
    }
  });
}

/// `tsm enroll --request --group <group> --bundle <file> [--out <file>]`
/// (E2): this machine set up to join the group, its request written for an
/// approver (`tsm groups admit`); `tsm enroll --import <file>`: the group's
/// key file carried back, put where this machine reads it.
Future<int> tsmEnroll(TsmContext c, TsmArgs a) async {
  final import = a.option('import');
  final env = c.io.environment;
  if (import != null) return _enrollImport(c, import);
  if (!a.flag('request')) {
    throw TsmFailure.usage('enroll takes --request or --import <file>');
  }
  final bundle = await _bundle(c, a.option('bundle'));
  final group = a.option('group');
  if (group != null && bundle['group'] != group) {
    throw TsmFailure.usage(
      'the bundle is the group ${bundle['group']}\'s, not $group\'s',
    );
  }
  if (await File(tomSecretsBootstrapPath(environment: env)).exists()) {
    c.io.err.writeln('tsm: this machine is set up already');
    return TsmExit.of('denied');
  }
  final service = await tsmServiceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final device =
      a.option('device') ??
      '${bundle['group']}-${Platform.localHostname.split('.').first.toLowerCase()}';
  final TomSecretsEnrolled enrolled;
  try {
    enrolled = await tomSecretsRunEnrollment(
      executable: service,
      handover: TomSecretsEnrollHandover(
        dataDirectory: tomSecretsDataDirectory(environment: env),
        bundle: bundle,
        device: device,
        platform: Platform.operatingSystem,
      ),
      environment: tomSecretsServiceEnvironment(env),
    );
  } on TomSecretsEnrollModeException catch (e) {
    c.io.err.writeln('tsm: not enrolled: ${e.message}');
    return TsmExit.of('denied');
  }
  final text = const JsonEncoder.withIndent('  ').convert(enrolled.request);
  final out = a.option('out');
  if (out == null) {
    c.io.outln(text);
  } else {
    await File(out).writeAsString('$text\n', flush: true);
  }
  c.io.err
    ..writeln('$device is set up to join ${bundle['group']}.')
    ..writeln('Its words (the approver compares them): ${enrolled.words}')
    ..writeln(
      'Carry the request to an approver: tsm groups admit '
      '${out ?? '<file>'}; then tsm start --unlock (it serves once the key '
      'file has its slot; tsm enroll --import <file> takes a copy carried '
      'back).',
    );
  return TsmExit.ok;
}

/// The group's key file [file] carried back: written where the bootstrap's
/// `host_keys:` names it (a `file:` locator), else into the data
/// directory's control folder, which the bootstrap names from now on.
Future<int> _enrollImport(TsmContext c, String file) async {
  final env = c.io.environment;
  final bootstrapPath = tomSecretsBootstrapPath(environment: env);
  final bootstrap = File(bootstrapPath);
  if (!await bootstrap.exists()) {
    c.io.err.writeln(
      'tsm: not set up yet: tsm enroll --request --bundle <file> first',
    );
    return TsmExit.of('not_found');
  }
  final text = await bootstrap.readAsString();
  final line = RegExp(r'^host_keys:\s*(.+)$', multiLine: true).firstMatch(text);
  final locator = line
      ?.group(1)
      ?.trim()
      .replaceAll(RegExp(r'''^["']|["']$'''), '');
  final group = locator == null
      ? null
      : RegExp(
          r'/hosts/groups/([a-z0-9][a-z0-9-]{2,31})\.tsmx$',
        ).firstMatch(locator)?.group(1);
  if (locator == null || group == null) {
    c.io.err.writeln('tsm: this machine is no member of a server group');
    return TsmExit.of('denied');
  }
  final bytes = await File(file).readAsBytes();
  final String target;
  if (locator.startsWith('file:')) {
    target = locator.substring('file:'.length);
  } else {
    target =
        '${tomSecretsDataDirectory(environment: env)}/control/'
        '${_groupPath(group)}';
    await bootstrap.writeAsString(
      text.replaceFirst(line!.group(0)!, 'host_keys: "file:$target"'),
      flush: true,
    );
  }
  await File(target).parent.create(recursive: true);
  await File(target).writeAsBytes(bytes, flush: true);
  c.io.outln('the key file of $group is at $target');
  c.io.outln('tsm reload (or tsm start --unlock) takes it');
  return TsmExit.ok;
}

/// `tsm start` on a machine not set up yet, with an enrollment token in
/// `TSM_ENROLL_TOKEN` or the file `TSM_ENROLL_TOKEN_FILE` names (E3): the
/// machine is set up to join the bundle's group and its request goes into
/// the approvers' mailboxes. The token reaches the enrollment mode on its
/// standard input only; the service then starts without it in its
/// environment. A machine set up already ignores a token (a token enrolls a
/// machine once, with its persistent state). Answers null when no token is
/// given, else the exit code of the enrollment.
Future<int?> tsmEnrollAtStart(TsmContext c, TsmArgs a) async {
  final env = c.io.environment;
  var token = env[tomSecretsEnrollTokenVariable]?.trim();
  final tokenFile = env[tomSecretsEnrollTokenFileVariable];
  if ((token == null || token.isEmpty) && tokenFile != null) {
    try {
      token = (await File(tokenFile).readAsString()).trim();
    } on FileSystemException catch (e) {
      throw TsmFailure.usage(
        '$tomSecretsEnrollTokenFileVariable: ${e.message}',
      );
    }
  }
  // E4 (protocol.md 6.27): the platform proof's kind, no secret.
  final proof = env[tomSecretsEnrollProofVariable]?.trim();
  if ((token == null || token.isEmpty) && (proof == null || proof.isEmpty)) {
    return null;
  }
  if (proof != null &&
      proof.isNotEmpty &&
      !tomSecretsEnrollProofKinds.contains(proof)) {
    throw TsmFailure.usage(
      '$tomSecretsEnrollProofVariable is one of '
      '${tomSecretsEnrollProofKinds.join(', ')}, not $proof',
    );
  }
  if (await File(tomSecretsBootstrapPath(environment: env)).exists()) {
    if (token != null && token.isNotEmpty) {
      c.io.err.writeln(
        'tsm: an enrollment token is set, and this machine is set up '
        'already: the token is not used (remove it from the deployment)',
      );
    }
    return null;
  }
  final bundle = await _bundle(c, a.option('bundle'));
  final service = await tsmServiceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final device =
      a.option('device') ??
      '${bundle['group']}-${Platform.localHostname.split('.').first.toLowerCase()}';
  try {
    final enrolled = await tomSecretsRunEnrollment(
      executable: service,
      handover: TomSecretsEnrollHandover(
        dataDirectory: tomSecretsDataDirectory(environment: env),
        bundle: bundle,
        device: device,
        platform: Platform.operatingSystem,
        send: true,
      ),
      token: token == null || token.isEmpty ? null : token,
      proof: proof == null || proof.isEmpty ? null : proof,
      environment: tomSecretsServiceEnvironment(env),
    );
    c.io.outln(
      '$device asks to join ${bundle['group']} '
      '(${enrolled.sent > 0 ? 'its request sent' : 'its request goes once '
                'the service runs'}); its words: ${enrolled.words}',
    );
    return TsmExit.ok;
  } on TomSecretsEnrollModeException catch (e) {
    c.io.err.writeln('tsm: not enrolled: ${e.message}');
    return TsmExit.of('denied');
  }
}

/// `tsm doctor --image <folder | image>`: what must never be in an image
/// (a set-up data directory, a key file, a tsm server's keys, an enrollment
/// token or bundle, an age secret key, a GitHub token). A folder that
/// exists is checked as it is; anything else is taken for a container image
/// (Docker exports its file system). Exit 0 when nothing is found, 1
/// otherwise.
Future<int> tsmDoctorImage(TsmContext c, TsmArgs a, String target) async {
  final List<TomSecretsImageFinding> findings;
  try {
    findings = Directory(target).existsSync()
        ? await tomSecretsCheckImageFolder(target)
        : await tomSecretsCheckImage(
            target,
            scratch: Directory.systemTemp.path,
          );
  } on ProcessException catch (e) {
    c.io.err.writeln('tsm: the image $target cannot be read: ${e.message}');
    return TsmExit.of('not_found');
  }
  if (a.flag('json')) {
    tsmJson(c, {
      'findings': [
        for (final f in findings)
          {'path': f.path, 'kind': f.kind, 'fix': f.fix},
      ],
    });
  } else if (findings.isEmpty) {
    c.io.outln('no key, key file or token in $target');
  } else {
    for (final f in findings) {
      c.io.outln('${f.kind}: ${f.path}');
      c.io.outln('  fix: ${f.fix}');
    }
  }
  return findings.isEmpty ? TsmExit.ok : 1;
}
