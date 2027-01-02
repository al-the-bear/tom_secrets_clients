// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// tsm's commands (part-clients): reading (`get`, `run`, `ref`) on the
/// client endpoint, setting a machine up by pairing (`pair`), administering
/// (`start`, `unlock`, `lock`, `stop`,
/// `status`, `reload`, `keys`, `approvals`, `approve`, `approve-code`,
/// `grants`, `allow`, `audit`, `compact`) on the admin endpoint. Each answers
/// its exit code ([TsmExit]); values go to standard output as they are,
/// everything else is told on standard error or, for the admin commands,
/// printed as lines (or JSON with `--json`).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_core_secrets_providers/kubernetes.dart'
    show TomKubernetesSecretsProvider;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show
        TomAwsCredentials,
        TomAwsCredentialsSource,
        TomAwsRoleCredentials,
        TomAzureClientSecretCredential,
        TomAzureCredential,
        TomGoogleMetadataCredential,
        TomGoogleServiceAccountCredential;
import 'package:tom_core_secrets/tom_core_secrets.dart'
    show TomWritableSecretsProvider;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsParameterStoreProvider, TomAwsSecretsProvider;
import 'package:tom_core_secrets_providers/azure.dart'
    show TomAzureKeyVaultSecretsProvider;
import 'package:tom_core_secrets_providers/gcp.dart'
    show TomGcpSecretManagerProvider;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_provider/bundle.dart' as deploy;

import 'system_install.dart';
import 'user_install.dart';
import 'windows_security.dart';
import 'windows_system_install.dart';
import 'tsm_tool.dart' show tsmVersion;
import 'tsm_context.dart';
import 'tsm_io.dart' show tsmFromSource;
import 'admin_risk.dart';
import 'approval_watch.dart';
import 'update_doctor.dart';
import 'cloud_sync.dart';
import 'confidential.dart';
import 'enclave_parent.dart';
import 'enclave_policy.dart';
import 'kubernetes_sync.dart';
import 'groups.dart';
import 'state.dart';
import 'usage_alerts.dart';

/// The options and positional arguments a command was given.
final class TsmArgs {
  /// [positional] arguments, [options] by name, and the command line after
  /// `--` ([passthrough]).
  const TsmArgs({
    this.positional = const [],
    this.options = const {},
    this.passthrough = const [],
  });

  /// The positional arguments after the command.
  final List<String> positional;

  /// The options by long name.
  final Map<String, Object?> options;

  /// Everything after `--`.
  final List<String> passthrough;

  /// The single value of [name], or null.
  String? option(String name) {
    final v = options[name];
    if (v is List) return v.isEmpty ? null : '${v.last}';
    return v?.toString();
  }

  /// Every value of the repeatable [name].
  List<String> all(String name) {
    final v = options[name];
    if (v == null) return const [];
    if (v is List) return [for (final x in v) '$x'];
    return ['$v'];
  }

  /// Whether the flag [name] is set.
  bool flag(String name) => options[name] == true;

  /// The positional argument at [index], or a usage error naming [what].
  String positionalAt(int index, String what) {
    if (index >= positional.length) {
      throw TsmFailure.usage('missing $what');
    }
    return positional[index];
  }
}

/// `--dim name=value` options as a map.
Map<String, String>? _dimensions(TsmArgs a) {
  final dims = a.all('dim');
  if (dims.isEmpty) return null;
  return {for (final d in dims) _pair(d, 'dim').$1: _pair(d, 'dim').$2};
}

/// A `name=reference` pair with its reference in the call's realm.
(String, String) _realmPair(TsmContext c, (String, String) pair) =>
    (pair.$1, _inRealm(c, pair.$2));

(String, String) _pair(String text, String option) {
  final i = text.indexOf('=');
  if (i <= 0 || i == text.length - 1) {
    throw TsmFailure.usage('--$option takes name=value, not "$text"');
  }
  return (text.substring(0, i), text.substring(i + 1));
}

/// [reference] in the realm the call names (`--realm`, `TSM_REALM`;
/// protocol.md 4.8); see [tsmInRealm].
String _inRealm(TsmContext c, String reference) =>
    tsmInRealm(reference, c.realm);

/// [reference] read in [realm]: prefixed with `<realm>:` when it names no
/// realm, as it is when it names that realm (or [realm] is null). A
/// malformed reference is left for the client to refuse with its reason;
/// one naming another realm is `malformed` (`duplicate_realm`), an invalid
/// [realm] a usage error.
String tsmInRealm(String reference, String? realm) {
  if (realm == null) return reference;
  try {
    TomSecretReference.parse('$realm:x');
  } on TomSecretsClientException {
    throw TsmFailure.usage(
      '--realm (or TSM_REALM) takes a realm name (lower-case letters, '
      'digits, _ and -, at most 64 bytes), not "$realm"',
    );
  }
  final TomSecretReference parsed;
  try {
    parsed = TomSecretReference.parse(reference);
  } on TomSecretsClientException {
    return reference;
  }
  if (!parsed.realmGiven) return '$realm:$reference';
  if (parsed.realm == realm) return reference;
  throw TsmFailure(
    TsmExit.of('malformed'),
    'the reference $reference names the realm ${parsed.realm}, and '
    '--realm (or TSM_REALM) names $realm (duplicate_realm)',
  );
}

Future<TomSecretsClient> _client(TsmContext c) =>
    TomSecretsClient.connect(clientName: 'tsm', environment: c.io.environment);

void _progress(TsmContext c, TomSecretsProgress p) {
  switch (p.pending) {
    case TomSecretsPending.unlock:
      c.io.err.writeln('tsm: waiting for the service to be unlocked…');
    case TomSecretsPending.approval:
      final code = p.approvalCode;
      c.io.err.writeln(
        code == null
            ? 'tsm: waiting for approval in Tom Secrets Manager…'
            : 'tsm: waiting for approval: approve code $code on a trusted '
                  'device, then run `tsm approve <token>` here',
      );
  }
}

// ── Reading ──────────────────────────────────────────────────────────────

/// `tsm get`: the value of a reference on standard output, without a
/// trailing line break unless `-n`; a binary value only with `--base64`.
/// Options: `--field`, `--dim name=value` (repeated), `--no-wait`,
/// `--timeout` (seconds).
Future<int> tsmGet(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(c, a.positionalAt(0, 'the reference'));
  final timeout = a.option('timeout');
  final seconds = timeout == null ? null : int.tryParse(timeout);
  if (timeout != null && (seconds == null || seconds <= 0)) {
    throw TsmFailure.usage('--timeout takes whole seconds');
  }
  final client = await _client(c);
  try {
    final value = await client.get(
      ref,
      field: a.option('field'),
      dimensions: _dimensions(a),
      wait: !a.flag('no-wait'),
      timeout: seconds == null ? null : Duration(seconds: seconds),
      onProgress: (p) => _progress(c, p),
      purpose: a.option('purpose'),
    );
    try {
      if (a.flag('base64')) {
        c.io.out(base64.encode(value.bytes));
      } else if (value.encoding == TomSecretEncoding.base64) {
        c.io.err.writeln(
          'tsm: the value of $ref is binary: print it with --base64',
        );
        return TsmExit.usage;
      } else {
        c.io.writeOut(value.bytes);
      }
      if (a.flag('newline')) c.io.out('\n');
      return TsmExit.ok;
    } finally {
      value.dispose();
    }
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
}

/// **[D]** `tsm generate`: has the service make the value of the entry a
/// reference names (protocol.md 5.10) and prints its reference and, for a
/// key pair, its public half (`--public-out` writes that to a file); never
/// the value. `--kind`, `--purpose` (required), `--param name=value`
/// (repeated; a number, `true` / `false`, a comma list for `alphabet` and
/// `sans`, else text), `--dim name=value`, `--replace`, `--no-wait`,
/// `--timeout` (seconds), `--json`. An approver confirms it where the
/// service asks.
Future<int> tsmGenerate(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(c, a.positionalAt(0, 'the reference'));
  final kind = a.option('kind');
  final purpose = a.option('purpose');
  if (kind == null || kind.isEmpty) {
    throw TsmFailure.usage(
      'generate names --kind (${tomSecretsGenerationKinds.join(', ')})',
    );
  }
  if (purpose == null || purpose.trim().isEmpty) {
    throw TsmFailure.usage('generate names its --purpose, one line');
  }
  final timeout = a.option('timeout');
  final seconds = timeout == null ? null : int.tryParse(timeout);
  if (timeout != null && (seconds == null || seconds <= 0)) {
    throw TsmFailure.usage('--timeout takes whole seconds');
  }
  final params = <String, Object?>{
    for (final p in a.all('param'))
      if (_pair(p, 'param') case (final name, final value))
        name: tsmGenerationParam(name, value),
  };
  final client = await _client(c);
  try {
    final g = await client.generate(
      ref,
      kind: kind,
      purpose: purpose,
      params: params,
      dimensions: _dimensions(a),
      replace: a.flag('replace'),
      wait: !a.flag('no-wait'),
      timeout: seconds == null ? null : Duration(seconds: seconds),
      onProgress: (p) => _progress(c, p),
    );
    final public = g.publicHalf;
    final out = a.option('public-out');
    if (out != null && public != null) {
      await File(out).writeAsString(public.value);
    }
    if (a.flag('json')) {
      c.io.out(
        '${jsonEncode({
          'ref': g.ref,
          'store': g.store,
          'uuid': g.uuid,
          'replaced': g.replaced,
          if (public != null) 'public': {'format': public.format, 'value': public.value},
        })}\n',
      );
    } else {
      c.io.out('${g.ref}\n');
      if (public != null && out == null) {
        c.io.out(
          public.value.endsWith('\n') ? public.value : '${public.value}\n',
        );
      }
    }
    c.io.err.writeln(
      'tsm: ${g.replaced ? 'replaced the value of' : 'generated'} ${g.ref} '
      '($kind); its value stays in Tom Secrets Manager',
    );
    return TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
}

/// **[D]** `tsm request`: asks the user to fill the entry a reference names
/// (protocol.md 5.11): the service makes it with the `--field`s empty
/// (`name[:text|secret|file][=label]`, repeated; `secret` by default) and
/// lists it in the app; prints its reference and the `tsm-entry:` link
/// that opens it. `--state` instead prints which fields are set (those
/// named by `--field`, else the requested ones), never a value, and exits
/// 1 while one is empty. `--purpose` (required for a request), `--dim`,
/// `--json`.
Future<int> tsmRequest(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(c, a.positionalAt(0, 'the reference'));
  final specs = a.all('field');
  final state = a.flag('state');
  final purpose = a.option('purpose');
  if (!state) {
    if (specs.isEmpty) {
      throw TsmFailure.usage('request names its --field(s)');
    }
    if (purpose == null || purpose.trim().isEmpty) {
      throw TsmFailure.usage('request names its --purpose, one line');
    }
  }
  final fields = [for (final s in specs) tsmRequestedField(s)];
  final client = await _client(c);
  try {
    if (state) {
      final s = await client.entryState(
        ref,
        dimensions: _dimensions(a),
        fields: fields.isEmpty ? null : [for (final f in fields) f.name],
      );
      if (a.flag('json')) {
        c.io.out(
          '${jsonEncode({
            'ref': s.ref,
            'store': s.store,
            'uuid': s.uuid,
            'fields': {for (final MapEntry(:key, :value) in s.fields.entries) key: value ? 'set' : 'empty'},
            if (s.requested case final r?) 'requested': {'program': r.program, 'client': ?r.client, 'purpose': r.purpose, 'at': r.at.toIso8601String()},
          })}\n',
        );
      } else {
        for (final MapEntry(:key, :value) in s.fields.entries) {
          c.io.outln('$key  ${value ? 'set' : 'empty'}');
        }
      }
      return s.allSet ? TsmExit.ok : TsmExit.empty;
    }
    final r = await client.request(
      ref,
      fields: fields,
      purpose: purpose!,
      dimensions: _dimensions(a),
    );
    if (a.flag('json')) {
      c.io.out(
        '${jsonEncode({'ref': r.ref, 'store': r.store, 'uuid': r.uuid, 'link': r.link, 'existed': r.existed})}\n',
      );
    } else {
      c.io.outln(r.ref);
      c.io.outln(r.link);
    }
    c.io.err.writeln(
      'tsm: ${r.existed ? 'requested the missing fields of' : 'requested'} '
      '${r.ref}: fill it in Tom Secrets Manager (Proposals, or open the link)',
    );
    return TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
}

/// **[D]** `tsm fingerprint`: the fingerprint of each reference's value
/// in `--context` with its entry's version (protocol.md 5.12), never a
/// value: `<ref>  <fingerprint>  <modified>` per line, or `--json`. With
/// `--compare-stdin` (the copy as the first line of standard input) or
/// `--compare-file <path>` (its bytes) it asks whether that copy is the
/// value of the one reference, prints `same` or `different` and exits 0 or
/// 1; the copy is never an argument. `--field`, `--dim`, `--purpose`,
/// `--no-wait`.
Future<int> tsmFingerprint(TsmContext c, TsmArgs a) async {
  final context = a.option('context');
  if (context == null) {
    throw TsmFailure.usage('fingerprint names its --context');
  }
  final refs = [for (final r in a.positional) _inRealm(c, r)];
  if (refs.isEmpty) throw TsmFailure.usage('fingerprint names a reference');
  final compareFile = a.option('compare-file');
  final compareStdin = a.flag('compare-stdin');
  if (compareFile != null && compareStdin) {
    throw TsmFailure.usage('name --compare-stdin or --compare-file, not both');
  }
  final compare = compareFile != null || compareStdin;
  if (compare && refs.length != 1) {
    throw TsmFailure.usage('a comparison names one reference');
  }
  final client = await _client(c);
  try {
    if (compare) {
      final Object candidate;
      if (compareFile != null) {
        final file = File(compareFile);
        if (!file.existsSync()) throw TsmFailure.usage('no file $compareFile');
        candidate = file.readAsBytesSync();
      } else {
        final line = await c.io.readLine();
        if (line == null) {
          throw TsmFailure.usage('--compare-stdin reads the copy from stdin');
        }
        candidate = line;
      }
      final r = await client.compareFingerprint(
        refs.single,
        context: context,
        candidate: candidate,
        field: a.option('field'),
        dimensions: _dimensions(a),
        wait: !a.flag('no-wait'),
        onProgress: (p) => _progress(c, p),
        purpose: a.option('purpose'),
      );
      if (a.flag('json')) {
        c.io.out('${jsonEncode({'same': r.same, ..._fingerprintJson(r.fingerprint)})}\n');
      } else {
        c.io.outln(r.same ? 'same' : 'different');
      }
      return r.same ? TsmExit.ok : TsmExit.empty;
    }
    final results = await client.fingerprints(
      [
        for (final ref in refs)
          TomSecretRequest(
            ref,
            field: a.option('field'),
            dimensions: _dimensions(a),
          ),
      ],
      context: context,
      wait: !a.flag('no-wait'),
      onProgress: (p) => _progress(c, p),
      purpose: a.option('purpose'),
    );
    int? failed;
    final json = <Map<String, Object?>>[];
    for (var i = 0; i < results.length; i++) {
      final r = results[i];
      if (r.error case final e?) {
        c.io.err.write('tsm: ${refs[i]}: ');
        failed ??= c.clientError(e);
        continue;
      }
      final f = r.value!;
      if (a.flag('json')) {
        json.add(_fingerprintJson(f));
      } else {
        c.io.outln(
          '${refs[i]}  ${f.fingerprint}  '
          '${f.version.modified.toUtc().toIso8601String()}',
        );
      }
    }
    if (a.flag('json')) {
      c.io.out('${jsonEncode({'context': context, 'fingerprints': json})}\n');
    }
    return failed ?? TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
}

/// **[D]** `tsm config`: the plain fields of a configuration entry
/// (protocol.md 5.13), shared configuration that is not secret (a publisher
/// profile), with no prompt: `name=value` per line, one field's value with
/// `--field` (`-n` a line break after it), or `--json`. `--dim`, `--purpose`.
Future<int> tsmConfig(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(c, a.positionalAt(0, 'the reference'));
  final client = await _client(c);
  try {
    final got = await client.config(
      ref,
      dimensions: _dimensions(a),
      purpose: a.option('purpose'),
    );
    if (a.option('field') case final String name) {
      final value = got.fields[name];
      if (value == null) {
        c.io.err.writeln('tsm: $ref has no field $name');
        return TsmExit.of('not_found');
      }
      c.io.out(value);
      if (a.flag('newline')) c.io.out('\n');
      return TsmExit.ok;
    }
    if (a.flag('json')) {
      c.io.out(
        '${jsonEncode({
          'ref': got.ref,
          'store': got.store,
          'uuid': got.uuid,
          'fields': got.fields,
          'version': {'modified': got.version.modified.toUtc().toIso8601String(), 'revision': got.version.revision},
        })}\n',
      );
    } else {
      for (final MapEntry(:key, :value) in got.fields.entries) {
        c.io.outln('$key=$value');
      }
    }
    return TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
}

Map<String, Object?> _fingerprintJson(TomSecretFingerprint f) => {
  'ref': f.reference,
  'fingerprint': f.fingerprint,
  'store': f.store,
  'uuid': f.uuid,
  'version': {
    'modified': f.version.modified.toUtc().toIso8601String(),
    'revision': f.version.revision,
  },
};

/// A `--field` of `tsm request`: `name[:text|secret|file][=label]`.
TomSecretRequestedField tsmRequestedField(String spec) {
  final eq = spec.indexOf('=');
  final head = eq < 0 ? spec : spec.substring(0, eq);
  final label = eq < 0 ? null : spec.substring(eq + 1);
  var name = head;
  var kind = TomSecretRequestedFieldKind.secret;
  final colon = head.lastIndexOf(':');
  if (colon > 0) {
    final k = TomSecretRequestedFieldKind.values
        .where((v) => v.name == head.substring(colon + 1))
        .firstOrNull;
    if (k != null) {
      kind = k;
      name = head.substring(0, colon);
    }
  }
  if (name.isEmpty) {
    throw TsmFailure.usage('--field takes name[:text|secret|file][=label]');
  }
  return TomSecretRequestedField(
    name,
    kind: kind,
    label: label == null || label.isEmpty ? null : label,
  );
}

/// The value of generation parameter [name] as `--param` gives it: a whole
/// number, `true` / `false`, a comma list for `alphabet` and `sans`, else
/// the text (a `dname` keeps its commas).
Object tsmGenerationParam(String name, String value) {
  if (name == 'alphabet' || name == 'sans') {
    return [
      for (final v in value.split(','))
        if (v.trim().isNotEmpty) v.trim(),
    ];
  }
  if (RegExp(r'^-?[0-9]+$').hasMatch(value)) return int.parse(value);
  if (value == 'true') return true;
  if (value == 'false') return false;
  return value;
}

final RegExp _variable = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$');

/// `tsm run`: the variables of `--map VAR=ref` (repeated) and of
/// `--env-file`, every reference in one `getMany` (one approval); **[C]**
/// `--file VAR=ref` (repeated): the value as a temporary file (`getFile`;
/// a typed certificate's or PGP key's private key when the reference names
/// no field), the variable its path, in a directory only this user may
/// read, overwritten and deleted when the command ends; `--pipe VAR=ref`
/// (repeated; Linux and macOS): the same value served once through a named
/// pipe at that path, which is removed once the command has read it, so no
/// other program of the user can read it from there later
/// ([tsmServePipe]). The command after
/// `--` is found first, as the OS would find it, and its real path goes
/// with the requests (`command`): the service binds a lasting grant to that
/// program (protocol.md 7.3). It is started from that path, with the values
/// in its environment, only when all of them were answered, and its exit
/// code is tsm's.
Future<int> tsmRun(TsmContext c, TsmArgs a) async {
  // [D] `tsm run --profile` (or an `env://` --env-file) is `tsm env`.
  final profile = a.option('profile') ?? _envUrl(a.option('env-file'));
  if (profile != null) {
    if ([
      ...a.all('map'),
      ...a.all('file'),
      ...a.all('pipe'),
    ].isNotEmpty) {
      throw TsmFailure.usage(
        'a profile names every variable: no --map, --file or --pipe beside it',
      );
    }
    return _envRun(c, a, profile);
  }
  final files = <(String, String)>[
    for (final f in a.all('file')) _realmPair(c, _pair(f, 'file')),
  ];
  final pipes = <(String, String)>[
    for (final f in a.all('pipe')) _realmPair(c, _pair(f, 'pipe')),
  ];
  if (pipes.isNotEmpty && Platform.isWindows) {
    throw TsmFailure.usage('--pipe is not available on Windows: use --file');
  }
  final command = a.passthrough;
  if (command.isEmpty) {
    throw TsmFailure.usage('name the command after --');
  }
  final mapped = <(String, String)>[
    for (final m in a.all('map')) _realmPair(c, _pair(m, 'map')),
  ];
  final envFile = a.option('env-file');
  if (envFile != null) {
    final file = File(envFile);
    if (!await file.exists()) throw TsmFailure.usage('no env file $envFile');
    for (final line in await file.readAsLines()) {
      final text = line.trim();
      if (text.isEmpty || text.startsWith('#')) continue;
      mapped.add(_realmPair(c, _pair(text, 'env-file')));
    }
  }
  if (mapped.isEmpty && files.isEmpty && pipes.isEmpty) {
    throw TsmFailure.usage(
      'map at least one variable (--map, --env-file, --file, --pipe)',
    );
  }
  for (final (name, _) in [...mapped, ...files, ...pipes]) {
    if (!_variable.hasMatch(name)) {
      throw TsmFailure.usage('"$name" is no environment variable name');
    }
  }
  final dims = _dimensions(a);
  final program = c.io.resolveCommand(
    command.first,
    c.io.environment,
    Directory.current.path,
  );
  if (program == null) {
    throw TsmFailure.usage('no program ${command.first} to start');
  }
  final client = await _client(c);
  final Map<String, String> environment = {};
  final served = <TsmServedPipe>[];
  Directory? temp;
  try {
    final results = mapped.isEmpty
        ? const <TomSecretResult>[]
        : await client.getMany(
            [
              for (final (_, ref) in mapped)
                TomSecretRequest(ref, dimensions: dims),
            ],
            onProgress: (p) => _progress(c, p),
            command: program,
            purpose: a.option('purpose'),
          );
    int? failed;
    for (var i = 0; i < results.length; i++) {
      final error = results[i].error;
      if (error != null) {
        c.io.err.write('tsm: ${mapped[i].$1}: ');
        failed ??= c.clientError(error);
      }
    }
    for (var i = 0; i < results.length; i++) {
      final value = results[i].value;
      if (value == null) continue;
      if (value.encoding == TomSecretEncoding.base64) {
        c.io.err.writeln(
          'tsm: ${mapped[i].$1}: the value is binary and cannot be an '
          'environment variable',
        );
        failed ??= TsmExit.of('malformed');
      } else {
        environment[mapped[i].$1] = value.text;
      }
      value.dispose();
    }
    if (failed != null) return failed;
    for (final (name, ref) in files) {
      final TomSecretFile file;
      try {
        file = await client.getFile(
          ref,
          dimensions: dims,
          onProgress: (p) => _progress(c, p),
          command: program,
          purpose: a.option('purpose'),
        );
      } on TomSecretsClientException catch (e) {
        c.io.err.write('tsm: $name: ');
        return c.clientError(e);
      }
      try {
        temp ??= _privateDirectory();
        environment[name] = _writePrivate(temp, name, file.name, file.bytes);
      } finally {
        file.dispose();
      }
    }
    for (final (name, ref) in pipes) {
      final TomSecretFile file;
      try {
        file = await client.getFile(
          ref,
          dimensions: dims,
          onProgress: (p) => _progress(c, p),
          command: program,
          purpose: a.option('purpose'),
        );
      } on TomSecretsClientException catch (e) {
        c.io.err.write('tsm: $name: ');
        await _endPipes(served);
        _removePrivate(temp);
        return c.clientError(e);
      }
      try {
        temp ??= _privateDirectory();
        final pipe = tsmServePipe(temp, name, file.name, file.bytes);
        served.add(pipe);
        environment[name] = pipe.path;
      } finally {
        file.dispose();
      }
    }
  } on TomSecretsClientException catch (e) {
    await _endPipes(served);
    _removePrivate(temp);
    return c.clientError(e);
  } on Object {
    await _endPipes(served);
    _removePrivate(temp);
    rethrow;
  } finally {
    await client.close();
  }
  try {
    final code = await c.io.runCommand([
      program,
      ...command.sublist(1),
    ], environment);
    c.processExitCode = code;
    return code;
  } finally {
    await _endPipes(served);
    _removePrivate(temp);
  }
}

/// **[D]** `tsm env <profile> [--dim name=value]… -- <command> [args…]`
/// (protocol.md 5.9): the profile's plan from the service (its variables,
/// the overlays its dimensions choose, never a value), then every value in
/// one `getMany` naming the profile, so one approval covers them all and a
/// lasting one names this command, this profile and its dimensions
/// (`tsm-env`, protocol.md 7.3). The command starts only when every
/// variable was answered, each delivered as its profile says (`env` in
/// the environment, `file` a temporary file only the user reads, `pipe` a
/// named pipe served once), as `tsm run` does; its exit code is tsm's.
/// `<profile>@name=value[,name=value]` is the short form of `--dim`.
/// `--check` lists the plan without reading a value (`--json` as JSON) and
/// fails where the run would.
Future<int> tsmEnv(TsmContext c, TsmArgs a) =>
    _envRun(c, a, a.positionalAt(0, 'the profile'));

/// The profile of `--env-file env://<profile>?name=value&…`, with its
/// dimensions in the short form; null for an env file.
String? _envUrl(String? envFile) {
  const scheme = 'env://';
  if (envFile == null || !envFile.startsWith(scheme)) return null;
  final rest = envFile.substring(scheme.length);
  final q = rest.indexOf('?');
  final profile = Uri.decodeComponent(q < 0 ? rest : rest.substring(0, q));
  if (profile.isEmpty) throw TsmFailure.usage('env:// names no profile');
  if (q < 0) return profile;
  final dims = [
    for (final part in rest.substring(q + 1).split('&'))
      if (part.isNotEmpty) Uri.decodeQueryComponent(part),
  ];
  return dims.isEmpty ? profile : '$profile@${dims.join(',')}';
}

final RegExp _profileDims = RegExp(
  r'^(.+)@([A-Za-z_][A-Za-z0-9_.-]*=[^,=]*(?:,[A-Za-z_][A-Za-z0-9_.-]*=[^,=]*)*)$',
);

/// `<profile>[@name=value[,name=value]]` and `--dim name=value` as the
/// profile and its dimensions (a `--dim` wins over the short form).
(String, Map<String, String>) tsmProfileSpec(
  String spec,
  List<String> dims,
) {
  final match = _profileDims.firstMatch(spec);
  final values = <String, String>{};
  var profile = spec;
  if (match != null) {
    profile = match.group(1)!;
    for (final d in match.group(2)!.split(',')) {
      final (name, value) = _pair(d, 'dim');
      values[name] = value;
    }
  }
  for (final d in dims) {
    final (name, value) = _pair(d, 'dim');
    values[name] = value;
  }
  return (profile, values);
}

Future<int> _envRun(TsmContext c, TsmArgs a, String spec) async {
  final (named, dims) = tsmProfileSpec(spec, a.all('dim'));
  final profile = _inRealm(c, named);
  final check = a.flag('check');
  final command = a.passthrough;
  if (!check && command.isEmpty) {
    throw TsmFailure.usage('name the command after --');
  }
  final program = check
      ? null
      : c.io.resolveCommand(
          command.first,
          c.io.environment,
          Directory.current.path,
        );
  if (!check && program == null) {
    throw TsmFailure.usage('no program ${command.first} to start');
  }
  final client = await _client(c);
  final environment = <String, String>{};
  final served = <TsmServedPipe>[];
  Directory? temp;
  try {
    if (check) {
      final plan = await client.resolveProfile(profile, dims: dims);
      return _envCheck(c, plan, json: a.flag('json'));
    }
    final loaded = await client.loadProfile(
      profile,
      dims: dims,
      onProgress: (p) => _progress(c, p),
      command: program,
      purpose: a.option('purpose'),
    );
    try {
      final plan = loaded.plan;
      int? failed;
      for (var i = 0; i < loaded.results.length; i++) {
        final error = loaded.results[i].error;
        if (error != null) {
          c.io.err.write('tsm: ${plan.variables[i].name}: ');
          failed ??= c.clientError(error);
        }
      }
      if (failed != null) return failed;
      for (var i = 0; i < loaded.results.length; i++) {
        final v = plan.variables[i];
        final value = loaded.results[i].value!;
        switch (v.delivery) {
          case TomSecretsEnvDelivery.env:
            if (value.encoding == TomSecretEncoding.base64) {
              c.io.err.writeln(
                'tsm: ${v.name}: the value is binary and cannot be an '
                'environment variable (deliver it as file or pipe)',
              );
              return TsmExit.of('malformed');
            }
            environment[v.name] = value.text;
          case TomSecretsEnvDelivery.file:
            temp ??= _privateDirectory();
            environment[v.name] = _writePrivate(
              temp,
              v.name,
              'value',
              value.bytes,
            );
          case TomSecretsEnvDelivery.pipe:
            if (Platform.isWindows) {
              throw TsmFailure.usage(
                '${v.name} is delivered by pipe, which Windows does not have',
              );
            }
            temp ??= _privateDirectory();
            final pipe = tsmServePipe(temp, v.name, 'value', value.bytes);
            served.add(pipe);
            environment[v.name] = pipe.path;
        }
      }
    } finally {
      loaded.dispose();
    }
  } on TomSecretsClientException catch (e) {
    await _endPipes(served);
    _removePrivate(temp);
    return c.clientError(e);
  } on Object {
    await _endPipes(served);
    _removePrivate(temp);
    rethrow;
  } finally {
    await client.close();
  }
  try {
    final code = await c.io.runCommand([
      program!,
      ...command.sublist(1),
    ], environment);
    c.processExitCode = code;
    return code;
  } finally {
    await _endPipes(served);
    _removePrivate(temp);
  }
}

/// `tsm env --check`: the plan, never a value; fails on what would fail at
/// run time on this machine (a pipe on Windows).
int _envCheck(TsmContext c, TomSecretsEnvPlan plan, {required bool json}) {
  final pipes = Platform.isWindows
      ? [
          for (final v in plan.variables)
            if (v.delivery == TomSecretsEnvDelivery.pipe) v.name,
        ]
      : const <String>[];
  if (json) {
    c.io.out(
      '${const JsonEncoder.withIndent('  ').convert({
        'profile': plan.profile,
        'dimensions': plan.dimensions,
        'description': plan.description,
        'digest': plan.digest,
        'variables': [
          for (final v in plan.variables)
            {
              'name': v.name,
              'reference': v.reference,
              'delivery': v.delivery.wireName,
              'profile': v.profile,
              'bound': v.bound,
            },
        ],
        if (pipes.isNotEmpty) 'refused': {'pipe': pipes},
      })}\n',
    );
  } else {
    final dims = plan.dimensions.entries
        .map((e) => '${e.key}=${e.value}')
        .join(', ');
    c.io.out(
      '${plan.profile}${dims.isEmpty ? '' : ' ($dims)'}: '
      '${plan.variables.length} variables\n',
    );
    if (plan.description.isNotEmpty) c.io.out('  ${plan.description}\n');
    for (final v in plan.variables) {
      final overlay = v.bound.isEmpty
          ? ''
          : ', overlay ${v.bound.entries.map((e) => '${e.key}:${e.value}').join(',')}';
      final from = v.profile == plan.profile ? '' : ', from ${v.profile}';
      c.io.out(
        '  ${v.name}  ${v.delivery.wireName}  ${v.reference}$overlay$from\n',
      );
    }
  }
  if (pipes.isNotEmpty) {
    c.io.err.writeln(
      'tsm: ${pipes.join(', ')}: delivered by pipe, which Windows does not '
      'have',
    );
    return TsmExit.usage;
  }
  return TsmExit.ok;
}

Future<void> _endPipes(List<TsmServedPipe> pipes) async {
  for (final p in pipes) {
    await p.end();
  }
}

/// A value `tsm run --pipe` serves once through a named pipe.
final class TsmServedPipe {
  TsmServedPipe._(this.path, this._bytes);

  /// The pipe's path, the variable's value.
  final String path;

  Uint8List? _bytes;
  late final Future<void> _served;

  /// Whether a reader took the value.
  bool get read => _read;
  bool _read = false;

  Future<void> _serve() async {
    RandomAccessFile? out;
    try {
      // Blocks (on an I/O thread) until a reader opens the pipe.
      out = await File(path).open(mode: FileMode.writeOnly);
      // Removed at once: nobody opens it a second time.
      _unlink();
      final bytes = _bytes;
      if (bytes != null) await out.writeFrom(bytes);
      _read = true;
    } on FileSystemException {
      // The reader went away, or [end] took the pipe first.
    } finally {
      await out?.close();
      _wipe();
    }
  }

  /// Ends the pipe when the command did not read it: opens it for reading
  /// so the waiting write completes into nothing, then removes it.
  Future<void> end() async {
    _bytes?.fillRange(0, _bytes!.length, 0);
    _bytes = null;
    if (FileSystemEntity.typeSync(path, followLinks: false) ==
        FileSystemEntityType.pipe) {
      try {
        final r = await File(path).open();
        await r.close();
      } on FileSystemException {
        // Removed meanwhile.
      }
    }
    await _served.timeout(const Duration(seconds: 5), onTimeout: () {});
    _unlink();
  }

  void _unlink() {
    try {
      File(path).deleteSync();
    } on FileSystemException {
      // Gone already.
    }
  }

  void _wipe() {
    final bytes = _bytes;
    if (bytes != null) bytes.fillRange(0, bytes.length, 0);
    _bytes = null;
  }
}

/// Makes the named pipe `<dir>/<variable>/<name>` (mode 600; Linux and
/// macOS) and serves [bytes] through it once: to the first reader, after
/// which the pipe is removed. [bytes] are copied; the copy is overwritten
/// once written or when the pipe ends unread ([TsmServedPipe.end]).
TsmServedPipe tsmServePipe(
  Directory dir,
  String variable,
  String name,
  List<int> bytes,
) {
  final sub = Directory('${dir.path}${Platform.pathSeparator}$variable')
    ..createSync();
  final base = name.split(RegExp(r'[/\\]')).last;
  final path =
      '${sub.path}${Platform.pathSeparator}${base.isEmpty ? 'value' : base}';
  final made = Process.runSync('mkfifo', ['-m', '600', path]);
  if (made.exitCode != 0) {
    throw TsmFailure.usage('the pipe for $variable cannot be made');
  }
  final pipe = TsmServedPipe._(path, Uint8List.fromList(bytes));
  pipe._served = pipe._serve();
  return pipe;
}

/// The prefix of `tsm run --file`'s private directories.
const String tsmRunDirectoryPrefix = 'tsm-run-';

/// The file in a private directory naming the tsm process it belongs to.
const String tsmRunOwnerFile = '.owner';

/// Where `tsm run --file` puts its private directories: on Linux
/// `/dev/shm` (memory: the key never reaches a disk), else the system's
/// temporary folder (the user's own on macOS and Windows).
Directory tsmRunTemporaryRoot() {
  if (Platform.isLinux) {
    final shm = Directory('/dev/shm');
    if (shm.existsSync()) return shm;
  }
  return Directory.systemTemp;
}

/// A new temporary directory only this user may enter (mode 700 on Unix;
/// the user's own temporary folder on Windows), naming this process in its
/// [tsmRunOwnerFile] so a later `tsm run` removes it if this one is killed
/// before it can ([tsmSweepRunDirectories]).
Directory _privateDirectory() {
  tsmSweepRunDirectories();
  final dir = tsmRunTemporaryRoot().createTempSync(tsmRunDirectoryPrefix);
  if (!Platform.isWindows) {
    final r = Process.runSync('chmod', ['700', dir.path]);
    if (r.exitCode != 0) {
      dir.deleteSync(recursive: true);
      throw TsmFailure.usage('the temporary directory cannot be made private');
    }
  }
  File(
    '${dir.path}${Platform.pathSeparator}$tsmRunOwnerFile',
  ).writeAsStringSync('$pid', flush: true);
  return dir;
}

/// Removes (overwritten, then deleted) the private directories of `tsm run`
/// processes that are gone: killed with SIGKILL, or the machine stopped,
/// before they could remove their own. A directory whose owner still runs
/// is left; one without an owner (or another user's) is left too.
/// Answers the directories removed.
List<String> tsmSweepRunDirectories({
  Directory? root,
  bool Function(int pid)? isRunning,
}) {
  final alive = isRunning ?? _isRunning;
  final removed = <String>[];
  final List<FileSystemEntity> entries;
  try {
    entries = (root ?? tsmRunTemporaryRoot()).listSync();
  } on FileSystemException {
    return removed;
  }
  for (final dir in entries.whereType<Directory>()) {
    final name = dir.path.split(RegExp(r'[/\\]')).last;
    if (!name.startsWith(tsmRunDirectoryPrefix)) continue;
    final owner = File('${dir.path}${Platform.pathSeparator}$tsmRunOwnerFile');
    final int? ownerPid;
    try {
      ownerPid = int.tryParse(owner.readAsStringSync().trim());
    } on FileSystemException {
      continue;
    }
    if (ownerPid == null || ownerPid == pid || alive(ownerPid)) continue;
    try {
      _removePrivate(dir);
      removed.add(dir.path);
    } on FileSystemException {
      // Another user's, or gone meanwhile.
    }
  }
  return removed;
}

/// Whether a process [processId] runs (Unix: `kill -0`; Windows:
/// `tasklist`).
bool _isRunning(int processId) {
  if (Platform.isWindows) {
    final r = Process.runSync('tasklist', ['/FI', 'PID eq $processId', '/NH']);
    return '${r.stdout}'.contains(' $processId ');
  }
  return Process.runSync('kill', ['-0', '$processId']).exitCode == 0;
}

/// Writes [file] as `<dir>/<variable>/<its name>` (mode 600 on Unix) and
/// answers the path.
String _writePrivate(
  Directory dir,
  String variable,
  String name,
  List<int> bytes,
) {
  final sub = Directory('${dir.path}${Platform.pathSeparator}$variable')
    ..createSync();
  final base = name.split(RegExp(r'[/\\]')).last;
  final path =
      '${sub.path}${Platform.pathSeparator}${base.isEmpty ? 'value' : base}';
  final out = File(path)..createSync();
  if (!Platform.isWindows) Process.runSync('chmod', ['600', path]);
  out.writeAsBytesSync(bytes, flush: true);
  return path;
}

/// Overwrites every file under [dir] with zeros, then deletes it (a named
/// pipe of `--pipe` is deleted without being opened: it holds nothing).
void _removePrivate(Directory? dir) {
  if (dir == null || !dir.existsSync()) return;
  for (final f in dir.listSync(recursive: true).whereType<File>()) {
    if (FileSystemEntity.typeSync(f.path, followLinks: false) !=
        FileSystemEntityType.file) {
      continue;
    }
    try {
      f.writeAsBytesSync(List<int>.filled(f.lengthSync(), 0), flush: true);
    } on FileSystemException {
      // Deleted below all the same.
    }
  }
  dir.deleteSync(recursive: true);
}

/// `tsm ref parse <ref>` (the parse result as JSON) and `tsm ref format
/// (--key K | --store S --path SEG… | --store S --uuid ~HEX) [--field F]
/// [--qualifier name:value]…` (the canonical reference).
Future<int> tsmRef(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'parse or format');
  switch (action) {
    case 'parse':
      final text = _inRealm(c, a.positionalAt(1, 'the reference'));
      try {
        final r = TomSecretReference.parse(text);
        c.io.outln(
          const JsonEncoder.withIndent('  ').convert({
            'canonical': r.canonical,
            'target': switch (r.target) {
              TomSecretKeyTarget(:final key) => {'kind': 'key', 'key': key},
              TomSecretPathTarget(:final store, :final segments) => {
                'kind': 'path',
                'store': store,
                'segments': segments,
              },
              TomSecretUuidTarget(:final store, :final uuid) => {
                'kind': 'uuid',
                'store': store,
                'uuid': uuid,
              },
            },
            'field': r.field,
            'fieldGiven': r.fieldGiven,
            'realm': r.realm,
            'realmGiven': r.realmGiven,
            'qualifiers': [
              for (final q in r.qualifiers)
                {'dimension': q.dimension, 'value': q.value},
            ],
          }),
        );
        return TsmExit.ok;
      } on TomSecretsClientException catch (e) {
        return c.clientError(e);
      }
    case 'format':
      final key = a.option('key');
      final store = a.option('store');
      final uuid = a.option('uuid');
      final path = a.all('path');
      final TomSecretTarget target;
      if (key != null && store == null && uuid == null && path.isEmpty) {
        target = TomSecretKeyTarget(key);
      } else if (store != null && uuid != null && key == null && path.isEmpty) {
        target = TomSecretUuidTarget(store, uuid);
      } else if (store != null &&
          path.isNotEmpty &&
          key == null &&
          uuid == null) {
        target = TomSecretPathTarget(store, path);
      } else {
        throw TsmFailure.usage(
          'name --key, or --store with --path segments or --uuid',
        );
      }
      final field = a.option('field');
      // The realm --realm or TSM_REALM names (checked there).
      tsmInRealm('x', c.realm);
      final reference = TomSecretReference(
        realm: c.realm,
        target: target,
        field: field ?? tomSecretsDefaultField,
        fieldGiven: field != null,
        qualifiers: [
          for (final q in a.all('qualifier'))
            () {
              final i = q.indexOf(':');
              if (i <= 0) {
                throw TsmFailure.usage('--qualifier takes name:value');
              }
              return TomSecretBinding(q.substring(0, i), q.substring(i + 1));
            }(),
        ],
      );
      try {
        final canonical = reference.canonical;
        // What is printed reads back as the same reference.
        TomSecretReference.parse(canonical);
        c.io.outln(canonical);
        return TsmExit.ok;
      } on TomSecretsClientException catch (e) {
        return c.clientError(e);
      }
    default:
      throw TsmFailure.usage('ref takes parse or format, not "$action"');
  }
}

// ── Administering ────────────────────────────────────────────────────────

/// Runs [body] on an admin connection; an admin error is told and its exit
/// code answered.
Future<int> _withAdmin(
  TsmContext c,
  Future<int> Function(TomSecretsAdminClient admin) body,
) async {
  TomSecretsAdminClient? admin;
  try {
    admin = await c.admin();
    return await body(admin);
  } on TomSecretsAdminException catch (e) {
    return c.adminError(e);
  } finally {
    await admin?.close();
  }
}

void _json(TsmContext c, Object? value) =>
    c.io.outln(const JsonEncoder.withIndent('  ').convert(value));

/// The service executable: `--service`, else `TSM_SERVICE`, else the
/// system install's (`tsm install --system`), else `tom_secrets_service`
/// beside tsm; null (told) when it is not there.
Future<String?> _serviceExecutable(TsmContext c, TsmArgs a) async {
  final exe = Platform.isWindows ? '.exe' : '';
  // A service named on the command line is the one expected to answer.
  c.namedService = a.option('service');
  final service =
      c.namedService ??
      c.io.environment['TSM_SERVICE'] ??
      c.io.systemInstall()?.serviceExecutable ??
      c.io.userInstall()?.serviceExecutable ??
      _beside(c, 'tom_secrets_service$exe');
  if (service == null) {
    c.io.err.writeln(
      'tsm: no service executable: $tsmFromSource; give '
      '--service or TSM_SERVICE',
    );
    return null;
  }
  if (!await File(service).exists()) {
    c.io.err.writeln('tsm: no service executable at $service');
    return null;
  }
  return service;
}

/// **[D]** Runs the service executable [service]'s helper mode [request]
/// (one JSON line in, one out) and answers its line; null when it answered
/// none.
Future<Map<String, Object?>?> tsmServiceHelper(
  TsmContext c,
  String service,
  Map<String, Object?> request,
) async {
  final process = await Process.start(
    service,
    const [],
    environment: c.io.environment,
  );
  final stderrDone = process.stderr.drain<void>();
  process.stdin.writeln(jsonEncode(request));
  await process.stdin.close();
  final lines = await process.stdout
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .toList();
  await process.exitCode;
  await stderrDone;
  if (lines.isEmpty) return null;
  final answer = jsonDecode(lines.first);
  return answer is Map ? answer.cast<String, Object?>() : null;
}

/// `tsm start [--unlock] [--bootstrap FILE] [--service EXE] [--key-file
/// F]`: starts the service (its admin key kept in the keychain) and with
/// `--unlock` unlocks it.
Future<int> tsmStart(TsmContext c, TsmArgs a) async {
  // Windows system install: the service control manager starts it.
  if (_windowsSystemEntry(c) case final entry?) {
    final started = await _report(
      c,
      await tomSecretsStartSystemService(entry, c.runtime),
    );
    if (started != TsmExit.ok || !a.flag('unlock')) return started;
    return tsmUnlock(c, a);
  }
  final env = c.io.environment;
  // Sealed state (protocol.md 6.31): a replaced instance with an empty data
  // directory takes its predecessor's state first, and is the same device.
  final stateFrom = a.option('state-from') ?? env['TSM_STATE_FROM'];
  if (a.option('bootstrap') == null &&
      stateFrom != null &&
      stateFrom.isNotEmpty &&
      !File(tomSecretsBootstrapPath(environment: env)).existsSync()) {
    final service = await _serviceExecutable(c, a);
    if (service == null) return TsmExit.of('not_found');
    final restored = await tsmRestoreState(
      c,
      service,
      from: stateFrom,
      endpoint: a.option('kms-endpoint') ?? env['TSM_STATE_KMS_ENDPOINT'],
    );
    if (restored != TsmExit.ok) return restored;
  }
  // E3 (protocol.md 6.27): a machine not set up yet with an enrollment
  // token in its deployment asks to join its group first.
  if (a.option('bootstrap') == null) {
    final enrolled = await tsmEnrollAtStart(c, a);
    if (enrolled != null && enrolled != TsmExit.ok) return enrolled;
  }
  final bootstrap =
      a.option('bootstrap') ?? tomSecretsBootstrapPath(environment: env);
  if (!await File(bootstrap).exists()) {
    c.io.err.writeln('tsm: no bootstrap file at $bootstrap');
    return TsmExit.of('not_found');
  }
  final service = await _serviceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final started = await _start(c, service, bootstrap);
  if (started != TsmExit.ok || !a.flag('unlock')) return started;
  return tsmUnlock(c, a);
}

Future<int> _start(TsmContext c, String service, String bootstrap) async =>
    _report(
      c,
      await tomSecretsStartService(
        executable: service,
        bootstrap: bootstrap,
        environment: c.io.environment,
      ),
    );

/// The Windows system install's entry of this user, or null (not Windows,
/// no trusted record, or no service for this user).
TomSecretsSystemUser? _windowsSystemEntry(TsmContext c) {
  if (!Platform.isWindows) return null;
  final install = c.io.systemInstall();
  if (install == null || !install.windows) return null;
  return install.userFor(tomSecretsOwnUser());
}

Future<int> _report(TsmContext c, TomSecretsStartResult result) async {
  switch (result) {
    case TomSecretsStarted(:final adminKey, :final identity):
      final start = (await c.runtime.readInfo())?['start'];
      if (start is int) await c.keepAdminKey(start, adminKey);
      c.io.outln('started');
      // First contact: the process tsm started said its identity key on
      // its standard output; from now on every connection checks it.
      if (identity != null) {
        c.io.outln('identity ${await c.pinStarted(identity)}');
      }
    case TomSecretsAlreadyStarted():
      c.io.outln('already running');
    case TomSecretsStartedBySystem(:final service):
      // Nobody holds its admin key: the first admin command claims it with
      // the master password, and its identity is compared by its words
      // (tsm trust).
      c.io.outln('started (the Windows service $service)');
    case TomSecretsStartFailed(code: 'state_version', :final message):
      // A state a newer service wrote (protocol.md 6.31): the message says
      // how to go back (tsm state rollback).
      c.io.err.writeln('tsm: the service did not start: $message');
      return TsmExit.of('unsupported');
    case TomSecretsStartFailed(:final code, :final message):
      c.io.err.writeln('tsm: the service did not start: $code $message');
      return TsmExit.of('internal');
  }
  return TsmExit.ok;
}

/// `host:port` as the giving machine's Pairing screen shows it (an IPv6
/// address in brackets), or null.
(String, int)? tsmPairingAddress(String text) {
  final t = text.trim();
  final at = t.lastIndexOf(':');
  final port = at < 0 ? null : int.tryParse(t.substring(at + 1));
  if (at <= 0 || port == null || port < 1 || port > 65535) return null;
  var host = t.substring(0, at);
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
  }
  if (host.isEmpty || host.contains(RegExp(r'[\s/]'))) return null;
  return (host, port);
}

/// `tsm pair [<host:port>] <code> [--relay tsm:URL [--token-env VAR] |
/// --relay github:OWNER/REPO --token-env VAR [--relay-api URL]] [--device
/// NAME] [--device-key MODE] [--link
/// ADDRESS:PORT] [--service EXE]`: sets this machine up by pairing
/// (part-sharing, BP-13). The service executable receives the pairing in
/// its pairing mode (tsm links no core); tsm shows what the other machine
/// gave, asks for the master password, then starts the service and unlocks
/// it. `--link` is where this machine's approval link listens (the device
/// setting `approvalLink`): the other machine is told it, so its service
/// opens the link and its app answers this machine's prompts. `--relay`
/// (part-relay) pairs through that relay when the other machine's pairing
/// waits there too — after the address when one is given, else alone: a
/// GitHub repository (`github:<owner>/<repo>`) with this machine's own token
/// for it, read from the environment variable `--token-env` names (never a
/// command-line argument; `--relay-api` is the GitHub API's URL, GitHub
/// Enterprise Server), a relay server (`tsm:<url>`), which needs no token
/// to pair (`--token-env` then names the relay's instance token, which the
/// service keeps for the approval link through the relay), or a
/// magic-wormhole mailbox server (`wormhole:ws(s)://…`), which takes no
/// token.
Future<int> tsmPair(TsmContext c, TsmArgs a) async {
  final relay = a.option('relay')?.trim();
  final tokenEnv = a.option('token-env')?.trim();
  final relayApi = a.option('relay-api')?.trim();
  String? token;
  final server = relay != null && relay.startsWith('tsm:');
  if (server) {
    final url = Uri.tryParse(relay.substring(4));
    if (url == null ||
        (url.scheme != 'https' && url.scheme != 'http') ||
        url.host.isEmpty) {
      throw TsmFailure.usage(
        'a relay server is tsm:https://<host>[/<path>]: $relay',
      );
    }
    if (relayApi != null) {
      throw TsmFailure.usage('--relay-api goes with a GitHub relay');
    }
    // Optional: the relay's instance token, which the approval link through
    // it needs in token mode (part-relay); the service keeps it.
    if (tokenEnv != null) {
      token = c.io.environment[tokenEnv]?.trim();
      if (token == null || token.isEmpty) {
        throw TsmFailure.usage(
          'the environment variable $tokenEnv holds no token',
        );
      }
    }
  } else if (relay != null && relay.startsWith('wormhole:')) {
    final url = Uri.tryParse(relay.substring('wormhole:'.length));
    if (url == null ||
        (url.scheme != 'wss' && url.scheme != 'ws') ||
        url.host.isEmpty) {
      throw TsmFailure.usage(
        'a magic-wormhole server is wormhole:wss://<host>[:<port>]/<path>: '
        '$relay',
      );
    }
    if (tokenEnv != null || relayApi != null) {
      throw TsmFailure.usage(
        'a magic-wormhole server takes no --token-env or --relay-api',
      );
    }
  } else if (relay != null) {
    if (!RegExp(r'^github:[A-Za-z0-9-]+/[A-Za-z0-9._-]+$').hasMatch(relay)) {
      throw TsmFailure.usage(
        'a relay is a GitHub repository, github:<owner>/<repo>, a relay '
        'server, tsm:<url>, or a magic-wormhole server, wormhole:<url>: '
        '$relay',
      );
    }
    if (tokenEnv == null || tokenEnv.isEmpty) {
      throw TsmFailure.usage(
        '--relay needs --token-env: the environment variable holding this '
        "machine's token for the repository",
      );
    }
    token = c.io.environment[tokenEnv]?.trim();
    if (token == null || token.isEmpty) {
      throw TsmFailure.usage(
        'the environment variable $tokenEnv holds no token',
      );
    }
  } else if (tokenEnv != null || relayApi != null) {
    throw TsmFailure.usage('--token-env and --relay-api go with --relay');
  }
  final alone = relay != null && a.positional.length == 1;
  final shown = alone
      ? null
      : a.positionalAt(0, "the other machine's address (host:port)");
  final code = alone
      ? a.positionalAt(0, 'the code its Pairing screen shows')
      : a.positionalAt(1, 'the code its Pairing screen shows');
  final address = shown == null ? null : tsmPairingAddress(shown);
  if (shown != null && address == null) {
    throw TsmFailure.usage('not an address and port (host:port): $shown');
  }
  final link = a.option('link')?.trim();
  if (link != null) {
    final problem = tomSecretsApprovalLinkProblem(link);
    if (problem != null) throw TsmFailure.usage(problem);
  }
  // [D] Into a further realm of a device set up already (protocol.md 6.15,
  // 9.8): the running service receives it (realm.pair).
  if (a.option('realm') case final realm?) {
    if (a.flag('system') || a.option('group') != null) {
      throw TsmFailure.usage('--realm goes without --system and --group');
    }
    return _pairIntoRealm(c, a, realm.trim(), (
      address: address,
      relay: relay,
      code: code,
      link: link,
      token: token,
      relayApi: relayApi,
    ));
  }
  // Windows system install: the service's own setup, in its data folder.
  final system = a.flag('system') ? _windowsPairTarget(c, a) : null;
  if (system != null) {
    // The administrators may write the data folder while it is set up;
    // afterwards it is the service's account's and SYSTEM's alone again.
    tsmWindowsEnablePrivileges(tsmWindowsOwnerPrivileges);
    tsmWindowsSecure(
      system.entry.dataDirectory,
      tsmWindowsDataSddl(system.entry.serviceSid, administrators: true),
    );
  }
  try {
    return await _pairWith(c, a, system, (
      address: address,
      relay: relay,
      code: code,
      link: link,
      token: token,
      relayApi: relayApi,
    ));
  } finally {
    if (system != null) {
      tsmWindowsSecure(
        system.entry.dataDirectory,
        tsmWindowsDataSddl(system.entry.serviceSid),
        childrenOwner: true,
      );
    }
  }
}

/// What `tsm pair` was asked.
typedef _PairArgs = ({
  (String, int)? address,
  String? relay,
  String code,
  String? link,
  String? token,
  String? relayApi,
});

/// `tsm pair --system` (Windows): the entry of the user whose
/// system-installed service is set up. Throws [TsmFailure] when this is no
/// Windows, not elevated, no install serves the user, or this is not the
/// installed tsm (the service admits only the tsm beside it).
({TomSecretsSystemUser entry, TomSecretsSystemInstall install})
_windowsPairTarget(TsmContext c, TsmArgs a) {
  if (!Platform.isWindows) {
    throw TsmFailure.usage('--system pairs the Windows system install');
  }
  if (!tsmWindowsElevated()) {
    throw TsmFailure(
      TsmExit.of('denied'),
      'run it as an administrator (an elevated prompt)',
    );
  }
  final install = c.io.systemInstall();
  final user = _windowsUser(c, a);
  final entry = install?.userFor(user.sid);
  if (install == null || entry == null) {
    throw TsmFailure(
      TsmExit.of('not_found'),
      'no system install serves ${user.name}: tsm install --system first',
    );
  }
  final bin = '${install.prefix}\\bin';
  if ((c.io.executableDirectory ?? '').toLowerCase() != bin.toLowerCase()) {
    throw TsmFailure(
      TsmExit.of('denied'),
      'run the installed tsm, which the service admits: '
      '"$bin\\tsm.exe" pair --system ...',
    );
  }
  return (entry: entry, install: install);
}

Future<int> _pairWith(
  TsmContext c,
  TsmArgs a,
  ({TomSecretsSystemUser entry, TomSecretsSystemInstall install})? system,
  _PairArgs p,
) async {
  final env = c.io.environment;
  final (:address, :relay, :code, :link, :token, :relayApi) = p;
  final bootstrap =
      system?.entry.bootstrapPath ?? tomSecretsBootstrapPath(environment: env);
  if (await File(bootstrap).exists()) {
    c.io.err.writeln('tsm: this machine is set up already ($bootstrap)');
    return TsmExit.of('denied');
  }
  final service = system != null
      ? system.install.serviceExecutable
      : await _serviceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final device =
      a.option('device') ??
      Platform.localHostname.split('.').first.toLowerCase();
  // A server (protocol.md 6.11): what root on it reads, acknowledged before
  // the pairing; it serves the vaults its approvers give it.
  final adminRisk = a.flag('server')
      ? await tsmAcknowledgeAdminRisk(
          c,
          a,
          TomSecretsAdminRiskWarning(
            host: device,
            vaults: const [],
            protection: tsmExpectedProtection(
              systemInstall: system != null || _linuxSystemInstalled(c),
            ),
          ),
        )
      : null;
  final pairing = await TomSecretsServicePairing.start(
    executable: service,
    environment: env,
    handover: TomSecretsPairingHandover(
      dataDirectory:
          system?.entry.dataDirectory ??
          tomSecretsDataDirectory(environment: env),
      keyStore: system?.entry.keyStorePath,
      address: address?.$1,
      port: address?.$2,
      code: code.trim(),
      device: device,
      deviceKey: a.option('device-key'),
      approvalLink: link,
      relay: relay,
      relayToken: token,
      relayApi: relayApi,
      server: a.flag('server'),
    ),
  );
  final String written;
  Uint8List? identity;
  try {
    c.io.err.writeln(switch ((address, relay)) {
      ((final at?, final via?)) =>
        'tsm: pairing with ${at.$1}:${at.$2}, else through $via, as $device',
      ((final at?, null)) => 'tsm: pairing with ${at.$1}:${at.$2} as $device',
      _ => 'tsm: pairing through $relay as $device',
    });
    final report = await pairing.received();
    c.io.outln('paired with ${report.giver}; it gave:');
    for (final v in report.vaults) {
      c.io.outln('  ${v.name}${v.primary ? ' (primary)' : ''}  ${v.locator}');
    }
    if (report.config) c.io.outln('  the shared configuration');
    for (final t in report.tokens) {
      c.io.outln('  a GitHub token for $t');
    }
    // A server (protocol.md 9.8): its key file, written by the other
    // machine; set up with no master password.
    if (report.hostKeys case final keyFile?) {
      c.io.outln('  its key file $keyFile');
    }
    // E1 (protocol.md 6.27): the other machine added this one to the group
    // asked for, or nothing is set up here.
    if (a.option('group') case final group?) {
      if (!(report.hostKeys ?? '').endsWith('/hosts/groups/$group.tsmx')) {
        c.io.err.writeln(
          'tsm: the other machine did not pair this one into the server '
          'group $group (it named ${report.hostKeys ?? 'no key file'}): '
          'nothing was set up; choose the group on its Pairing screen and '
          'pair again',
        );
        return TsmExit.of('denied');
      }
    }
    String? path = report.hostKeys == null ? null : await pairing.setUpServer();
    for (var tried = 1; path == null; tried++) {
      try {
        path = await pairing.setUp(await c.password());
      } on TomSecretsPairingModeException catch (e) {
        if (e.code != tomSecretsPairingWrongPassword ||
            tried >= tomSecretsPairingPasswordTries ||
            c.passwordFromStdin) {
          rethrow;
        }
        c.io.err.writeln('tsm: wrong master password, try again');
        c.forgetPassword();
      }
    }
    written = path;
    identity = pairing.identity;
  } on TomSecretsPairingModeException catch (e) {
    c.io.err.writeln('tsm: ${e.code}: ${e.message}');
    return switch (e.code) {
      'pairing' || tomSecretsPairingWrongPassword => TsmExit.of('denied'),
      'handover' => TsmExit.usage,
      // No keychain here (a headless machine without --server): refused
      // before the pairing, the code still good.
      'keychain' => TsmExit.of('unsupported'),
      _ => TsmExit.of('internal'),
    };
  } finally {
    await pairing.close();
  }
  c.io.outln('set up ($written)');
  if (link != null) c.io.outln('approval link on $link');
  final int started;
  if (system != null) {
    if (a.option('user') != null) {
      // Another user's service: they compare its words and unlock it.
      if (identity != null) {
        c.io.outln('identity ${tomSecretsIdentityWords(identity)}');
      }
      c.io.outln(
        '${system.entry.name} starts it with tsm start and unlocks it with '
        'tsm unlock, comparing its identity words',
      );
      return TsmExit.ok;
    }
    // Said by the process this tsm started: pinned for this user.
    if (identity != null) {
      c.io.outln('identity ${await c.pinStarted(identity)}');
    }
    started = await _report(
      c,
      await tomSecretsStartSystemService(system.entry, c.runtime),
    );
  } else {
    started = await _start(c, service, written);
  }
  if (started != TsmExit.ok) return started;
  return _withAdmin(c, (admin) async {
    if (!a.flag('server')) {
      await admin.unlock(await c.password());
      await _unlocked(c, admin);
      return TsmExit.ok;
    }
    // Server mode: no password. The other machine writes the key file
    // once the pairing is done; it is fetched again for a while.
    if (adminRisk != null) {
      tomSecretsWriteAdminRisk(
        system?.entry.dataDirectory ??
            tomSecretsDataDirectory(environment: env),
        adminRisk,
      );
    }
    await admin.unlockServer();
    await _unlocked(c, admin);
    Map? keys;
    for (var i = 0; i < tsmServerKeyFileTries; i++) {
      await admin.request('reload');
      keys = (await admin.request('status'))['hostKeys'] as Map?;
      if (keys?['state'] == 'current') break;
      await Future<void>.delayed(tsmServerKeyFilePause);
    }
    if (keys != null) c.io.outln(tsmHostKeysLine(keys));
    if (keys?['state'] != 'current') {
      c.io.outln(
        'the key file is fetched again at every refresh (tsm reload) once '
        'the other machine has written it',
      );
    }
    await _adminRiskStillDue(c, admin: admin);
    return TsmExit.ok;
  });
}

/// The record of [device] in the primary's device records (`pair.list`),
/// or null.
Future<Map<Object?, Object?>?> _deviceRecord(
  TomSecretsAdminClient admin,
  String device,
) async {
  try {
    final devices = (await admin.request('pair.list'))['devices'] as List?;
    for (final d in devices ?? const []) {
      if (d is Map && d['device'] == device) return d;
    }
  } on TomSecretsAdminException {
    // None to read.
  }
  return null;
}

/// The vaults this machine [host] is given as a server (its key file, as
/// an approver of it reads it), or null when they cannot be read here.
Future<List<String>?> _ownServedVaults(
  TomSecretsAdminClient admin,
  String host,
) async {
  try {
    final keys = await admin.request('host.keys.get', {'host': host});
    return [
      for (final v in (keys['vaults'] as List? ?? const []))
        if (v is Map) '${v['name']}',
    ];
  } on TomSecretsAdminException {
    return null;
  }
}

/// Whether this Linux machine has the system install.
bool _linuxSystemInstalled(TsmContext c) =>
    Platform.isLinux && c.io.systemInstall() != null;

/// After a server setup: says when the service in server mode serves more
/// than the acknowledgement named, or at a lower protection level.
Future<void> _adminRiskStillDue(
  TsmContext c, {
  TomSecretsAdminClient? admin,
}) async {
  Future<void> check(TomSecretsAdminClient a) async {
    final risk = (await a.request('status'))['adminRisk'] as Map?;
    if (risk?['needed'] == true) {
      c.io.outln(
        'the admin-breach warning is due again (${risk!['reason']}): it '
        'serves ${(risk['vaults'] as List? ?? const []).join(', ')}; '
        'tsm server acknowledge-risk',
      );
    }
  }

  try {
    if (admin != null) {
      await check(admin);
    } else {
      await _withAdmin(c, (a) async {
        await check(a);
        return TsmExit.ok;
      });
    }
  } on Object {
    // Only a hint: the setup itself is done.
  }
}

/// `tsm pair --realm <name>` (protocol.md 6.15, 9.8): the pairing received
/// by the running service into the further realm [realm] (`realm.pair`):
/// the realm's master password asked (none with --server); a server realm
/// unlocked once the other machine has written its key file.
Future<int> _pairIntoRealm(
  TsmContext c,
  TsmArgs a,
  String realm,
  _PairArgs p,
) async {
  // The command's --realm names the realm to pair into, which does not
  // exist yet: the admin requests name no realm.
  c.adminInRealm = false;
  if (!tsmIsRealmName(realm)) {
    throw TsmFailure.usage(
      'a realm name is a-z, then a-z, 0-9, _ and -: $realm',
    );
  }
  final server = a.flag('server');
  return _withAdmin(c, (admin) async {
    Map<String, Object?>? adminRisk;
    if (server) {
      final status = await admin.request('status');
      adminRisk = await tsmAcknowledgeAdminRisk(
        c,
        a,
        tsmWarningOfStatus(
          status,
          host: '${status['host'] ?? tsmAcknowledgedBy(c).split('@').last}',
          vaults: const [],
        ),
        note: '(the realm $realm: the vaults its approvers give it there)',
      );
    }
    c.io.err.writeln(switch ((p.address, p.relay)) {
      ((final at?, _)) => 'tsm: pairing with ${at.$1}:${at.$2} into $realm',
      _ => 'tsm: pairing through ${p.relay} into $realm',
    });
    final answer = await admin.realmPair(
      p.code.trim(),
      name: realm,
      address: p.address?.$1,
      port: p.address?.$2,
      relay: p.relay,
      relayToken: p.token,
      relayApi: p.relayApi,
      password: server ? null : await c.password(),
      approvalLink: p.link,
      server: server,
    );
    c.io.outln(
      'paired with ${answer['giver']} into the realm ${answer['realm']}',
    );
    for (final v in (answer['vaults'] as List? ?? const [])) {
      c.io.outln('  $v');
    }
    if (answer['serverRealm'] case final Map r) {
      c.io.outln(
        '  on the tsm server ${r['address']} (client ${r['client']}, realm '
        '${r['realm']})',
      );
    }
    if (!server) return TsmExit.ok;
    if (adminRisk != null) {
      final data = tomSecretsDataDirectory(environment: c.io.environment);
      tomSecretsWriteAdminRisk(
        '$data${Platform.pathSeparator}realms${Platform.pathSeparator}'
        '${answer['realm'] ?? realm}',
        adminRisk,
      );
    }
    // Server mode in that realm: the other machine writes the key file once
    // the pairing is done; it is fetched again for a while.
    Map? keys;
    for (var i = 0; i < tsmServerKeyFileTries; i++) {
      try {
        await admin.unlockServer(realm: realm);
        await admin.request('reload', {'realm': realm});
        keys =
            (await admin.request('status', {'realm': realm}))['hostKeys']
                as Map?;
        if (keys?['state'] == 'current') break;
      } on TomSecretsAdminException {
        // Not written yet.
      }
      await Future<void>.delayed(tsmServerKeyFilePause);
    }
    if (keys != null) c.io.outln(tsmHostKeysLine(keys));
    return TsmExit.ok;
  });
}

/// How often `tsm pair --server` fetches the key file after the unlock, and
/// how long it waits between tries (the other machine writes it once the
/// pairing is done).
const int tsmServerKeyFileTries = 15;

/// See [tsmServerKeyFileTries].
const Duration tsmServerKeyFilePause = Duration(seconds: 2);

/// `tsm unlock [--key-file F]`: unlocks with the master password, and
/// shows the service's identity words (what the other devices show for
/// this machine). A service in server mode (protocol.md 6.11) is unlocked
/// without one: it opens its key file with its device key.
Future<int> tsmUnlock(TsmContext c, TsmArgs a) async {
  final keyFile = a.option('key-file');
  if (keyFile != null) await c.readKeyFile(keyFile);
  return _withAdmin(c, (admin) async {
    final status = await admin.request('status');
    if (status['mode'] == 'server') {
      await admin.unlockServer();
      await _unlocked(c, admin);
      final keys = (await admin.request('status'))['hostKeys'];
      if (keys is Map) c.io.outln(tsmHostKeysLine(keys));
      return TsmExit.ok;
    }
    final password = await c.password();
    // The emergency sheet's repository key, piped after the password.
    String? repositoryKey;
    if (a.flag('repository-key-stdin')) {
      repositoryKey = (await c.io.readLine())?.trim();
      if (repositoryKey == null || repositoryKey.isEmpty) {
        throw TsmFailure.usage(
          'no repository key given on standard input '
          '(--repository-key-stdin reads the line after the master password)',
        );
      }
    }
    try {
      await admin.unlock(
        password,
        keyFile: c.keyFile,
        repositoryKey: repositoryKey,
      );
    } on TomSecretsAdminException catch (e) {
      final typed = repositoryKey == null && tsmNeedsRepositoryKey(e)
          ? await _askRepositoryKey(c)
          : null;
      if (typed == null) rethrow;
      // The device lost the key from its keychain: unlocked again with the
      // one typed, which the service keeps for the next unlock (format 1).
      await admin.unlock(password, keyFile: c.keyFile, repositoryKey: typed);
    }
    await _unlocked(c, admin);
    return TsmExit.ok;
  });
}

/// Whether [e] is the service's answer to an unlock that no held key
/// opens: the primary's repository key is missing (protocol.md 6.4).
bool tsmNeedsRepositoryKey(TomSecretsAdminException e) =>
    e.kind == 'denied' &&
    e.details['reason'] == 'needs_key' &&
    e.details['key'] == 'repositoryKey';

/// Asks for the emergency sheet's repository key at the terminal, without
/// echo; null where standard input is no terminal (or nothing was typed):
/// the refusal is then told with what to do.
Future<String?> _askRepositoryKey(TsmContext c) async {
  if (c.passwordFromStdin || !c.io.stdinIsTerminal()) return null;
  c.io.err.writeln(
    'tsm: this device holds no key that opens the primary vault\'s file: '
    'give its repository key (or recovery key) from the emergency sheet',
  );
  final typed = (await c.io.readSecret(
    'Repository key (or recovery key): ',
  ))?.trim();
  return typed == null || typed.isEmpty ? null : typed;
}

/// The `status.hostKeys` of a service in server mode as one line; a key
/// file taken from the offline cache (`state` `offline`) names when the
/// copy was read from the remote and how old it is at [now].
String tsmHostKeysLine(Map keys, {DateTime? now}) {
  final state = keys['state'];
  final version = keys['version'] == null ? '' : '  version ${keys['version']}';
  final fetched = DateTime.tryParse('${keys['fetchedAt']}')?.toUtc();
  final String note;
  if (state == 'offline' && fetched != null) {
    final age = (now ?? DateTime.now()).toUtc().difference(fetched);
    final why = keys['reason'] == 'token_expired'
        ? 'GitHub refuses the token'
        : 'GitHub cannot be reached';
    note =
        '  ($why: the cached copy from ${_utcMinute(fetched)}, '
        '${_ageText(age)} old)';
  } else if (state == 'offline') {
    note = keys['reason'] == 'token_expired'
        ? '  (GitHub refuses the token: the key file taken before)'
        : '  (GitHub cannot be reached: the key file taken before)';
  } else {
    note = switch (keys['reason']) {
      null => '',
      'missing' => '  (no key file yet: a paired desktop writes it)',
      'no_slot' => '  (refused: it holds no slot for this device)',
      'unsigned' => '  (refused: not signed by an approver of this server)',
      'rolled_back' => '  (refused: older than the one taken before)',
      final reason => '  ($reason)',
    };
  }
  return 'keyfile  ${keys['locator']}  ${state ?? 'locked'}$version$note';
}

String _utcMinute(DateTime t) {
  String two(int n) => n.toString().padLeft(2, '0');
  return '${t.year}-${two(t.month)}-${two(t.day)} '
      '${two(t.hour)}:${two(t.minute)} UTC';
}

String _ageText(Duration age) {
  if (age.inDays >= 1) return '${age.inDays} d ${age.inHours % 24} h';
  if (age.inHours >= 1) return '${age.inHours} h ${age.inMinutes % 60} min';
  return '${age.inMinutes} min';
}

/// After an unlock: the service's identity words, and the keys of the
/// other devices' services, which the primary's device records name,
/// pinned.
Future<void> _unlocked(TsmContext c, TomSecretsAdminClient admin) async {
  c.io.outln(admin.realm == null ? 'unlocked' : 'unlocked the realm ${admin.realm}');
  final identity = admin.identity;
  if (identity != null) c.io.outln('identity ${identity.words}');
  try {
    final devices = (await admin.request('pair.list'))['devices'];
    if (devices is List) await tomSecretsPinDevices(c.pins, devices);
  } on TomSecretsAdminException {
    // The pins of the other devices are a convenience; the unlock stands.
  } on FileSystemException catch (e) {
    c.io.err.writeln('tsm: the pin file was not written: ${e.message}');
  }
}

/// `tsm trust [<words | fingerprint | key file>] [--list] [--remove
/// [--host NAME]]`: the pins of the services this user's tsm and app
/// talk to (protocol.md 6.1). With the words (or the SHA-256 fingerprint,
/// or a file holding the public key in base64) the service's machine
/// shows, the service on this machine is pinned when it presents that
/// key; without an argument it shows what the service presents and
/// whether that is pinned.
Future<int> tsmTrust(TsmContext c, TsmArgs a) async {
  final pins = c.pins;
  final host = c.identityTrust.host;
  if (a.flag('list-pins')) {
    for (final p in await pins.all()) {
      c.io.outln(
        '${p.host}  ${p.runtime ?? '(wherever it answers)'}  ${p.words}  '
        '${p.source.wireName}  ${p.at.toUtc().toIso8601String()}',
      );
    }
    return TsmExit.ok;
  }
  if (a.flag('remove')) {
    final named = a.option('host');
    final removed = named == null
        ? await pins.remove(host, c.runtime.directory)
        : await pins.remove(named, null);
    c.io.outln('removed $removed');
    return removed == 0 ? TsmExit.of('not_found') : TsmExit.ok;
  }
  if (a.option('host') != null) {
    throw TsmFailure.usage('--host goes with --remove');
  }
  final TomSecretsServiceIdentity presented;
  try {
    presented = await TomSecretsAdminClient.presentedIdentity(
      c.runtime,
      trust: c.serviceTrust,
    );
  } on TomSecretsAdminException catch (e) {
    return c.adminError(e);
  }
  final pinned = await tomSecretsPinsFor(pins, host, c.runtime.directory);
  final isPinned = pinned.any(
    (p) => tomSecretsIdentityNamedBy(
      tomSecretsIdentityFingerprint(p.key),
      presented.publicKey,
    ),
  );
  if (a.positional.isEmpty) {
    c.io.outln('identity ${presented.words}');
    c.io.outln(
      'fingerprint ${tomSecretsIdentityFingerprint(presented.publicKey)}',
    );
    c.io.outln(
      isPinned
          ? 'pinned'
          : pinned.isEmpty
          ? 'not pinned'
          : 'not pinned: another key is (${pinned.first.words})',
    );
    return TsmExit.ok;
  }
  // The words may come as one argument or as eight.
  var given = a.positional.join(' ').trim();
  final file = File(given);
  if (a.positional.length == 1 && await file.exists()) {
    try {
      given = tomSecretsIdentityFingerprint(
        base64.decode((await file.readAsString()).trim()),
      );
    } on FormatException {
      throw TsmFailure.usage('the file $given holds no public key in base64');
    }
  }
  if (!tomSecretsIdentityNamedBy(given, presented.publicKey)) {
    c.io.err.writeln(
      'tsm: the service on this machine presents another identity: '
      '${presented.words}; nothing was pinned',
    );
    return TsmExit.of(tomSecretsServiceKeyChanged);
  }
  await pins.pin(
    host,
    c.runtime.directory,
    presented.publicKey,
    TomSecretsPinSource.trust,
  );
  c.io.outln('trusted ${presented.words}');
  return TsmExit.ok;
}

/// `tsm lock`.
Future<int> tsmLock(TsmContext c, TsmArgs a) => _withAdmin(c, (admin) async {
  await admin.request('lock');
  c.io.outln('locked');
  return TsmExit.ok;
});

/// How long `tsm stop` waits for the service to be gone.
const Duration tsmStopWait = Duration(seconds: 10);

/// `tsm stop`: locks and stops the service, waits until it is gone (its
/// `service.json` removed, at most [tsmStopWait]), and removes its admin key
/// from the keychain.
Future<int> tsmStop(TsmContext c, TsmArgs a) async {
  final start = (await c.runtime.readInfo())?['start'];
  final code = await _withAdmin(c, (admin) async {
    await admin.request('shutdown');
    // Why: the service answers before it stops; a command run right after
    // (a script's `tsm status`) would still find it.
    final until = DateTime.now().add(tsmStopWait);
    while ((await c.runtime.readInfo()) != null &&
        DateTime.now().isBefore(until)) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    c.io.outln('stopped');
    return TsmExit.ok;
  });
  if (code == TsmExit.ok && start is int) await c.forgetAdminKey(start);
  return code;
}

/// `tsm reload`: fetches every store now.
Future<int> tsmReload(TsmContext c, TsmArgs a) => _withAdmin(c, (admin) async {
  await admin.request('reload');
  c.io.outln('reloaded');
  return TsmExit.ok;
});

String _age(Duration d) {
  if (d.inMinutes < 1) return 'just now';
  if (d.inHours < 1) return '${d.inMinutes} min ago';
  if (d.inDays < 1) return '${d.inHours} h ago';
  return '${d.inDays} days ago';
}

/// The age after which an offline copy is shown as a warning (part-stores,
/// `TomSecretsCachedVault.isStaleAt`).
const Duration tsmStaleAfter = Duration(days: 7);

/// What `tsm status` says of the `rolled_back` store [store] with
/// [rollback] (`{known, found}`, protocol.md 6.8).
String _rolledBackNote(Object? store, Object? rollback) {
  final versions = switch (rollback) {
    {'known': final int known, 'found': final int found} =>
      ' (version $found, this machine knew $known)',
    _ => '',
  };
  return 'an older file was put back$versions: '
      'tsm resolve $store --keep | --take-remote';
}

/// What `tsm status` says of [store], whose branch was rewritten without a
/// compaction (protocol.md 6.4).
String _rewrittenNote(Object? store) =>
    'its branch was rewritten: tsm resolve $store --keep | --take-remote';

/// Why a service whose `status` is [report] does not serve yet, or null
/// when it does: the service's own `notReady` (protocol.md 6.31, 6.32:
/// draining, locked, the key file not current, no route for a waiting
/// request), which `/ready` answers by too; from a service that does not
/// report it, locked, or in server mode (6.11) its key file not current (a
/// machine still enrolling, or one its key file refuses).
String? tsmNotReady(Map<String, Object?> report) {
  if (report['notReady'] case final String why) {
    return switch (why) {
      'locked' => 'locked',
      'draining' => 'it is stopping',
      'no_route' => 'it has no route for a waiting request',
      _ when why.startsWith('key_file:') =>
        'its key file is ${why.substring('key_file:'.length)}'
            '${_keyFileReason(report)}',
      _ => why,
    };
  }
  if (report['locked'] != false) return 'locked';
  if (report['mode'] != 'server') return null;
  final keys = report['hostKeys'];
  final state = keys is Map ? keys['state'] : null;
  if (state == 'current') return null;
  final reason = keys is Map ? keys['reason'] : null;
  return 'its key file is ${state ?? 'not read'}'
      '${reason == null ? '' : ' ($reason)'}';
}

String _keyFileReason(Map<String, Object?> report) {
  final keys = report['hostKeys'];
  final reason = keys is Map ? keys['reason'] : null;
  return reason == null ? '' : ' ($reason)';
}

/// `tsm status [--json]`: the service, each store with its state, source
/// and the age of its copy (and why it is on its copy), and the keys due a
/// reminder. On a Nitro enclave's parent instance (no service of its own):
/// the enclave's status as the parent relays it.
Future<int> tsmStatus(TsmContext c, TsmArgs a) async {
  if ((await c.runtime.readInfo()) == null) {
    if (await tomSecretsReadEnclaveStatus(c.runtime) case final relayed?) {
      return tsmPrintEnclaveStatus(c, a, relayed);
    }
    final inApp = await c.runtime.inAppRunning();
    // A service running where this tsm does not look (protocol.md 3.1).
    final elsewhere = inApp
        ? null
        : tsmServiceElsewhere(c.io.environment, c.runtime.directory);
    if (a.flag('json')) {
      _json(c, {
        'running': false,
        if (inApp) 'inApp': true,
        if (elsewhere != null)
          'elsewhere': {'pid': elsewhere.pid, 'directory': elsewhere.directory},
      });
    } else {
      c.io.outln(
        inApp
            ? 'runs inside the manager app (no endpoint: programs need '
                  'tsm install)'
            : elsewhere != null
            ? 'not running here: ${await c.notRunningMessage()}'
            : 'not running',
      );
    }
    return TsmExit.of('not_running');
  }
  return _withAdmin(c, (admin) async {
    final report = await admin.request('status');
    if (a.flag('ready')) {
      final why = tsmNotReady(report);
      if (why == null) {
        c.io.outln('ready');
        return TsmExit.ok;
      }
      c.io.err.writeln('tsm: not ready: $why');
      return TsmExit.of('locked');
    }
    if (a.flag('device-key')) {
      final key = report['slotKey'];
      if (key is! String) {
        c.io.err.writeln(
          'tsm: no device key yet: the service makes it at its first unlock',
        );
        return TsmExit.of('not_found');
      }
      c.io.outln(key);
      return TsmExit.ok;
    }
    if (a.flag('json')) {
      _json(c, {
        for (final e in report.entries)
          if (e.key != 'id') e.key: e.value,
      });
      return TsmExit.ok;
    }
    final now = c.io.clock().toUtc();
    final service = (report['service'] as Map?) ?? const {};
    c.io.outln(
      'service  running, ${report['locked'] == true ? 'locked' : 'unlocked'}, '
      'lock mode ${report['lockMode']}, version ${service['version']}'
      '${report['mode'] == 'server' ? ', server mode' : ''}',
    );
    // [D] The realm reported (--realm), and from the default realm every
    // realm of the device with its lock state (protocol.md 6.15).
    final realms = (report['realms'] as List? ?? const []).cast<Map>();
    if (c.realm != null || realms.length > 1) {
      c.io.outln('realm    ${report['realm']}');
    }
    if (realms.length > 1) {
      for (final r in realms) {
        c.io.outln('realms   ${tsmRealmLine(r)}');
      }
    }
    // Its state versions, and a migration not yet confirmed by a good start
    // (protocol.md 6.31): what an older service still reads, how to go back.
    if (report['state'] case final Map state) {
      final line = tsmStateLine(state);
      if (line != null) c.io.outln(line);
    }
    // Server mode (protocol.md 6.11): its key file in place of a primary.
    if (report['hostKeys'] case final Map keys) {
      c.io.outln(tsmHostKeysLine(keys));
    }
    // Where its control files are, its routes and its own token's reach,
    // never the token (protocol.md 6.14).
    if (report['control'] case final Map control) {
      c.io.outln(
        'control  ${control['location']}'
        '${control['layout'] == null ? '' : ' (${control['layout']})'}'
        '${control['readOnly'] == true ? ', read-only' : ''}'
        ', routes ${(control['routes'] as List? ?? const []).join(', ')}',
      );
      if (control['token'] case final Map token) {
        c.io.outln(
          'token    ${(token['repositories'] as List? ?? const []).join(', ')}'
          '${token['readOnly'] == true ? ', read-only' : ', can write'}'
          '${token['expires'] == null ? '' : ', until ${'${token['expires']}'.substring(0, 10)}'}',
        );
      }
      for (final w in (control['warnings'] as List? ?? const [])) {
        c.io.outln('warning  $w (tsm doctor says what to do)');
      }
    }
    // The security profile (protocol.md 6.12), and the local settings it
    // ignores because they would loosen it.
    if (report['securityProfile'] case final Map p) {
      c.io.outln(
        'profile  ${p['profile']}'
        '${p['approver'] == null ? '' : ' (set by ${p['approver']})'}'
        '${p['refused'] == null ? '' : ', its key file names ${p['refused']}, '
                  'which this profile may not serve: nothing is served'}',
      );
      if (p['ignored'] case final List ignored when ignored.isNotEmpty) {
        c.io.outln(
          'warning  ignored, looser than the profile allows: '
          '${ignored.join(', ')}',
        );
      }
    }
    // Server mode (security.md, Process hardening): what the process
    // lacks, warnings only (a production server without core dumps off and
    // attaching denied refuses to unlock).
    for (final w
        in (report['hardeningWarnings'] as List? ?? const []).cast<Map>()) {
      c.io.outln('warning  ${w['kind']}: ${w['message']}');
    }
    // The words the other devices show for this machine's service.
    final identity = report['identity'];
    if (identity is Map) c.io.outln('identity ${identity['words']}');
    // How the identity key is protected, and a server's admin-breach
    // warning still to acknowledge (protocol.md 6.11).
    for (final line in tsmAdminRiskLines(report)) {
      c.io.outln(line);
    }
    // [C] Its key for its slot in the vaults with per-device keys, by its
    // id; whole with --device-key (another device's Pairing screen).
    if (report['slotKeyId'] case final String id) {
      c.io.outln('device   key $id  (tsm status --device-key prints it whole)');
    }
    // The ssh-agent's endpoint [B]: what SSH_AUTH_SOCK or IdentityAgent
    // names (protocol.md 7.6).
    final agent = report['agent'];
    if (agent is Map) {
      c.io.outln(
        'agent    ${agent['socket'] ?? agent['pipe']}  '
        '(SSH_AUTH_SOCK or IdentityAgent for ssh)',
      );
    }
    // Remote admin (protocol.md 6.9): where the manager apps paired with
    // this service reach it.
    final remote = report['remoteAdmin'];
    if (remote is Map) {
      final address = remote['address'];
      c.io.outln(
        address == null
            ? 'remote   off  (tsm remote enable --listen <address:port>)'
            : 'remote   $address  ${remote['devices']} device(s) paired',
      );
    }
    for (final s in (report['stores'] as List? ?? const []).cast<Map>()) {
      final fetched = s['fetchedAt'] == null
          ? null
          : DateTime.tryParse(s['fetchedAt'] as String);
      final age = fetched == null ? null : now.difference(fetched);
      final notes = [
        if (s['state'] == 'offline') 'GitHub not reachable',
        if (s['state'] == 'token_expired') 'token expired: enter a new one',
        // protocol.md 6.8: the copy held is served, nothing is written.
        if (s['state'] == 'rolled_back')
          _rolledBackNote(s['name'], s['rollback']),
        if (s['rewritten'] != null) _rewrittenNote(s['name']),
        if (s['source'] == 'cache' && age != null && age > tsmStaleAfter)
          'offline copy older than ${tsmStaleAfter.inDays} days',
        // protocol.md 6.20: an adopted repository reached through a server.
        if (s['via'] == 'server') 'through the tsm server',
        if (s['parallelAccess'] == true)
          'parallel access: devices may still write the repository directly',
        // protocol.md 6.17: the vault's mirror on GitHub.
        if (s['mirror'] case final Map m) tsmMirrorNote(m),
      ];
      c.io.outln(
        'store    ${s['name']}  ${s['state']}  ${s['source']}'
        '${s['backend'] == null ? '' : '  on ${s['backend']}'}'
        '${age == null ? '' : '  fetched ${_age(age)}'}'
        '${notes.isEmpty ? '' : '  (${notes.join('; ')})'}',
      );
    }
    // [D] The subscriptions to tsm server realms (protocol.md 6.17): a
    // pushed change is read at once; without one the refresh goes on.
    for (final p in (report['push'] as List? ?? const []).cast<Map>()) {
      c.io.outln(
        'push     ${_serverRealm(p)}  ${p['state']}'
        '${p['admin'] == true ? '  client admin (audit)' : ''}'
        '${p['reason'] == null ? '' : '  (${p['reason']})'}',
      );
    }
    // [D] What the realms' servers raised: a write to an adopted
    // repository the server did not make while it is server-only, this
    // device's revocation, an audit that does not check.
    for (final a in (report['storeAlerts'] as List? ?? const []).cast<Map>()) {
      c.io.outln('alert    ${tsmStoreAlertLine(a)}');
    }
    for (final k in (report['expiring'] as List? ?? const []).cast<Map>()) {
      c.io.outln('expiring ${_keyLine(k)}');
    }
    return TsmExit.ok;
  });
}

/// A tsm server realm in one line: `<address>/<client>/<realm>`.
String _serverRealm(Map<Object?, Object?> a) =>
    '${a['address']}/${a['client']}/${a['serverRealm']}';

/// A realm's alert in one line (`tsm status`).
String tsmStoreAlertLine(Map<Object?, Object?> a) => switch (a['kind']) {
  'outside_write' =>
    '${_serverRealm(a)}  outside_write: ${a['vault']} was written to the '
        'repository directly, not through the server (${a['seen'] ?? a['at']}); '
        'revoke the GitHub access of the device that did it',
  'revoked' =>
    '${_serverRealm(a)}  revoked: the server no longer lists this device',
  'audit_broken' =>
    '${_serverRealm(a)}  audit_broken: the server\'s audit does not check '
        '(${a['problem']}${a['seq'] == null ? '' : ' at record ${a['seq']}'})',
  _ => '${_serverRealm(a)}  ${a['kind']}',
};

String _keyLine(Map k) {
  final days = k['daysLeft'] as int;
  final when = days < 0
      ? 'expired ${-days} days ago'
      : days == 0
      ? 'expires today'
      : 'in $days days';
  return '${k['key']}  ${k['kind']}${k['vault'] == null ? '' : '  vault ${k['vault']}'}'
      '  ${(k['expiresAt'] as String).substring(0, 10)} ($when)';
}

/// `tsm keys [--json]`: every key with its due date; `*` marks those due a
/// reminder.
Future<int> tsmKeys(TsmContext c, TsmArgs a) => _withAdmin(c, (admin) async {
  final keys = ((await admin.request('keys'))['keys'] as List).cast<Map>();
  if (a.flag('json')) {
    _json(c, keys);
  } else {
    for (final k in keys) {
      c.io.outln('${k['reminding'] == true ? '*' : ' '} ${_keyLine(k)}');
    }
  }
  return TsmExit.ok;
});

/// `tsm alerts [--watch] [--expected ID | --revoke ID] [--all] [--json]`:
/// the alerts on unusual use this device computes from its hosts' shipped
/// audit (protocol.md 7.8), where command-line approvals are on.
Future<int> tsmAlerts(TsmContext c, TsmArgs a) =>
    _withAdmin(c, (admin) => tsmAlertsOn(c, admin, a));

/// `tsm approvals [--json]`: the requests waiting on this host with their
/// approval codes; tsm cannot answer them (DP-19).
Future<int> tsmApprovals(TsmContext c, TsmArgs a) => _withAdmin(c, (
  admin,
) async {
  // Another host's waiting requests, published beside the primary vault
  // (protocol.md 7.5): watched, or one answered.
  final host = a.option('host');
  final answer = a.option('answer');
  if (a.flag('watch') || a.flag('once') || answer != null) {
    if (host == null) throw TsmFailure.usage('name the host with --host');
    return answer != null
        ? tsmAnswerWatched(c, admin, host, answer, a)
        : tsmWatchApprovals(c, admin, host, a);
  }
  final waiting = ((await admin.request('approvals.list'))['approvals'] as List)
      .cast<Map>();
  if (a.flag('json')) {
    _json(c, waiting);
  } else if (waiting.isEmpty) {
    c.io.outln('no request waits');
  } else {
    for (final w in waiting) {
      final identity = (w['identity'] as Map?) ?? const {};
      // An ssh-agent signature [B] names its key and destination.
      final ssh = w['ssh'];
      // [D] A generated entry (protocol.md 5.10) names its kind and why.
      final generate = w['generate'];
      final what = ssh is Map
          ? 'SSH key ${ssh['title'] ?? ssh['key']}'
                '${ssh['host'] == null ? '' : ' for ${ssh['host']}'}'
          : generate is Map
          ? '${generate['replace'] == true ? 'replace' : 'create'} '
                '${generate['ref']} (${generate['kind']}: '
                '${generate['purpose']})'
          : (w['refs'] as List).join(', ');
      c.io.outln(
        '${w['approvalCode'] ?? '(an approver is attached)'}  '
        '$what  '
        '${identity['script'] ?? identity['exe'] ?? ''}',
      );
    }
  }
  return TsmExit.ok;
});

/// `tsm approve <token>`, `tsm approve -` (the token from standard input),
/// and `tsm approve` without a token (the service reloads the primary and
/// takes the approval records for waiting codes).
Future<int> tsmApprove(TsmContext c, TsmArgs a) async {
  var token = a.positional.isEmpty ? null : a.positional.first;
  if (token == '-') token = await c.io.readLine();
  if (token != null) {
    // Typed as shown: upper-cased, without spaces and dashes.
    token = token.toUpperCase().replaceAll(RegExp(r'[\s-]'), '');
    if (!RegExp(r'^[A-Z2-7]{26}$').hasMatch(token)) {
      throw TsmFailure.usage('an approval token is 26 base32 characters');
    }
  }
  return _withAdmin(c, (admin) async {
    if (token == null) {
      await admin.request('reload');
      c.io.outln('reloaded: approvals recorded in the primary are taken');
    } else {
      await admin.request('approval.redeem', {'token': token});
      c.io.outln('approved');
    }
    return TsmExit.ok;
  });
}

/// `tsm approve-code <code> --host H [--decision once|always|never]
/// [--secret ref|store|all]`: on a trusted device where command-line
/// approvals are switched on, prints the token for a code shown on [host].
Future<int> tsmApproveCode(TsmContext c, TsmArgs a) async {
  final code = a.positionalAt(0, 'the approval code');
  final host = a.option('host') ?? (throw TsmFailure.usage('name the --host'));
  final decision = a.option('decision') ?? 'once';
  final secret = a.option('secret') ?? 'ref';
  if (!const ['once', 'always', 'never'].contains(decision)) {
    throw TsmFailure.usage('--decision is once, always or never');
  }
  if (!const ['ref', 'store', 'all'].contains(secret)) {
    throw TsmFailure.usage('--secret is ref, store or all');
  }
  return _withAdmin(c, (admin) async {
    final answer = await admin.request('approval.issue', {
      'host': host,
      'code': code,
      'decision': decision,
      'secret': secret,
    });
    c.io.outln('${answer['token']}');
    return TsmExit.ok;
  });
}

/// `tsm grants` (`list`, the default, with `--host` and `--json`) and
/// `tsm grants revoke HOST GRANT_ID`.
/// The grant filter of [a]'s options (protocol.md 7.3), at [now].
TomSecretsGrantFilter tsmGrantFilter(TsmArgs a, DateTime now) {
  List<String> many(String name) => [
    for (final v in a.all(name))
      for (final part in v.split(','))
        if (part.trim().isNotEmpty) part.trim(),
  ];
  DateTime? when(String name) {
    final text = a.option(name);
    if (text == null) return null;
    final ago = tsmDuration(text);
    if (ago != null) return now.subtract(ago);
    return DateTime.tryParse(text)?.toUtc() ??
        (throw TsmFailure.usage(
          '--$name takes a date or a time ago (180d), not "$text"',
        ));
  }

  final kinds = <TomSecretsGrantKind>{};
  for (final k in many('kind')) {
    kinds.add(
      TomSecretsGrantKind.of(k) ??
          (throw TsmFailure.usage(
            '"$k" is no kind (${TomSecretsGrantKind.values.map((k) => k.id).join(', ')})',
          )),
    );
  }
  final ranges = many('hosts-in');
  for (final r in ranges) {
    if (!tomSecretsIsAddressRange(r)) {
      throw TsmFailure.usage('"$r" is no address range (10.8.0.0/24)');
    }
  }
  final decisions = many('decision');
  for (final d in decisions) {
    if (!const {'allow', 'confirm', 'never'}.contains(d)) {
      throw TsmFailure.usage('"$d" is no decision (allow, confirm, never)');
    }
  }
  final within = a.option('expiring-within');
  final withinTime = within == null ? null : tsmDuration(within);
  if (within != null && withinTime == null) {
    throw TsmFailure.usage(
      '--expiring-within takes a time (30d, 4w), not "$within"',
    );
  }
  if (a.flag('pinned') && a.flag('not-pinned')) {
    throw TsmFailure.usage('--pinned or --not-pinned, not both');
  }
  return TomSecretsGrantFilter(
    hosts: many('host').toSet(),
    hostsIn: ranges,
    labels: many('label').toSet(),
    kinds: kinds,
    program: a.option('program'),
    secret: a.option('secret'),
    store: a.option('store'),
    decisions: decisions.toSet(),
    approver: a.option('approver'),
    createdBefore: when('created-before'),
    unusedSince: when('unused-since'),
    neverUsed: a.flag('never-used'),
    expiringWithin: withinTime,
    pinned: a.flag('pinned')
        ? true
        : a.flag('not-pinned')
        ? false
        : null,
    pinBroken: a.flag('pin-broken'),
    text: a.option('search'),
  );
}

/// A time span as `tsm` takes it: `<n>d` (days), `<n>w` (weeks), `<n>h`
/// (hours); null for anything else.
Duration? tsmDuration(String text) {
  final m = RegExp(r'^(\d{1,5})([dwh])$').firstMatch(text.trim());
  if (m == null) return null;
  final n = int.parse(m.group(1)!);
  return switch (m.group(2)) {
    'w' => Duration(days: 7 * n),
    'h' => Duration(hours: n),
    _ => Duration(days: n),
  };
}

/// One line of a grant, as `tsm grants` prints it.
String _grantLine(TomSecretsGrantInfo g) => [
  g.id,
  g.host,
  g.decision,
  g.kind.id,
  g.subject,
  g.secret,
  g.lastUsed == null
      ? 'never used'
      : 'used ${g.lastUsed!.toIso8601String().substring(0, 10)}',
  if (g.expires != null)
    'ends ${g.expires!.toIso8601String().substring(0, 10)}',
  if (g.unit != null) 'in ${g.unit}',
  if (g.pinHolds == false) 'PIN BROKEN',
].join('  ');

/// `tsm grants prepare (--grant ID | --program PATH) (--hash STATE |
/// --file BUILD [--with-folder]) [--host H]`: the next version of pinned
/// grants approved ahead of the deploy (protocol.md 7.3); `--file` hashes
/// a build as the service pins it.
Future<int> _prepareGrants(TsmContext c, TsmArgs a) async {
  final grant = a.option('grant');
  final program = a.option('program');
  var hash = a.option('hash');
  final file = a.option('file');
  if ((grant == null && program == null) || (hash == null) == (file == null)) {
    throw TsmFailure.usage(
      'grants prepare takes --grant ID or --program PATH, and --hash STATE '
      '(the pinned state, or an image digest) or --file BUILD',
    );
  }
  if (file != null) {
    hash =
        (await c.helperAsk({
              'op': 'release.hash',
              'file': file,
              'withFolder': a.flag('with-folder'),
            }))['hash']!
            as String;
  }
  return _withAdmin(c, (admin) async {
    final answer = await admin.request('grants.prepare', {
      'hash': hash,
      'grantId': ?grant,
      'program': ?program,
      'host': ?a.option('host'),
    });
    final grants = (answer['grants'] as List? ?? const []).cast<String>();
    if (a.flag('json')) {
      _json(c, {'hash': hash, 'grants': grants});
    } else if (grants.isEmpty) {
      c.io.outln('no pinned grant matches');
    } else {
      c.io.outln(
        'the next version $hash is approved for ${grants.join(', ')}: '
        'served at its first request, then its pin',
      );
    }
    return grants.isEmpty ? TsmExit.of('not_found') : TsmExit.ok;
  });
}

/// `tsm grants [list|revoke|confirm|expire|prepare] [filters]`: grant
/// maintenance (protocol.md 7.3), where command-line approvals are on.
Future<int> tsmGrants(TsmContext c, TsmArgs a) async {
  final action = a.positional.isEmpty ? 'list' : a.positional.first;
  if (!const {
    'list',
    'revoke',
    'confirm',
    'expire',
    'prepare',
  }.contains(action)) {
    throw TsmFailure.usage(
      'grants takes list, revoke, confirm, expire or prepare, not "$action"',
    );
  }
  // `grants prepare`: the next version approved ahead (protocol.md 7.3).
  if (action == 'prepare') return _prepareGrants(c, a);
  final now = c.io.clock().toUtc();
  // `grants revoke <host> <grantId>`: one grant by its id.
  if (action == 'revoke' && a.positional.length == 3) {
    return _withAdmin(c, (admin) async {
      await admin.request('grants.revoke', {
        'host': a.positional[1],
        'grantId': a.positional[2],
      });
      c.io.outln('revoked');
      return TsmExit.ok;
    });
  }
  if (a.positional.length > 1) {
    throw TsmFailure.usage(
      'grants $action selects with options (--host, --kind, ...); only '
      'revoke takes <host> <grantId>',
    );
  }
  final filter = tsmGrantFilter(a, now);
  int? days;
  if (action == 'expire') {
    days = int.tryParse(a.option('days') ?? '');
    if (days == null || days < 1 || days > 365) {
      throw TsmFailure.usage('grants expire takes --days 1 to 365');
    }
  }
  return _withAdmin(c, (admin) async {
    final selected = [
      for (final g
          in ((await admin.request('grants.list', {
                    if (!filter.isEmpty) 'filter': filter.toJson(),
                  }))['grants']!
                  as List)
              .cast<Map>())
        TomSecretsGrantInfo(g.cast<String, Object?>()),
    ];
    if (action == 'list') {
      if (a.flag('json')) {
        _json(c, [for (final g in selected) g.json]);
      } else if (selected.isEmpty) {
        c.io.outln('no grant');
      } else {
        for (final g in selected) {
          c.io.outln(_grantLine(g));
        }
        c.io.outln(
          '${selected.length} grant${selected.length == 1 ? '' : 's'}',
        );
      }
      return TsmExit.ok;
    }
    if (selected.isEmpty) {
      c.io.outln('no grant matches');
      return TsmExit.ok;
    }
    final verb = switch (action) {
      'revoke' => 'revoke',
      'confirm' => 'turn into confirm',
      _ => 'end in $days days',
    };
    if (a.flag('dry-run') || (selected.length > 1 && !a.flag('yes'))) {
      if (a.flag('json')) {
        _json(c, [for (final g in selected) g.json]);
      } else {
        for (final g in selected) {
          c.io.outln(_grantLine(g));
        }
        c.io.outln(
          'would $verb ${selected.length} grant'
          '${selected.length == 1 ? '' : 's'}'
          '${a.flag('dry-run') ? '' : ': run it again with --yes'}',
        );
      }
      return TsmExit.ok;
    }
    final ids = [
      for (final g in selected) {'host': g.host, 'grantId': g.id},
    ];
    if (action == 'revoke') {
      final answer = await admin.request('grants.revokeMany', {'grants': ids});
      final revoked = (answer['revoked']! as List).cast<Map>();
      if (a.flag('json')) {
        _json(c, revoked);
      } else {
        final waiting = revoked.where((r) => r['delivered'] != true).length;
        c.io.outln(
          'revoked ${revoked.length} grant${revoked.length == 1 ? '' : 's'}'
          '${waiting == 0 ? '' : '; $waiting ${waiting == 1 ? 'takes' : 'take'} effect at the next refresh of ${waiting == 1 ? 'its host' : 'their hosts'}'}',
        );
      }
      return TsmExit.ok;
    }
    final answer = await admin.request('grants.update', {
      'grants': ids,
      if (action == 'confirm') 'decision': 'confirm',
      if (action == 'expire')
        'expires': now.add(Duration(days: days!)).toIso8601String(),
    });
    final updated = (answer['updated']! as List).cast<Map>();
    final refused = (answer['refused']! as List).cast<Map>();
    if (a.flag('json')) {
      _json(c, {'updated': updated, 'refused': refused});
    } else {
      c.io.outln(
        'changed ${updated.length} grant${updated.length == 1 ? '' : 's'}',
      );
      for (final r in refused) {
        c.io.outln(
          'not changed: ${r['host']} ${r['grantId']} (${switch (r['reason']) {
            'never' => 'a never grant',
            'not_approver' => 'this device does not approve for that host',
            'not_found' => 'gone meanwhile',
            final other => other,
          }})',
        );
      }
    }
    return refused.isEmpty ? TsmExit.ok : TsmExit.of('denied');
  });
}

/// `tsm devices [list]`, `tsm devices label DEVICE [LABEL ...]`, `tsm
/// devices profile DEVICE PROFILE` and `tsm devices compromised DEVICE`:
/// the paired devices with their addresses, labels and security profiles
/// (protocol.md 7.3, 6.12); a device declared compromised (6.13).
Future<int> tsmDevices(TsmContext c, TsmArgs a) async {
  final action = a.positional.isEmpty ? 'list' : a.positional.first;
  switch (action) {
    case 'list':
      return _withAdmin(c, (admin) async {
        final devices = ((await admin.request('pair.list'))['devices']! as List)
            .cast<Map>();
        if (a.flag('json')) {
          _json(c, devices);
        } else if (devices.isEmpty) {
          c.io.outln('no paired device');
        } else {
          for (final d in devices) {
            c.io.outln(
              [
                d['device'],
                if (d['revoked'] != null) 'revoked',
                if (d['compromised'] != null) 'compromised',
                'profile: ${d['profile'] ?? 'production'}',
                'addresses: ${(d['addresses'] as List? ?? const []).join(', ')}',
                'labels: ${(d['labels'] as List? ?? const []).join(', ')}',
              ].join('  '),
            );
          }
        }
        return TsmExit.ok;
      });
    case 'label':
      final device = a.positionalAt(1, 'the device');
      final labels = a.positional.skip(2).toList();
      return _withAdmin(c, (admin) async {
        await admin.request('device.label', {
          'device': device,
          'labels': labels,
        });
        c.io.outln(
          labels.isEmpty ? 'labels removed' : 'labels: ${labels.join(', ')}',
        );
        return TsmExit.ok;
      });
    case 'profile':
      // A device's security profile (protocol.md 6.12): a development
      // profile with the master password typed again.
      final device = a.positionalAt(1, 'the device');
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
      return _withAdmin(c, (admin) async {
        final fields = {'device': device, 'profile': profile};
        if (profile == 'production') {
          await admin.request('device.profile', fields);
        } else {
          await admin.requestSealed(
            'device.profile',
            fields: fields,
            sealed: {'password': utf8.encode(await c.password())},
          );
        }
        c.io.outln('$device: profile $profile');
        return TsmExit.ok;
      });
    case 'compromised':
      // "This device was compromised" (protocol.md 6.13): revoked at once
      // with its grants, links and waiting requests, the report, the
      // rotations; the master password typed again.
      final device = a.positionalAt(1, 'the device');
      final reportFile = a.option('report');
      return _withAdmin(c, (admin) async {
        final answer = await admin.requestSealed(
          'device.compromised',
          fields: {
            'device': device,
            'rotate': !a.flag('no-rotate'),
            'mark': !a.flag('no-mark'),
          },
          sealed: {'password': utf8.encode(await c.password())},
        );
        final markdown = '${answer['markdown'] ?? ''}';
        if (a.flag('json')) {
          _json(c, answer['report']);
        } else {
          c.io.out(markdown);
        }
        if (reportFile != null) {
          await File(reportFile).writeAsString(markdown);
          if (!a.flag('json')) c.io.outln('report written to $reportFile');
        }
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage(
        'devices takes list, label, profile or compromised, not "$action"',
      );
  }
}

/// `tsm allow <host> <subject> <ref> [--never] [--pin P] [--unit U]`: a
/// pre-approval for [host], where command-line approvals are switched on;
/// `--unit` pins it to a systemd unit (protocol.md 7.3).
Future<int> tsmAllow(TsmContext c, TsmArgs a) async {
  final host = a.positionalAt(0, 'the host');
  final subject = a.positionalAt(1, 'the subject');
  final ref = a.positionalAt(2, 'the reference (or all)');
  final expires = tsmExpiresOption(a.option('expires'), c.io.clock());
  return _withAdmin(c, (admin) async {
    await admin.request('grants.add', {
      'grant': {
        'host': host,
        'subject': subject,
        'secret': ref,
        'decision': a.flag('never') ? 'never' : 'allow',
        'pin': ?a.option('pin'),
        'unit': ?a.option('unit'),
        'expires': ?expires?.toIso8601String(),
      },
    });
    c.io.outln('granted');
    return TsmExit.ok;
  });
}

/// An `--expires` value: an ISO 8601 time, or `<n>d` days from [now]; null
/// when [text] is null.
DateTime? tsmExpiresOption(String? text, DateTime now) {
  if (text == null) return null;
  final days = RegExp(r'^(\d+)d$').firstMatch(text.trim());
  if (days != null) {
    return now.toUtc().add(Duration(days: int.parse(days.group(1)!)));
  }
  final at = DateTime.tryParse(text);
  if (at == null) {
    throw TsmFailure.usage('--expires is a time (ISO 8601) or days (7d)');
  }
  return at.toUtc();
}

/// The cloud stores `tsm sync --to` takes (L-D, protocol.md 6.30).
const List<String> tsmCloudSyncDestinations = [
  'aws-secrets-manager',
  'aws-ssm',
  'gcp-secret-manager',
  'azure-key-vault',
];

/// `tsm sync --to kubernetes --namespace NS [--namespace NS ...]
/// [--cluster C]` (K-D, protocol.md 6.29) or `tsm sync --to
/// aws-secrets-manager | aws-ssm | gcp-secret-manager | azure-key-vault
/// --name N [--region R] [--project P] [--vault URL] [--endpoint URL]`
/// (L-D, 6.30), `[--interval S] [--once]`: the sync controller, a group
/// member in server mode. Every [interval] (default 60 s) it asks the
/// service what to write (`sync.plan`; the service's guard: only entries
/// asking for it, a production secret only under the approvers'
/// exception) and writes it through tom_core's provider of that store with
/// its own identity (the pod's service account; the cloud's role, service
/// account or managed identity), labelled, removing what no entry asks for
/// any more ([TsmKubernetesSync], [TsmCloudSync]). A service not serving
/// yet is waited for; a failed pass is printed and tried again (`--once`:
/// one pass, exit 1 on a failure).
Future<int> tsmSync(TsmContext c, TsmArgs a) async {
  final to = a.option('to');
  final env = c.io.environment;
  final interval = int.tryParse(a.option('interval') ?? '60');
  if (interval == null || interval < 5) {
    throw TsmFailure.usage('--interval is a number of seconds, at least 5');
  }
  final once = a.flag('once');
  final Future<TsmSyncPass> Function(
    Future<Map<String, Object?>> Function(Map<String, String> have),
  )
  pass;
  final Map<String, Object?> request;
  if (to == 'kubernetes') {
    final namespaces = a.all('namespace');
    if (namespaces.isEmpty) {
      throw TsmFailure.usage('tsm sync names its namespaces: --namespace NS');
    }
    final cluster = a.option('cluster') ?? env['TSM_KUBERNETES_CLUSTER'];
    if (cluster == null || cluster.isEmpty) {
      throw TsmFailure.usage(
        'tsm sync names its cluster: --cluster C or TSM_KUBERNETES_CLUSTER',
      );
    }
    pass = TsmKubernetesSync(
      provider: TomKubernetesSecretsProvider.inCluster(
        environment: env,
        writer: tsmSyncManagedBy,
      ),
      namespaces: namespaces,
    ).pass;
    request = {'to': to, 'cluster': cluster, 'namespaces': namespaces};
  } else if (tsmCloudSyncDestinations.contains(to)) {
    final name = a.option('name');
    if (name == null ||
        !RegExp(r'^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$').hasMatch(name)) {
      throw TsmFailure.usage(
        'tsm sync --to $to names the store as the exceptions do: --name N '
        '(lower-case letters, digits and -)',
      );
    }
    pass = TsmCloudSync(
      provider: tsmCloudSyncProvider(to!, a, env),
      destination: to,
    ).pass;
    request = {'to': to, 'name': name};
  } else {
    throw TsmFailure.usage(
      'tsm sync --to kubernetes, ${tsmCloudSyncDestinations.join(', ')}',
    );
  }
  return _withAdmin(c, (admin) async {
    while (true) {
      final why = tsmNotReady(await admin.request('status'));
      if (why != null) {
        c.io.outln('sync: waiting: $why');
        if (once) return TsmExit.of('locked');
      } else {
        try {
          final result = await pass(
            (have) => admin.request('sync.plan', {...request, 'have': have}),
          );
          c.io.outln('sync: ${result.summary}');
          for (final w in result.written) {
            c.io.outln('  wrote $w');
          }
          for (final r in result.removed) {
            c.io.outln('  removed $r');
          }
          for (final f in result.failed) {
            c.io.outln('  failed $f');
          }
          for (final r in result.refused) {
            c.io.outln(
              '  refused ${r['reference']} (${r['reason']})'
              '${r['target'] == null ? '' : ' -> ${r['target']}'}',
            );
          }
          if (once) return result.failed.isEmpty ? TsmExit.ok : 1;
        } on Object catch (e) {
          c.io.outln('sync: the pass failed: $e');
          if (once) return 1;
        }
      }
      await Future<void>.delayed(Duration(seconds: interval));
    }
  });
}

/// The writable provider of the cloud store [to] (L-D), writing as
/// [tsmSyncManagedBy], reached with the identity [env] describes: AWS the
/// static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` when set, else the
/// role it runs under, in `--region` (default `AWS_REGION`); Google Cloud
/// the key file `GOOGLE_APPLICATION_CREDENTIALS` when set, else the
/// metadata server's service account, in `--project` (default
/// `GOOGLE_CLOUD_PROJECT`); Azure a service principal (`AZURE_TENANT_ID`,
/// `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`) when all are set, else
/// workload or managed identity, at `--vault` (default
/// `AZURE_KEYVAULT_URL`). `--endpoint` replaces the store's public address
/// (a VPC endpoint, an emulator).
TomWritableSecretsProvider tsmCloudSyncProvider(
  String to,
  TsmArgs a,
  Map<String, String> env,
) {
  String? setting(String option, List<String> variables) {
    final value =
        a.option(option) ??
        variables.map((v) => env[v]).where((v) => v != null).firstOrNull;
    return value == null || value.isEmpty ? null : value;
  }

  final endpointText = a.option('endpoint');
  final endpoint = endpointText == null ? null : Uri.tryParse(endpointText);
  if (endpointText != null && !(endpoint?.hasScheme ?? false)) {
    throw TsmFailure.usage('--endpoint is an http(s) address');
  }
  switch (to) {
    case 'aws-secrets-manager' || 'aws-ssm':
      final region = setting('region', ['AWS_REGION', 'AWS_DEFAULT_REGION']);
      if (region == null) {
        throw TsmFailure.usage('name the region: --region or AWS_REGION');
      }
      final TomAwsCredentialsSource credentials;
      final id = env['AWS_ACCESS_KEY_ID'];
      final secret = env['AWS_SECRET_ACCESS_KEY'];
      if (id != null && id.isNotEmpty && secret != null && secret.isNotEmpty) {
        final keys = TomAwsCredentials(
          accessKeyId: id,
          secretAccessKey: secret,
          sessionToken: env['AWS_SESSION_TOKEN'],
        );
        credentials = () async => keys;
      } else {
        credentials = TomAwsRoleCredentials(environment: env).source;
      }
      return to == 'aws-ssm'
          ? TomAwsParameterStoreProvider(
              region: region,
              credentials: credentials,
              endpoint: endpoint,
              writer: tsmSyncManagedBy,
            )
          : TomAwsSecretsProvider(
              region: region,
              credentials: credentials,
              endpoint: endpoint,
              writer: tsmSyncManagedBy,
            );
    case 'gcp-secret-manager':
      final project = setting('project', ['GOOGLE_CLOUD_PROJECT']);
      if (project == null) {
        throw TsmFailure.usage(
          'name the project: --project or GOOGLE_CLOUD_PROJECT',
        );
      }
      final keyFile = env['GOOGLE_APPLICATION_CREDENTIALS'];
      return TomGcpSecretManagerProvider(
        project: project,
        token: keyFile != null && keyFile.isNotEmpty
            ? TomGoogleServiceAccountCredential.fromJson(
                File(keyFile).readAsStringSync(),
                scope: TomGoogleServiceAccountCredential.cloudPlatformScope,
              ).token
            : TomGoogleMetadataCredential(environment: env).source,
        endpoint: endpoint,
        writer: tsmSyncManagedBy,
      );
    default:
      final vault = setting('vault', ['AZURE_KEYVAULT_URL']);
      if (vault == null || !(Uri.tryParse(vault)?.hasScheme ?? false)) {
        throw TsmFailure.usage(
          'name the vault: --vault https://<vault>.vault.azure.net/ or '
          'AZURE_KEYVAULT_URL',
        );
      }
      final tenant = env['AZURE_TENANT_ID'];
      final client = env['AZURE_CLIENT_ID'];
      final clientSecret = env['AZURE_CLIENT_SECRET'];
      return TomAzureKeyVaultSecretsProvider(
        vaultUri: Uri.parse(vault),
        credential:
            tenant != null &&
                client != null &&
                clientSecret != null &&
                clientSecret.isNotEmpty
            ? TomAzureClientSecretCredential(
                tenantId: tenant,
                clientId: client,
                clientSecret: clientSecret,
              )
            : TomAzureCredential.fromEnvironment(env),
        writer: tsmSyncManagedBy,
      );
  }
}

/// `tsm bundle --refs FILE | --ref REF ... --kms aws:KEY|gcp:KEY|azure:KEY
/// [--out secrets.tsmb] [--expires 30d] [--subject S]
/// [--kms-endpoint URL] [--kms-region R] [--dim ...]` (L-C, protocol.md
/// 6.30): the named values read in one `getMany` (one approval: run in CI
/// with command-line approvals or a grant for its identity) and sealed into
/// a bundle under a data key the cloud KMS key wraps, with the identity the
/// environment describes. A `--refs` file names one reference a line
/// (`<reference>[#<field>]`, `#` lines and blank lines skipped). The
/// bundle expires after `--expires` (default 30 days, at most a year).
Future<int> tsmBundle(TsmContext c, TsmArgs a) async {
  final refs = <String>[...a.all('ref')];
  final file = a.option('refs');
  // Each reference in the call's realm, once read (protocol.md 4.8).
  String realmOf(String ref) => _inRealm(c, ref);
  if (file != null) {
    final f = File(file);
    if (!await f.exists()) throw TsmFailure.usage('no references file $file');
    for (final line in await f.readAsLines()) {
      final text = line.trim();
      if (text.isEmpty || text.startsWith('#')) continue;
      refs.add(text);
    }
  }
  if (refs.isEmpty) {
    throw TsmFailure.usage('name the values: --refs FILE or --ref REF');
  }
  for (var i = 0; i < refs.length; i++) {
    refs[i] = realmOf(refs[i]);
  }
  if (refs.toSet().length != refs.length) {
    throw TsmFailure.usage('a reference is named twice');
  }
  final kmsText = a.option('kms');
  if (kmsText == null) {
    throw TsmFailure.usage('name the KMS key: --kms aws:|gcp:|azure:<key>');
  }
  final deploy.TomSecretsKmsKey kms;
  try {
    kms = deploy.TomSecretsKmsKey.parse(kmsText);
  } on deploy.TomSecretsBundleException catch (e) {
    throw TsmFailure.usage(e.message);
  }
  final now = c.io.clock().toUtc();
  final expires =
      tsmExpiresOption(a.option('expires') ?? '30d', now) ??
      now.add(const Duration(days: 30));
  if (!expires.isAfter(now) ||
      expires.isAfter(now.add(deploy.tomSecretsBundleMaxLifetime))) {
    throw TsmFailure.usage('--expires is after now and at most a year away');
  }
  final endpointText = a.option('kms-endpoint');
  final endpoint = endpointText == null ? null : Uri.tryParse(endpointText);
  if (endpointText != null && !(endpoint?.hasScheme ?? false)) {
    throw TsmFailure.usage('--kms-endpoint is an http(s) address');
  }
  final out = a.option('out') ?? 'secrets${deploy.tomSecretsBundleExtension}';
  final dims = _dimensions(a);
  final client = await _client(c);
  final values = <deploy.TomSecretsBundleValue>[];
  try {
    final requests = [
      for (final ref in refs)
        switch (ref.lastIndexOf('#')) {
          final i when i > 0 => TomSecretRequest(
            ref.substring(0, i),
            field: ref.substring(i + 1),
            dimensions: dims,
          ),
          _ => TomSecretRequest(ref, dimensions: dims),
        },
    ];
    final results = await client.getMany(
      requests,
      onProgress: (p) => _progress(c, p),
    );
    int? failed;
    for (var i = 0; i < results.length; i++) {
      final error = results[i].error;
      if (error != null) {
        c.io.err.write('tsm: ${refs[i]}: ');
        failed ??= c.clientError(error);
        continue;
      }
      final value = results[i].value!;
      final version =
          '${value.version.modified.toUtc().toIso8601String()} '
          '${value.version.revision}';
      values.add(
        value.encoding == TomSecretEncoding.base64
            ? deploy.TomSecretsBundleValue.bytes(
                refs[i],
                value.bytes,
                version: version,
              )
            : deploy.TomSecretsBundleValue.text(
                refs[i],
                value.text,
                version: version,
              ),
      );
      value.dispose();
    }
    if (failed != null) return failed;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    await client.close();
  }
  try {
    final bytes = await deploy.TomSecretsBundle.seal(
      values: values,
      kms: kms,
      expires: expires,
      subject: a.option('subject') ?? '',
      kek: kms.keyEncryptionKey(
        environment: c.io.environment,
        endpoint: endpoint,
        region: a.option('kms-region'),
      ),
      now: now,
    );
    await File(out).writeAsBytes(bytes, flush: true);
    final header = deploy.TomSecretsBundleHeader.read(bytes);
    c.io.outln(
      'bundle: ${values.length} value(s) sealed into $out with $kms, '
      'expires ${header.header['expires']} (id ${header.id})',
    );
    return TsmExit.ok;
  } on deploy.TomSecretsBundleException catch (e) {
    c.io.err.writeln('tsm: bundle: ${e.message}');
    return e.code == 'invalid' ? TsmExit.usage : 1;
  }
}

/// `tsm audit [--since T] [--until T] [--subject S] [--ref R] [--json]`:
/// the audit log, the last 7 days by default.
Future<int> tsmAudit(TsmContext c, TsmArgs a) async {
  final now = c.io.clock().toUtc();
  DateTime time(String? text, DateTime fallback) {
    if (text == null) return fallback;
    final parsed = DateTime.tryParse(text);
    if (parsed == null) throw TsmFailure.usage('"$text" is no time');
    return parsed.toUtc();
  }

  final from = time(a.option('since'), now.subtract(const Duration(days: 7)));
  final to = time(a.option('until'), now);
  return _withAdmin(c, (admin) async {
    final records =
        ((await admin.request('audit.query', {
                  'from': from.toIso8601String(),
                  'to': to.toIso8601String(),
                  'subject': ?a.option('subject'),
                  'ref': ?a.option('ref'),
                }))['records']
                as List)
            .cast<Map>();
    if (a.flag('json')) {
      _json(c, records);
    } else {
      for (final r in records) {
        final identity = (r['identity'] as Map?) ?? const {};
        c.io.outln(
          '${r['time']}  ${r['outcome']}  ${(r['refs'] as List).join(', ')}  '
          '${identity['script'] ?? identity['exe'] ?? ''}',
        );
      }
    }
    return TsmExit.ok;
  });
}

/// `tsm settings [get [KEY]] [--json]` and `tsm settings set KEY=VALUE
/// ...`: the device settings (protocol.md 6.3; no secret is among them).
/// A change is checked here first (an unknown key or a wrong value is
/// refused, the keys listed), then sent with the master password, asked
/// on the terminal (or `--password-stdin`) and sealed under the
/// connection's bundle key; the service compares it with the primary's
/// keys before it writes. A connection that had to claim the service
/// proved the password at the claim.
Future<int> tsmSettings(TsmContext c, TsmArgs a) async {
  final action = a.positional.isEmpty ? 'get' : a.positional.first;
  switch (action) {
    case 'get':
      final key = a.positional.length > 1 ? a.positional[1] : null;
      if (key != null && tomSecretsSettingKey(key) == null) {
        throw TsmFailure.usage(
          'no setting "$key"; the settings are: '
          '${tomSecretsSettingKeys.map((k) => k.key).join(', ')}',
        );
      }
      return _withAdmin(c, (admin) async {
        final report = await admin.request('settings.get');
        final device = (report['device'] as Map? ?? const {})
            .cast<String, Object?>();
        if (key != null) {
          final value = tomSecretsSettingValue(device, key);
          if (a.flag('json')) {
            _json(c, value);
          } else {
            c.io.outln(tomSecretsSettingText(value));
          }
          return TsmExit.ok;
        }
        if (a.flag('json')) {
          _json(c, {
            'device': device,
            'stores': report['stores'],
            'cliApprovals': report['cliApprovals'],
          });
          return TsmExit.ok;
        }
        final width = tomSecretsSettingKeys
            .map((k) => k.key.length)
            .reduce((x, y) => x > y ? x : y);
        for (final k in tomSecretsSettingKeys) {
          final value = tomSecretsSettingValue(device, k.key);
          c.io.outln(
            '${k.key.padRight(width)}  '
            '${value == null ? '(not set)' : tomSecretsSettingText(value)}',
          );
        }
        final stores = report['stores'];
        if (stores is List) c.io.outln('stores: ${stores.join(', ')}');
        return TsmExit.ok;
      });
    case 'set':
      final assignments = a.positional.skip(1).toList();
      if (assignments.isEmpty) {
        throw TsmFailure.usage('settings set takes key=value ...');
      }
      return _withAdmin(c, (admin) async {
        final report = await admin.request('settings.get');
        final Map<String, Object?> device;
        try {
          device = tomSecretsApplySettings(
            (report['device'] as Map? ?? const {}).cast<String, Object?>(),
            assignments,
          );
        } on FormatException catch (e) {
          throw TsmFailure.usage(e.message);
        }
        final answer = await _writeSettings(c, admin, device);
        final later = [
          for (final k in (answer['nextUnlock'] as List? ?? const [])) '$k',
        ];
        c.io.outln('settings written');
        if (later.isNotEmpty) {
          c.io.outln('at the next unlock: ${later.join(', ')}');
        }
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage('settings takes get or set, not "$action"');
  }
}

/// `settings.set` of [device]: behind the master password, unless this
/// connection claimed the service with it.
Future<Map<String, Object?>> _writeSettings(
  TsmContext c,
  TomSecretsAdminClient admin,
  Map<String, Object?> device,
) async {
  if (admin.claimed) {
    return admin.request('settings.set', {'device': device});
  }
  return admin.requestSealed(
    'settings.set',
    fields: {'device': device},
    sealed: {'password': utf8.encode(await c.password())},
  );
}

/// `tsm remote enable|disable|pair|list|revoke`: remote admin (protocol.md
/// 6.9). `enable --listen <address:port>` and `disable` write the device
/// setting `remoteAdmin`; `pair` opens a window and prints the address and
/// the one-time code the manager app pairs with; `list` the devices
/// paired; `revoke <device>` forgets one and ends its sessions.
Future<int> tsmRemote(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'enable, disable, pair, list or revoke');
  switch (action) {
    case 'enable' || 'disable':
      final String? listen;
      if (action == 'enable') {
        listen = a.option('listen');
        if (listen == null) {
          throw TsmFailure.usage('remote enable takes --listen <address:port>');
        }
        final problem = tomSecretsRemoteAdminProblem(listen);
        if (problem != null) throw TsmFailure.usage(problem);
      } else {
        listen = null;
      }
      return _withAdmin(c, (admin) async {
        final report = await admin.request('settings.get');
        final device = {
          ...(report['device'] as Map? ?? const {}).cast<String, Object?>(),
          tomSecretsRemoteAdminSetting: listen,
        }..removeWhere((_, v) => v == null);
        await _writeSettings(c, admin, device);
        final status = await admin.request('status');
        final remote = (status['remoteAdmin'] as Map? ?? const {});
        if (listen == null) {
          c.io.outln('remote admin off');
        } else if (remote['address'] == null) {
          c.io.outln(
            'remoteAdmin is $listen, but the service could not listen there '
            '(its log says why)',
          );
          return TsmExit.of('unavailable');
        } else {
          c.io.outln(
            'remote admin listens on ${remote['address']}; open the port in '
            'the firewall for the machines the app runs on, then: tsm remote '
            'pair',
          );
        }
        return TsmExit.ok;
      });
    case 'pair':
      return _withAdmin(c, (admin) async {
        final w = await admin.request('remote.pair');
        if (a.flag('json')) {
          _json(c, {
            for (final k in ['address', 'code', 'expires', 'identity']) k: w[k],
          });
          return TsmExit.ok;
        }
        c.io.outln('In the manager app: Connect to a running service ›');
        c.io.outln('Pair with a service…, then enter');
        c.io.outln('  address  ${w['address']}');
        c.io.outln('  code     ${w['code']}');
        c.io.outln('The code pairs one device until ${w['expires']}.');
        c.io.outln('The app then shows this service\'s words:');
        c.io.outln('  ${w['identity']}');
        return TsmExit.ok;
      });
    case 'list':
      return _withAdmin(c, (admin) async {
        final list = await admin.request('remote.list');
        final paired = [
          for (final d in (list['paired'] as List? ?? const []))
            (d as Map).cast<String, Object?>(),
        ];
        if (a.flag('json')) {
          _json(c, {
            'listen': list['listen'],
            'address': list['address'],
            'paired': paired,
          });
          return TsmExit.ok;
        }
        c.io.outln(
          list['address'] == null
              ? 'remote admin off'
              : 'remote admin on ${list['address']}',
        );
        if (paired.isEmpty) c.io.outln('no device paired');
        for (final d in paired) {
          c.io.outln(
            '${d['device']}  paired ${d['pairedAt']}'
            '${d['lastUsed'] == null ? '' : '  last used ${d['lastUsed']}'}',
          );
        }
        return TsmExit.ok;
      });
    case 'revoke':
      final device = a.positionalAt(1, 'the device');
      return _withAdmin(c, (admin) async {
        await admin.request('remote.revoke', {'device': device});
        c.io.outln('$device revoked: it can no longer administer this service');
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage(
        'remote takes enable, disable, pair, list or revoke, not "$action"',
      );
  }
}

/// `tsm server make <host> --vault NAME ...` and `tsm server switch`: a
/// server paired before server mode moved into it (protocol.md 6.11).
/// `make`, on a desktop that approves for the server, makes the paired
/// device a server: its record says so, its grants move into its key file,
/// which is written with the vaults named. `switch`, on the server, puts
/// its device settings under the identity key, names the key file in
/// `bootstrap.yaml` in place of the primary, forgets the primary's keys
/// and stops the service, which is then started again and unlocked in
/// server mode, without a password. Both ask for the master password as
/// `tsm settings set` does.
Future<int> tsmServer(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(0, 'make or switch');
  switch (action) {
    case 'make':
      final host = a.positionalAt(1, 'the server (its device name)');
      final vaults = a.all('vault');
      if (vaults.isEmpty) {
        throw TsmFailure.usage('server make takes --vault NAME, once a vault');
      }
      final control = a.option('control');
      final layout = tsmLayoutOption(a, control == null ? null : 'per_server');
      return _withAdmin(c, (admin) async {
        // What root on the server reads (protocol.md 6.11), acknowledged
        // before anything changes; its level as its record says.
        final record = await _deviceRecord(admin, host);
        final reported = TomSecretsIdentityProtection.of(
          record?['identityProtection'] as String?,
        );
        final ack = await tsmAcknowledgeAdminRisk(
          c,
          a,
          TomSecretsAdminRiskWarning(
            host: host,
            vaults: vaults,
            protection: reported ?? TomSecretsIdentityProtection.system,
          ),
          note: reported == null
              ? '($host has not reported how its service protects its '
                    'identity key yet: its service says so once it unlocks)'
              : null,
        );
        final fields = {
          'host': host,
          'vaults': vaults,
          'control': ?control,
          'layout': ?layout,
        };
        final answer = admin.claimed
            ? await admin.request('host.serverMode', fields)
            : await admin.requestSealed(
                'host.serverMode',
                fields: fields,
                sealed: {'password': utf8.encode(await c.password())},
              );
        c.io.outln('$host is a server now, serving ${vaults.join(', ')}');
        try {
          await admin.request('host.adminRisk', {
            'host': host,
            'adminRisk': ack,
          });
        } on TomSecretsAdminException catch (e) {
          // A service older than the request records no acknowledgement.
          if (e.kind != 'unsupported') rethrow;
          c.io.err.writeln(
            'tsm: this service records no acknowledgement (update it); '
            'the warning was shown and accepted',
          );
        }
        c.io.outln('its key file: ${answer['hostKeys']}');
        c.io.outln('On $host: tsm server switch');
        c.io.outln(
          '$host held the primary\'s keys: rotate them once it switched '
          '(manager app: Keys, the primary vault).',
        );
        return TsmExit.ok;
      });
    case 'switch':
      final start = (await c.runtime.readInfo())?['start'];
      Map<String, Object?>? ack;
      final code = await _withAdmin(c, (admin) async {
        final status = await admin.request('status');
        final host = '${status['host'] ?? tsmAcknowledgedBy(c).split('@').last}';
        // A machine no approver made a server is refused by the service
        // below, with nothing to acknowledge.
        if ((await _deviceRecord(admin, host))?['serverMode'] == true) {
          ack = await tsmAcknowledgeAdminRisk(
            c,
            a,
            tsmWarningOfStatus(
              status,
              host: host,
              vaults: await _ownServedVaults(admin, host),
            ),
          );
        }
        final answer = admin.claimed
            ? await admin.request('server.switch')
            : await admin.requestSealed(
                'server.switch',
                fields: const {},
                sealed: {'password': utf8.encode(await c.password())},
              );
        c.io.outln('switched to server mode: ${answer['hostKeys']}');
        final until = DateTime.now().add(tsmStopWait);
        while ((await c.runtime.readInfo()) != null &&
            DateTime.now().isBefore(until)) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        return TsmExit.ok;
      });
      if (code != TsmExit.ok) return code;
      if (start is int) await c.forgetAdminKey(start);
      if (ack case final given?) {
        tomSecretsWriteAdminRisk(
          tomSecretsDataDirectory(environment: c.io.environment),
          given,
        );
      }
      // Started again, it reads bootstrap.yaml in server mode and unlocks
      // without a password.
      final started = await tsmStart(
        c,
        TsmArgs(options: {...a.options, 'unlock': true}),
      );
      if (started == TsmExit.ok) await _adminRiskStillDue(c);
      return started;
    case 'acknowledge-risk':
      return _withAdmin(c, (admin) async {
        final status = await admin.request('status');
        if (status['adminRisk'] == null) {
          throw TsmFailure(
            TsmExit.of('denied'),
            'this service runs in no server mode (unlocked): nothing to '
            'acknowledge here',
          );
        }
        final host = '${status['host'] ?? 'this machine'}';
        final ack = await tsmAcknowledgeAdminRisk(
          c,
          a,
          tsmWarningOfStatus(status, host: host),
        );
        tomSecretsWriteAdminRisk(
          tomSecretsDataDirectory(environment: c.io.environment),
          ack,
        );
        c.io.outln(
          'acknowledged for ${(ack['vaults']! as List).join(', ')}; its '
          'approvers record it from its audit at its next unlock',
        );
        return TsmExit.ok;
      });
    case 'move-control':
      final host = a.positionalAt(1, 'the server (its device name)');
      final to = a.option('to');
      if (to == null) {
        throw TsmFailure.usage('server move-control takes --to <locator>');
      }
      final layout = tsmLayoutOption(a, 'per_server')!;
      return _withAdmin(c, (admin) async {
        final fields = {'host': host, 'control': to, 'layout': layout};
        final answer = admin.claimed
            ? await admin.request('host.control.move', fields)
            : await admin.requestSealed(
                'host.control.move',
                fields: fields,
                sealed: {'password': utf8.encode(await c.password())},
              );
        c.io.outln(
          '$host\'s key file is written at $to (version '
          '${answer['version']}); the old one points there.',
        );
        c.io.outln(
          '$host follows at its next fetch; the old files are deleted once '
          'it reported the new place.',
        );
        c.io.outln(
          'Compact the primary\'s repository afterwards to drop them from '
          'its history: tsm compact <owner/name>.',
        );
        return TsmExit.ok;
      });
    case 'read-only':
      final host = a.positionalAt(1, 'the server (its device name)');
      final on = switch (a.positionalAt(2, 'on or off')) {
        'on' => true,
        'off' => false,
        final other => throw TsmFailure.usage(
          'server read-only takes on or off, not "$other"',
        ),
      };
      final relays = a.all('relay');
      return _withAdmin(c, (admin) async {
        final fields = {
          'host': host,
          'readOnly': on,
          if (relays.isNotEmpty) 'relays': relays,
        };
        final answer = admin.claimed
            ? await admin.request('host.keys.set', fields)
            : await admin.requestSealed(
                'host.keys.set',
                fields: fields,
                sealed: {'password': utf8.encode(await c.password())},
              );
        c.io.outln(
          on
              ? '$host is read-only (key file version ${answer['version']}): '
                    'it writes to no repository; its waiting requests and '
                    'audit go over the approval link or the relays'
              : '$host writes its waiting requests and audit into its '
                    'control location again (key file version '
                    '${answer['version']})',
        );
        if (on && relays.isEmpty) {
          c.io.outln(
            'No relay named: without an approval link its requests wait '
            'with their approval codes (tsm approve-code).',
          );
        }
        c.io.outln('$host takes it at its next fetch.');
        return TsmExit.ok;
      });
    case 'token':
      return _serverToken(
        c,
        a,
        a.positionalAt(1, 'the server (its device name)'),
      );
    case 'enclave-policy':
      return tsmServerEnclavePolicy(c, a);
    case 'confidential':
      return tsmServerConfidential(c, a);
    default:
      throw TsmFailure.usage(
        'server takes make, switch, move-control, read-only, token or '
        'enclave-policy, not "$action"',
      );
  }
}

/// `tsm server token <host> [--token-env VAR] [--allow-write]` (protocol.md
/// 6.14): without `--token-env`, what the server machine's own token must
/// be and GitHub's page that creates it; with it, the token read from that
/// variable (never an argument), checked by the service (`host.token.set`)
/// and written into the server's key file. Renewing is the same.
Future<int> _serverToken(TsmContext c, TsmArgs a, String host) async {
  final tokenEnv = a.option('token-env')?.trim();
  return _withAdmin(c, (admin) async {
    final report = await admin.request('host.keys.get', {'host': host});
    final server = (report['server'] as Map?) ?? const {};
    final repositories = <String>{
      for (final v in (report['vaults'] as List? ?? const []).cast<Map>())
        if (RegExp(r'^github:([^/@]+/[^/@]+)').firstMatch('${v['locator']}')
            case final m?)
          m[1]!,
      if (RegExp(r'^github:([^/@]+/[^/@]+)').firstMatch('${server['control']}')
          case final m?)
        m[1]!,
    }.toList()..sort();
    final guide = TomSecretsServerTokenGuide(
      host: host,
      repositories: repositories,
      readOnly: server['readOnly'] != false,
    );
    if (tokenEnv == null) {
      c.io.outln('$host needs a fine-grained GitHub token of its own:');
      for (final (i, step) in guide.steps.indexed) {
        c.io.outln('  ${i + 1}. $step');
      }
      c.io.outln(
        'Then: tsm server token $host --token-env <VAR>, the token in that '
        'environment variable.',
      );
      return TsmExit.ok;
    }
    final token = c.io.environment[tokenEnv]?.trim();
    if (token == null || token.isEmpty) {
      throw TsmFailure.usage(
        'the environment variable $tokenEnv holds no token',
      );
    }
    final fields = {
      'host': host,
      if (a.flag('allow-write')) 'allowWrite': true,
    };
    try {
      final answer = await admin.requestSealed(
        'host.token.set',
        fields: fields,
        sealed: {
          'token': utf8.encode(token),
          if (!admin.claimed) 'password': utf8.encode(await c.password()),
        },
      );
      final reached = (answer['repositories'] as List? ?? const []).join(', ');
      c.io.outln(
        '${guide.name} is $host\'s token now (key file version '
        '${answer['version']}): it reaches $reached, '
        '${answer['readOnly'] == true ? 'read-only' : 'and can write'}'
        '${answer['expires'] == null ? '' : ', until ${'${answer['expires']}'.substring(0, 10)}'}.',
      );
      if (answer['beyond'] case final List beyond when beyond.isNotEmpty) {
        c.io.outln(
          'Warning: GitHub lists it for more repositories than it needs: '
          '${beyond.join(', ')}. Narrow it to those above.',
        );
      }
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
              'server\'s token never may; choose "Only select repositories" '
              'without it (token_reaches_primary)',
        'token_writes' =>
          'tsm: this token can write, and $host is read-only: give it '
              'Contents: Read-only, or take it anyway with --allow-write '
              '(token_writes)',
        'token_cannot_write' =>
          'tsm: $host writes its control files, and the token cannot '
              'write: give it Contents: Read and write (token_cannot_write)',
        _ => 'tsm: ${e.message}',
      });
      return TsmExit.of('malformed');
    }
  });
}

/// The layout `--layout` names (protocol.md 6.14, 6.28), else [fallback].
String? tsmLayoutOption(TsmArgs a, String? fallback) {
  final layout = a.option('layout') ?? fallback;
  const layouts = {'per_server', 'per_type', 'separate_control', 'all_servers'};
  if (layout != null && !layouts.contains(layout)) {
    throw TsmFailure.usage(
      '--layout is one of ${layouts.join(', ')}, not "$layout"',
    );
  }
  return layout;
}

/// `tsm doctor`: what to fix about this machine's setup. On a desktop that
/// approves for servers, from their device records (`pair.list`); on a
/// server, from its own `status` (protocol.md 6.14). Exit 0 when nothing
/// is found, 1 otherwise.
Future<int> tsmDoctor(TsmContext c, TsmArgs a) async {
  if (a.option('image') case final image?) return tsmDoctorImage(c, a, image);
  if (a.flag('state')) return tsmDoctorState(c, a);
  if (a.flag('update')) return tsmDoctorUpdate(c, a);
  // A Nitro enclave's parent instance, or one with enclaves enabled and no
  // service of its own (security.md, Measured key release).
  if ((await c.runtime.readInfo()) == null) {
    if (await tsmDoctorEnclave(c, a) case final code?) return code;
  }
  final nitro = tsmNitroEnclavesEnabled(c.io.environment);
  // What each sealed credential is bound to (protocol.md 6.11, 6.31).
  final seals = await tsmReadSeals(a.all('credential'));
  return _withAdmin(c, (admin) async {
    final status = await admin.request('status');
    var devices = const <Map<String, Object?>>[];
    if (status['mode'] != 'server' && status['locked'] != true) {
      try {
        final listed = await admin.request('pair.list');
        devices = [
          for (final d in (listed['devices'] as List? ?? const []))
            (d as Map).cast<String, Object?>(),
        ];
      } on TomSecretsAdminException {
        // Not unlocked, or not allowed: the server's own status only.
      }
    }
    final findings = [
      ...tomSecretsControlFindings(devices: devices, status: status),
      ...tsmSealFindings(seals),
      ...tsmAdminRiskFindings(status: status, devices: devices),
      // A service of its own on an instance with Nitro Enclaves enabled:
      // its keys are not behind the enclave.
      ...tsmEnclaveFindings(nitroEnabled: nitro),
    ];
    // A Windows system install's identity key (protocol.md 6.31): sealed to
    // the TPM by a non-exportable key of its account, bound to no PCR.
    final kept = (status['identity'] as Map?)?['kept'];
    if (a.flag('json')) {
      _json(c, {
        'seals': [
          for (final s in seals)
            {'file': s.file, 'boundTo': s.seal?.describe(), 'error': ?s.error},
        ],
        'identityKept': ?kept,
        'identityProtection': ?(status['identity'] as Map?)?['protection'],
        'findings': [for (final f in findings) f.toJson()],
      });
      return findings.isEmpty ? TsmExit.ok : 1;
    }
    tsmPrintSeals(c, seals);
    if ((status['identity'] as Map?)?['protection'] case final String level) {
      c.io.outln('identity protection $level');
    }
    if (kept == 'tpm') {
      c.io.outln(
        'identity sealed to the TPM alone (a non-exportable key of the '
        'service\'s account, no PCR)',
      );
    }
    if (findings.isEmpty) {
      c.io.outln('nothing to fix');
    } else {
      for (final f in findings) {
        c.io.outln('${f.kind}: ${f.message}');
        c.io.outln('  fix: ${f.fix}');
      }
    }
    return findings.isEmpty ? TsmExit.ok : 1;
  });
}

/// `tsm resolve <store> --keep | --take-remote`: answers a store that waits
/// for the user (protocol.md 6.4, 6.8) on a machine without the manager
/// app. Rolled back (an older file put back): `--keep` writes this
/// machine's copy back over it, `--take-remote` takes the older file.
/// Rewritten (its branch rewritten without a compaction): `--keep` merges
/// this machine's copy over the rewritten branch, `--take-remote` takes the
/// rewritten file. Asks for the master password as `tsm settings set` does.
Future<int> tsmResolve(TsmContext c, TsmArgs a) async {
  final store = a.positionalAt(0, 'the store');
  final keep = a.flag('keep');
  final takeRemote = a.flag('take-remote');
  if (keep == takeRemote) {
    throw TsmFailure.usage('resolve takes one of --keep and --take-remote');
  }
  final take = keep ? 'merge' : 'remote';
  return _withAdmin(c, (admin) async {
    final Map<String, Object?> answer;
    if (admin.claimed) {
      answer = await admin.request('history.resolve', {
        'store': store,
        'take': take,
      });
    } else {
      answer = await admin.requestSealed(
        'history.resolve',
        fields: {'store': store, 'take': take},
        sealed: {'password': utf8.encode(await c.password())},
      );
    }
    final conflicts = answer['conflicts'];
    c.io.outln(
      keep
          ? '$store: this machine\'s copy written back'
          : '$store: the file found taken',
    );
    if (conflicts is int && conflicts > 0) {
      c.io.outln('$conflicts conflict(s) kept as entries to review');
    }
    return TsmExit.ok;
  });
}

/// `tsm compact <owner/repository>`: cuts the history of a vault
/// repository now, with its own retention.
Future<int> tsmCompact(TsmContext c, TsmArgs a) async {
  final repository = a.positionalAt(0, 'the repository (owner/name)');
  return _withAdmin(c, (admin) async {
    final answer = await admin.request('compact', {'repository': repository});
    c.io.outln(
      answer['compacted'] == true
          ? 'compacted $repository: ${answer['kept']} commits kept '
                '(${answer['oldHead']} -> ${answer['newHead']})'
          : 'nothing to cut in $repository',
    );
    return TsmExit.ok;
  });
}

// ── GitHub sign-in (part-key-rotation §3, DP-83) ────────────────────────

/// `tsm login [--client-id ID]`: "Sign in with GitHub" on a headless
/// machine. The service starts the GitHub App's device flow; tsm prints the
/// code and the page to enter it on (on any device), then waits for the
/// outcome. The service keeps and renews the tokens (`github.signIn`).
Future<int> tsmLogin(TsmContext c, TsmArgs a) => _withAdmin(c, (admin) async {
  await admin.request('subscribe');
  final done = admin.events.firstWhere((e) => e['op'] == 'github_sign_in');
  final Map<String, Object?> code;
  try {
    code = await admin.request('github.signIn', {
      'clientId': ?a.option('client-id'),
    });
  } on Object {
    // Why: the refused request closes the connection, which ends the event
    // stream before the outcome came; nobody awaits [done] then.
    done.ignore();
    rethrow;
  }
  c.io.outln(
    'Open ${code['verificationUri']} and enter the code ${code['userCode']}',
  );
  c.io.err.writeln(
    'tsm: waiting for GitHub (the code is valid '
    '${((code['expiresIn'] as int?) ?? 900) ~/ 60} minutes)…',
  );
  final event = await done;
  final outcome = event['outcome'];
  if (outcome == 'signed_in') {
    final login = event['login'];
    c.io.outln(login == null ? 'signed in' : 'signed in as $login');
    return TsmExit.ok;
  }
  c.io.err.writeln('tsm: not signed in: $outcome');
  return TsmExit.of(outcome == 'expired' ? 'timeout' : 'denied');
});

/// `tsm logout`: the device's GitHub App tokens leave the keychain; its
/// pasted tokens are used again.
Future<int> tsmLogout(TsmContext c, TsmArgs a) => _withAdmin(c, (admin) async {
  await admin.request('github.signOut');
  c.io.outln('signed out');
  return TsmExit.ok;
});

/// [time] in RFC 3339 to the second, in UTC (`2026-11-24T10:00:00Z`), as
/// AWS and kubectl read an expiry.
String tsmRfc3339(DateTime time) {
  final t = time.toUtc();
  return DateTime.utc(
    t.year,
    t.month,
    t.day,
    t.hour,
    t.minute,
    t.second,
  ).toIso8601String().replaceFirst('.000Z', 'Z');
}

/// The reference of an AWS or kubectl helper: an entry, never a field (the
/// helper reads the fields it needs).
TomSecretReference _entryReference(String ref) {
  final parsed = TomSecretReference.parse(ref);
  if (parsed.fieldGiven) {
    throw TsmFailure.usage(
      'name the entry without #${parsed.field}: the helper reads its fields',
    );
  }
  return parsed;
}

/// The value of [result], or null when the entry lacks the field; any
/// other error is thrown.
TomSecretValue? _optional(TomSecretResult result) {
  final error = result.error;
  if (error == null) return result.value;
  if (error.kind == TomSecretsErrorKind.notFound) return null;
  throw error;
}

/// **[C]** `tsm aws-credentials <ref>`: AWS's `credential_process`
/// (part-os-integration). The entry (an `api-token`) holds the access key
/// id in `UserName`, the secret access key in `Password` and, for
/// temporary credentials, the session token in the field `SessionToken`;
/// its Expires is the credentials' `Expiration`. One `getMany`, one
/// approval; printed as AWS reads it:
/// `{"Version":1,"AccessKeyId":…,"SecretAccessKey":…,"SessionToken"?:…,"Expiration"?:…}`.
/// An entry marked as an AWS source (protocol.md 5.2) answers temporary
/// credentials the service derived from it (STS), printed as the service
/// made them; the long-lived key never reaches tsm. A failure goes to
/// standard error, which the AWS CLI shows.
Future<int> tsmAwsCredentials(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(
    c,
    a.positionalAt(0, 'the reference of the AWS key entry'),
  );
  _entryReference(ref);
  final client = await _client(c);
  final values = <TomSecretValue>[];
  try {
    final results = await client.getMany([
      TomSecretRequest(ref, field: 'UserName'),
      TomSecretRequest(ref, field: 'Password'),
      TomSecretRequest(ref, field: 'SessionToken'),
    ], onProgress: (p) => _progress(c, p));
    final keyId = _optional(results[0]);
    final secret = _optional(results[1]);
    final session = _optional(results[2]);
    values.addAll([?keyId, ?secret, ?session]);
    if (secret?.derived == 'aws') {
      // Already credential_process's JSON, with the credential's expiry.
      c.io.outln(secret!.text);
      return TsmExit.ok;
    }
    if (keyId == null || keyId.text.isEmpty || secret == null) {
      c.io.err.writeln(
        'tsm: $ref holds no AWS key: the access key id goes in UserName, '
        'the secret access key in Password',
      );
      return TsmExit.of('not_found');
    }
    final expires = secret.expires;
    c.io.outln(
      jsonEncode({
        'Version': 1,
        'AccessKeyId': keyId.text,
        'SecretAccessKey': secret.text,
        if (session != null && session.text.isNotEmpty)
          'SessionToken': session.text,
        if (expires != null) 'Expiration': tsmRfc3339(expires),
      }),
    );
    return TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    for (final v in values) {
      v.dispose();
    }
    await client.close();
  }
}

/// The `ExecCredential` versions kubectl may ask for.
const List<String> tsmKubeApiVersions = [
  'client.authentication.k8s.io/v1',
  'client.authentication.k8s.io/v1beta1',
];

/// **[C]** `tsm kube-credential <ref>`: kubectl's exec plugin
/// (part-os-integration). A typed `certificate` entry (part-sharing) gives
/// its certificate and private key (`clientCertificateData`,
/// `clientKeyData`); any other entry its `Password` as the bearer `token`.
/// The entry's Expires is `expirationTimestamp`. One `getMany`, one
/// approval. The `ExecCredential` answers the `apiVersion` kubectl names in
/// `KUBERNETES_EXEC_INFO` (v1 or v1beta1; v1 without it).
Future<int> tsmKubeCredential(TsmContext c, TsmArgs a) async {
  final ref = _inRealm(
    c,
    a.positionalAt(0, 'the reference of the credential entry'),
  );
  _entryReference(ref);
  var apiVersion = tsmKubeApiVersions.first;
  final info = c.io.environment['KUBERNETES_EXEC_INFO'];
  if (info != null && info.isNotEmpty) {
    try {
      final asked = (jsonDecode(info) as Map)['apiVersion'];
      if (tsmKubeApiVersions.contains(asked)) apiVersion = asked as String;
    } on Object {
      // Not kubectl's JSON: v1.
    }
  }
  final client = await _client(c);
  final values = <TomSecretValue>[];
  try {
    final results = await client.getMany([
      TomSecretRequest(ref, field: 'Password'),
      TomSecretRequest(ref, field: 'attachment:certificate.pem'),
      TomSecretRequest(ref, field: 'attachment:private-key.pem'),
    ], onProgress: (p) => _progress(c, p));
    final password = _optional(results[0]);
    final certificate = _optional(results[1]);
    final key = _optional(results[2]);
    values.addAll([?password, ?certificate, ?key]);
    final Map<String, Object?> status;
    DateTime? expires;
    if (certificate != null && key != null) {
      final keyPem = utf8.decode(key.bytes, allowMalformed: true);
      if (keyPem.contains('ENCRYPTED')) {
        c.io.err.writeln(
          'tsm: the private key of $ref is encrypted: kubectl takes an '
          'unencrypted one',
        );
        return TsmExit.of('unsupported');
      }
      status = {
        'clientCertificateData': utf8.decode(certificate.bytes),
        'clientKeyData': keyPem,
      };
      expires = certificate.expires;
    } else if (password != null && password.bytes.isNotEmpty) {
      status = {'token': password.text};
      expires = password.expires;
    } else {
      c.io.err.writeln(
        'tsm: $ref holds no token (Password) and no certificate',
      );
      return TsmExit.of('not_found');
    }
    c.io.outln(
      jsonEncode({
        'apiVersion': apiVersion,
        'kind': 'ExecCredential',
        'status': {
          ...status,
          if (expires != null) 'expirationTimestamp': tsmRfc3339(expires),
        },
      }),
    );
    return TsmExit.ok;
  } on TomSecretsClientException catch (e) {
    return c.clientError(e);
  } finally {
    for (final v in values) {
      v.dispose();
    }
    await client.close();
  }
}

/// [name] in the folder of tsm's executable, or null when tsm runs from
/// its source (nothing beside the Dart VM is used).
String? _beside(TsmContext c, String name) =>
    switch (c.io.executableDirectory) {
      final dir? => '$dir${Platform.pathSeparator}$name',
      null => null,
    };

/// `tsm install --system [--service EXE] [--plan]`: installs the service
/// for every user of this Linux machine: root's and
/// set-group-ID to `tsm-identity`, which alone reaches the identity keys.
/// Run as root. `--plan` lists the steps and changes nothing.
Future<int> tsmInstall(TsmContext c, TsmArgs a) async {
  if (!a.flag('system')) return _userInstall(c, a);
  if (Platform.isWindows) return _windowsSystemInstall(c, a);
  _systemInstallPlatform();
  await _installAdminRisk(c, a);
  final source =
      a.option('service') ??
      c.io.environment['TSM_SERVICE'] ??
      _beside(c, 'tom_secrets_service');
  if (source == null) {
    c.io.err.writeln(
      'tsm: no service executable: $tsmFromSource; give '
      '--service or TSM_SERVICE',
    );
    return TsmExit.of('not_found');
  }
  if (!await File(source).exists()) {
    c.io.err.writeln('tsm: no service executable at $source');
    return TsmExit.of('not_found');
  }
  final bin = File(source).parent.path;
  final link = Link(tomSecretsSystemTsmLink);
  final steps = tsmSystemInstallPlan(
    serviceExecutable: source,
    version: tsmVersion,
    now: c.io.clock().toUtc(),
    groupExists:
        (await Process.run('getent', [
          'group',
          tomSecretsSystemGroup,
        ])).exitCode ==
        0,
    libExists: Directory('${Directory(bin).parent.path}/lib').existsSync(),
    tsmBeside: File('$bin/tsm').existsSync(),
    tpmPresent: File('/dev/tpmrm0').existsSync(),
    linkFree:
        link.existsSync() ||
        FileSystemEntity.typeSync(
              tomSecretsSystemTsmLink,
              followLinks: false,
            ) ==
            FileSystemEntityType.notFound,
  );
  return _runSystemSteps(
    c,
    a,
    steps,
    done: 'installed in $tomSecretsSystemPrefix',
  );
}

/// A server runs on the system install: what root or an administrator of
/// this machine reads, acknowledged before anything changes (protocol.md
/// 6.11; not with `--plan`). Each server set up on it acknowledges its own
/// vaults again.
Future<void> _installAdminRisk(TsmContext c, TsmArgs a) async {
  if (a.flag('plan')) return;
  await tsmAcknowledgeAdminRisk(
    c,
    a,
    TomSecretsAdminRiskWarning(
      host: Platform.localHostname.split('.').first.toLowerCase(),
      vaults: const [],
      protection: TomSecretsIdentityProtection.system,
    ),
    note:
        '(a server set up on this install serves the vaults its approvers '
        'give it, and acknowledges them again at tsm pair --server or tsm '
        'server switch)',
  );
}

/// `tsm uninstall --system [--purge] [--plan]`: removes the system install;
/// the identity keys stay unless `--purge` (a new install then keeps every
/// user's identity).
Future<int> tsmUninstall(TsmContext c, TsmArgs a) async {
  if (!a.flag('system')) return _userUninstall(c, a);
  if (Platform.isWindows) return _windowsSystemUninstall(c, a);
  _systemInstallPlatform();
  final link = Link(tomSecretsSystemTsmLink);
  final steps = tsmSystemUninstallPlan(
    purge: a.flag('purge'),
    linkOurs:
        link.existsSync() &&
        link.targetSync().startsWith('$tomSecretsSystemPrefix/'),
  );
  return _runSystemSteps(c, a, steps, done: 'uninstalled');
}

void _systemInstallPlatform() {
  if (Platform.isMacOS) {
    throw TsmFailure(
      TsmExit.of('unsupported'),
      'there is no system install on macOS: the login keychain keeps the '
      "service's identity key for its signature alone",
    );
  }
  if (!Platform.isLinux) {
    throw TsmFailure(
      TsmExit.of('unsupported'),
      'the system install is for Linux and Windows',
    );
  }
}

/// The `apps` of the install record at [path], or none.
List<String> _recordedApps(String path) {
  try {
    final json = jsonDecode(File(path).readAsStringSync());
    return [
      if (json is Map)
        for (final app in json['apps'] as List? ?? const []) '$app',
    ];
  } on Object {
    return const [];
  }
}

/// The Windows user `--user` names (default: this process's user), as the
/// machine knows them. Throws [TsmFailure] for an account that is not
/// there or has no profile yet (it never signed in).
TsmWindowsUser _windowsUser(TsmContext c, TsmArgs a) {
  final named = a.option('user');
  final env = c.io.environment;
  if (named == null) {
    final sid = tomSecretsOwnUser();
    final profile = env['USERPROFILE'];
    if (sid is! String || profile == null) {
      throw TsmFailure(
        TsmExit.of('internal'),
        'this user\'s SID or profile cannot be read',
      );
    }
    return (sid: sid, name: env['USERNAME'] ?? sid, profile: profile);
  }
  final sid = tsmWindowsSidOf(named);
  if (sid == null) {
    throw TsmFailure(TsmExit.of('not_found'), 'no Windows account $named');
  }
  final profile = tsmWindowsProfileOf(sid);
  if (profile == null) {
    throw TsmFailure(
      TsmExit.of('not_found'),
      '$named has no profile on this machine yet: they sign in once first',
    );
  }
  return (sid: sid, name: named.split(r'\').last, profile: profile);
}

/// `tsm install --system [--user NAME] [--service EXE] [--plan]` on
/// Windows, as an administrator: the user's Windows service under its own
/// account (windows_system_install.dart). Run again, it updates the
/// programs and restarts the service.
Future<int> _windowsSystemInstall(TsmContext c, TsmArgs a) async {
  await _installAdminRisk(c, a);
  final named = a.option('service');
  final tools = named != null
      ? File(named).parent.path
      : c.io.executableDirectory;
  if (tools == null) {
    c.io.err.writeln(
      'tsm: no service executable: $tsmFromSource; give --service',
    );
    return TsmExit.of('not_found');
  }
  for (final program in [
    'tom_secrets_service.exe',
    'tsm.exe',
    tomSecretsServiceHostExecutable,
  ]) {
    if (!File('$tools\\$program').existsSync()) {
      c.io.err.writeln('tsm: no $program in $tools');
      return TsmExit.of('not_found');
    }
  }
  final user = _windowsUser(c, a);
  final service = tomSecretsWindowsServiceName(user.sid);
  final serviceExists =
      (await Process.run('sc.exe', ['query', service])).exitCode != 1060;
  final prefix = tomSecretsWindowsSystemPrefix(c.io.environment);
  // The apps named before (every user's install shares the programs) and
  // the one --app names.
  final apps = <String>{
    ..._recordedApps('$prefix\\$tomSecretsUserInstallRecord'),
    if (a.option('app') case final app?) File(app).absolute.path,
  }.toList();
  final steps = tsmWindowsSystemInstallPlan(
    tools: tools,
    version: tsmVersion,
    now: c.io.clock().toUtc(),
    user: user,
    existing: c.io.systemInstall(),
    serviceExists: serviceExists,
    environment: c.io.environment,
    apps: apps,
  );
  return _runWindowsSteps(
    c,
    a,
    steps,
    done: [
      'installed in $prefix for ${user.name} (the Windows service $service)',
      if (!serviceExists)
        'set it up: "$prefix\\bin\\tsm.exe" pair --system '
            '<host:port> <code>${a.option('user') == null ? '' : ' --user ${a.option('user')}'}',
    ].join('\n'),
  );
}

/// `tsm uninstall --system [--user NAME] [--purge] [--plan]` on Windows.
Future<int> _windowsSystemUninstall(TsmContext c, TsmArgs a) async {
  final install = c.io.systemInstall();
  final user = _windowsUser(c, a);
  final entry = install?.userFor(user.sid);
  if (install == null || !install.windows || entry == null) {
    c.io.err.writeln('tsm: no system install serves ${user.name}');
    return TsmExit.of('not_found');
  }
  return _runWindowsSteps(
    c,
    a,
    tsmWindowsSystemUninstallPlan(
      entry: entry,
      install: install,
      purge: a.flag('purge'),
      environment: c.io.environment,
    ),
    done: 'uninstalled for ${user.name}',
  );
}

Future<int> _runWindowsSteps(
  TsmContext c,
  TsmArgs a,
  List<TsmInstallStep> steps, {
  required String done,
}) async {
  if (a.flag('plan')) {
    for (final step in steps) {
      c.io.outln(step.toString());
    }
    return TsmExit.ok;
  }
  if (!tsmWindowsElevated()) {
    c.io.err.writeln(
      'tsm: run it as an administrator (an elevated prompt), or give '
      '--plan to see the steps',
    );
    return TsmExit.of('denied');
  }
  final failed = await tsmRunInstallSteps(steps, say: c.io.err.writeln);
  if (failed != null) {
    c.io.err.writeln('tsm: $failed');
    return TsmExit.of('internal');
  }
  c.io.outln(done);
  return TsmExit.ok;
}

Future<int> _runSystemSteps(
  TsmContext c,
  TsmArgs a,
  List<TsmInstallStep> steps, {
  required String done,
}) async {
  if (a.flag('plan')) {
    for (final step in steps) {
      c.io.outln(step.toString());
    }
    return TsmExit.ok;
  }
  if (currentUid() != 0) {
    c.io.err.writeln(
      'tsm: run it as root (sudo), or give --plan to see the steps',
    );
    return TsmExit.of('denied');
  }
  final failed = await tsmRunInstallSteps(steps, say: c.io.err.writeln);
  if (failed != null) {
    c.io.err.writeln('tsm: $failed');
    return TsmExit.of('internal');
  }
  c.io.outln(done);
  return TsmExit.ok;
}

/// `tsm install [--service EXE] [--app EXE] [--no-login] [--plan]`: the
/// service installed on its own for this user, started at login.
Future<int> _userInstall(TsmContext c, TsmArgs a) async {
  final env = c.io.environment;
  final os = Platform.operatingSystem;
  final exe = Platform.isWindows ? '.exe' : '';
  final source =
      a.option('service') ??
      env['TSM_SERVICE'] ??
      _beside(c, 'tom_secrets_service$exe');
  if (source == null) {
    c.io.err.writeln(
      'tsm: no service executable: $tsmFromSource; give '
      '--service or TSM_SERVICE',
    );
    return TsmExit.of('not_found');
  }
  if (!await File(source).exists()) {
    c.io.err.writeln('tsm: no service executable at $source');
    return TsmExit.of('not_found');
  }
  final directory = tomSecretsUserInstallDirectory(environment: env);
  final installed = TomSecretsUserInstall.read(environment: env);
  final target = TomSecretsUserInstall(
    directory: directory,
    version: tsmVersion,
    installed: c.io.clock().toUtc(),
    apps: installed?.apps ?? const [],
  );
  // This tsm, unless it is the installed one: the installed service admits
  // it, so the release's tsm that installed it also unlocks and stops it.
  final self = _beside(c, 'tsm$exe');
  final installing =
      self != null &&
          File(self).existsSync() &&
          !File(self).absolute.path.startsWith(
            '${Directory(directory).absolute.path}${Platform.pathSeparator}',
          )
      ? File(self).absolute.path
      : null;
  final link = '${env['HOME']}/.local/bin/tsm';
  final steps = tsmUserInstallPlan(
    serviceExecutable: source,
    target: target,
    operatingSystem: os,
    environment: env,
    login: !a.flag('no-login'),
    admits: [?a.option('app'), ?installing],
    uid: currentUid(),
    linkFree:
        Directory('${env['HOME']}/.local/bin').existsSync() &&
        (Link(link).existsSync() ||
            FileSystemEntity.typeSync(link, followLinks: false) ==
                FileSystemEntityType.notFound),
  );
  final code = await _runSteps(c, a, steps, done: 'installed in $directory');
  if (code == TsmExit.ok && !a.flag('plan')) {
    c.io.outln('it starts at login from there; tsm start starts it now');
  }
  return code;
}

/// `tsm uninstall [--plan]`: removes this user's install and its start at
/// login. A service started from it keeps running until `tsm stop`.
Future<int> _userUninstall(TsmContext c, TsmArgs a) async {
  final env = c.io.environment;
  final directory = tomSecretsUserInstallDirectory(environment: env);
  final link = Link('${env['HOME']}/.local/bin/tsm');
  final steps = tsmUserUninstallPlan(
    directory: directory,
    operatingSystem: Platform.operatingSystem,
    environment: env,
    uid: currentUid(),
    linkOurs: link.existsSync() && link.targetSync().startsWith('$directory/'),
  );
  return _runSteps(c, a, steps, done: 'uninstalled');
}

Future<int> _runSteps(
  TsmContext c,
  TsmArgs a,
  List<TsmInstallStep> steps, {
  required String done,
}) async {
  if (a.flag('plan')) {
    for (final step in steps) {
      c.io.outln(step.toString());
    }
    return TsmExit.ok;
  }
  final failed = await tsmRunInstallSteps(steps, say: c.io.err.writeln);
  if (failed != null) {
    c.io.err.writeln('tsm: $failed');
    if (Platform.isWindows) {
      c.io.err.writeln(
        'tsm: a running service holds its files: stop it (tsm stop) and run '
        'this again',
      );
    }
    return TsmExit.of('internal');
  }
  c.io.outln(done);
  return TsmExit.ok;
}

/// **[D]** `tsm invite <link>`: admits this device to a tsm server by an
/// invitation (protocol.md 6.19), through the service executable's
/// invitation mode (tsm links no post-quantum code). The server's words are
/// shown to compare with the owner's; the verification code is typed when
/// asked, never an argument; the first realm is created (`--storage`,
/// `--repository`, `--token-env`, `--realm`) or the realm the owner
/// prepared taken (`--existing-realm`), and its primary written under a new
/// master password. The server's identity key is pinned in the server pin
/// file (`servers`, source `invitation`). A device that has a primary
/// already is refused: the app's "Add a realm" adds an invited realm
/// beside it.
Future<int> tsmInvite(TsmContext c, TsmArgs a) async {
  final answerFile = a.option('import');
  final offline = a.flag('offline');
  if (answerFile != null && offline) {
    throw TsmFailure.usage(
      '--offline writes the request, --import reads the '
      'answer: one of them',
    );
  }
  final link = answerFile != null
      ? ''
      : a
            .positionalAt(
              0,
              offline
                  ? 'the invitation file (<invitation>.tsm-invite)'
                  : 'the invitation link (tsm-invite:…)',
            )
            .trim();
  if (a.positional.length > (answerFile != null ? 0 : 1)) {
    throw TsmFailure.usage(
      'only the link or file: the verification code is asked for, never '
      'given on the command line (it would stay in the shell history)',
    );
  }
  if (offline && link.startsWith('tsm-invite:')) {
    throw TsmFailure.usage(
      '--offline takes the invitation file the owner wrote '
      '(<invitation>.tsm-invite, tom_secrets_relay invitations create '
      '--file): without a connection the link alone cannot prove the '
      "server's keys",
    );
  }
  if (offline && !File(link).existsSync()) {
    throw TsmFailure.usage('no invitation file at $link');
  }
  if (answerFile != null && !File(answerFile).existsSync()) {
    throw TsmFailure.usage('no answer file at $answerFile');
  }
  if (!offline && answerFile == null && !link.startsWith('tsm-invite:')) {
    throw TsmFailure.usage('an invitation link starts with tsm-invite:');
  }
  final storage = a.option('storage') ?? 'local';
  if (!const {'local', 'github', 'object'}.contains(storage)) {
    throw TsmFailure.usage('--storage is local, github or object');
  }
  final existing = a.flag('existing-realm');
  final repository = a.option('repository');
  String? token;
  if (storage == 'github') {
    final tokenEnv = a.option('token-env');
    if (repository == null || tokenEnv == null) {
      throw TsmFailure.usage(
        '--storage github needs --repository <owner>/<name> and --token-env '
        '<VAR> (the variable holding a fine-grained token for it)',
      );
    }
    token = c.io.environment[tokenEnv]?.trim();
    if (token == null || token.isEmpty) {
      throw TsmFailure.usage(
        'the environment variable $tokenEnv holds no token',
      );
    }
  } else if (repository != null || a.option('token-env') != null) {
    throw TsmFailure.usage(
      '--repository and --token-env go with --storage '
      'github',
    );
  }
  if (existing && (a.option('storage') != null || a.option('realm') != null)) {
    throw TsmFailure.usage(
      '--existing-realm takes the realm the owner prepared: no --storage or '
      '--realm',
    );
  }
  final env = c.io.environment;
  final bootstrap = tomSecretsBootstrapPath(environment: env);
  if (await File(bootstrap).exists()) {
    // [D] A device with a primary: the running service adds the invited
    // realm beside it (protocol.md 6.15, 6.19, 6.23).
    return _inviteBesidePrimary(
      c,
      a,
      link: link,
      offline: offline,
      answerFile: answerFile,
      create: existing
          ? null
          : {
              'realm': ?a.option('realm'),
              'storage': storage,
              'repository': ?repository,
            },
      token: token,
    );
  }
  final service = await _serviceExecutable(c, a);
  if (service == null) return TsmExit.of('not_found');
  final device =
      a.option('device') ??
      Platform.localHostname.split('.').first.toLowerCase();
  final invitation = await TomSecretsServiceInvitation.start(
    executable: service,
    environment: env,
    handover: TomSecretsInvitationHandover(
      dataDirectory: tomSecretsDataDirectory(environment: env),
      link: offline ? '' : link,
      offline: offline ? File(link).absolute.path : null,
      answer: answerFile == null ? null : File(answerFile).absolute.path,
      outDirectory: a.option('out'),
      device: device,
      platform: Platform.operatingSystem,
      address: a.option('address'),
      create: existing
          ? null
          : {
              'realm': ?a.option('realm'),
              'storage': storage,
              'repository': ?repository,
              'token': ?token,
            },
    ),
  );
  try {
    final server = await invitation.server();
    c.io
      ..outln('The server of this invitation shows these words:')
      ..outln('  ${server.words}')
      ..outln('Compare them with the words the server\'s owner gave you.');
    c.io.out('Are they the same? [y/N] ');
    final same = await c.io.readLine();
    if ((same ?? '').trim().toLowerCase() != 'y') {
      c.io.err.writeln('tsm: not redeemed: the words were not confirmed');
      return TsmExit.of('denied');
    }
    if (offline) {
      for (;;) {
        final code = await c.io.readSecret(
          'Verification code (from the owner, by another channel): ',
        );
        if (code == null || code.trim().isEmpty) {
          throw TsmFailure.usage('no verification code given');
        }
        try {
          final file = await invitation.request(code.trim());
          c.io
            ..outln('the admission request is written: $file')
            ..outln(
              'give it to the server\'s owner (tom_secrets_relay invitations '
              'import); with the answer file run tsm invite --import '
              '<invitation>.tsm-admitted and type the code again',
            );
          return TsmExit.ok;
        } on TomSecretsInvitationModeException catch (e) {
          if (e.code != tomSecretsInvitationWrongCode) rethrow;
          c.io.err.writeln('tsm: the code is 8 digits or 4 words');
        }
      }
    }
    TomSecretsInvitationEnrolled? enrolled;
    while (enrolled == null) {
      final code = await c.io.readSecret(
        answerFile != null
            ? 'Verification code (the one the request was written with): '
            : 'Verification code (from the owner, by another channel): ',
      );
      if (code == null || code.trim().isEmpty) {
        throw TsmFailure.usage('no verification code given');
      }
      try {
        enrolled = await invitation.redeem(code.trim());
      } on TomSecretsInvitationModeException catch (e) {
        if (e.code != tomSecretsInvitationWrongCode) rethrow;
        if (e.reason == 'code') {
          c.io.err.writeln('tsm: the code is 8 digits or 4 words');
          continue;
        }
        c.io.err.writeln('tsm: ${e.message}');
        if (answerFile == null && (e.left ?? 0) <= 0) {
          return TsmExit.of('denied');
        }
      }
    }
    c.io.outln(
      'admitted to ${enrolled.clientName} (${enrolled.client}), realm '
      '${enrolled.realm} (${enrolled.storage})',
    );
    final password = await _newRealmPassword(c);
    final locator = await invitation.create(password);
    await TomSecretsPinFile(
      File(tomSecretsServerPinFile(environment: env)),
    ).pin(
      _locatorServer(locator),
      null,
      server.identity,
      TomSecretsPinSource.invitation,
    );
    c.io
      ..outln('the realm\'s primary is on the server: $locator')
      ..outln('the server\'s identity key is pinned (${server.words})')
      ..outln(
        'this device\'s keys for the realm are inside the primary, under the '
        'master password just set',
      );
    return TsmExit.ok;
  } on TomSecretsInvitationModeException catch (e) {
    c.io.err.writeln('tsm: ${e.code}: ${e.message}');
    return switch (e.code) {
      'service_impostor' => TsmExit.of('service_impostor'),
      'handover' => TsmExit.usage,
      'has_primary' ||
      'closed' ||
      'refused' ||
      tomSecretsInvitationWrongCode => TsmExit.of('denied'),
      _ => TsmExit.of('unavailable'),
    };
  } finally {
    await invitation.close();
  }
}

/// **[D]** `tsm invite` on a device that has a primary: the running
/// service redeems the invitation into a further realm named `--name`
/// (`invite.redeem`), writes the admission request (`--offline`,
/// `invite.admission`) or imports its answer (`--import`, `invite.import`).
/// The server's words are compared before the code is sent where the
/// server answers on its address; the code is asked for, never an argument.
Future<int> _inviteBesidePrimary(
  TsmContext c,
  TsmArgs a, {
  required String link,
  required bool offline,
  required String? answerFile,
  required Map<String, Object?>? create,
  required String? token,
}) async {
  c.adminInRealm = false;
  final name = a.option('name')?.trim();
  if (answerFile == null) {
    if (name == null) {
      throw TsmFailure.usage(
        'this device has a primary: --name gives the realm\'s local name '
        'beside it',
      );
    }
    if (!tsmIsRealmName(name)) {
      throw TsmFailure.usage(
        'a realm name is a-z, then a-z, 0-9, _ and - (at most 64): $name',
      );
    }
  }
  final address = a.option('address');
  Future<String> code(String prompt) async {
    final typed = await c.io.readSecret(prompt);
    if (typed == null || typed.trim().isEmpty) {
      throw TsmFailure.usage('no verification code given');
    }
    return typed.trim();
  }

  bool wrongCode(TomSecretsAdminException e) =>
      e.kind == 'denied' && e.details['reason'] == 'code';

  if (offline) {
    final invitation = await File(link).readAsString();
    return _withAdmin(c, (admin) async {
      for (;;) {
        final Map<String, Object?> written;
        try {
          written = await admin.inviteAdmission(
            invitation,
            code: await code(
              'Verification code (from the owner, by another channel): ',
            ),
            name: name!,
            create: create,
            token: token,
          );
        } on TomSecretsAdminException catch (e) {
          if (!wrongCode(e)) rethrow;
          c.io.err.writeln('tsm: the code is 8 digits or 4 words');
          continue;
        }
        if (!await _sameWords(c, '${written['words']}')) {
          c.io.err.writeln('tsm: nothing written: the words were not confirmed');
          return TsmExit.of('denied');
        }
        final out = Directory(a.option('out') ?? '.');
        final file = File(
          '${out.path}${Platform.pathSeparator}${written['name']}',
        );
        await file.writeAsString('${written['file']}');
        c.io
          ..outln('the admission request is written: ${file.path}')
          ..outln(
            'give it to the server\'s owner (tom_secrets_relay invitations '
            'import); with the answer file run tsm invite --import '
            '<invitation>.tsm-admitted and type the code again',
          );
        return TsmExit.ok;
      }
    });
  }
  if (answerFile != null) {
    final text = await File(answerFile).readAsString();
    return _withAdmin(c, (admin) async {
      final typed = await code(
        'Verification code (the one the request was written with): ',
      );
      final password = await _newRealmPassword(c);
      final answer = await admin.inviteImport(
        text,
        code: typed,
        password: password,
        address: address,
      );
      _invitedRealmLines(c, answer);
      return TsmExit.ok;
    });
  }
  // Online: the words compared first where the server answers on its
  // address (a link through a relay's tunnel is checked by the service
  // against the link's fingerprint, its words shown after).
  final compared = await _inviteWords(c, link, address);
  if (compared == false) {
    c.io.err.writeln('tsm: not redeemed: the words were not confirmed');
    return TsmExit.of('denied');
  }
  return _withAdmin(c, (admin) async {
    String? password;
    for (;;) {
      final typed = await code(
        'Verification code (from the owner, by another channel): ',
      );
      password ??= await _newRealmPassword(c);
      try {
        final answer = await admin.inviteRedeem(
          link,
          code: typed,
          name: name!,
          password: password,
          create: create,
          token: token,
          address: address,
        );
        _invitedRealmLines(c, answer);
        if (compared == null) {
          c.io.outln(
            'compare these words with the server\'s owner; if they differ, '
            'remove the realm (tsm realms remove $name)',
          );
        }
        return TsmExit.ok;
      } on TomSecretsAdminException catch (e) {
        if (!wrongCode(e)) rethrow;
        final left = e.details['left'];
        c.io.err.writeln(
          'tsm: wrong code${left == null ? '' : ' ($left left)'}',
        );
        if (left is int && left <= 0) return TsmExit.of('denied');
      }
    }
  });
}

void _invitedRealmLines(TsmContext c, Map<String, Object?> answer) {
  c.io
    ..outln(
      'the realm ${answer['realm']} is added beside the primary: client '
      '${answer['client']} on ${answer['server']}',
    )
    ..outln('the server\'s words: ${answer['words']}');
}

/// Whether the user confirms [words] as the server owner's; false without
/// a terminal (nothing to compare with).
Future<bool> _sameWords(TsmContext c, String words) async {
  c.io
    ..outln('The server of this invitation shows these words:')
    ..outln('  $words')
    ..outln('Compare them with the words the server\'s owner gave you.');
  c.io.out('Are they the same? [y/N] ');
  return ((await c.io.readLine()) ?? '').trim().toLowerCase() == 'y';
}

/// The server's words of the invitation [link] compared before the code
/// is sent: its identity read from the server (at [address] when given)
/// and checked against the link's fingerprint. Null where it cannot be
/// read there (a relay's tunnel): the service checks the fingerprint.
Future<bool?> _inviteWords(TsmContext c, String link, String? address) async {
  final url = Uri.tryParse(link.substring('tsm-invite:'.length));
  if (url == null || url.scheme == 'tunnel+https') return null;
  final fingerprint = url.queryParameters['k'];
  final at = address != null
      ? Uri.parse(address)
      : url.scheme.startsWith('e2e+')
      ? url.replace(scheme: url.scheme.substring('e2e+'.length))
      : url;
  final key = await _fetchServerIdentity(at);
  if (fingerprint != null && tomSecretsIdentityFingerprint(key) != fingerprint) {
    throw TsmFailure(
      TsmExit.of('service_impostor'),
      'the server at ${at.origin} is not the server the link names: nothing '
      'was sent',
    );
  }
  return _sameWords(c, tomSecretsIdentityWords(key));
}

/// The new realm's master password: from standard input with
/// `--password-stdin`, else typed twice.
Future<String> _newRealmPassword(TsmContext c) async {
  if (c.passwordFromStdin) return c.password();
  for (;;) {
    final first = await c.io.readSecret('New master password for the realm: ');
    if (first == null || first.isEmpty) {
      throw TsmFailure.usage('no master password given');
    }
    final again = await c.io.readSecret('The same again: ');
    if (again == first) return first;
    c.io.err.writeln('tsm: the two passwords differ; again');
  }
}

/// The server a `tsm:` locator names, the server pin's host:
/// `https://<host>[:<port>]`, through a tunnel
/// `tunnel+https://<relay>/<server>`, or behind a third-party tunnel
/// `e2e+https://<host>` (the locator without its client, realm and vault).
String _locatorServer(String locator) {
  final parts = locator.substring('tsm:'.length).split('/');
  return parts.sublist(0, parts.length - 3).join('/');
}

/// **[D]** `tsm vaults [list] [--json]`,
/// `tsm vaults move <store> <locator> [--identity B64] [--words W] [--token-env VAR] [--remove-old]`
/// and `tsm vaults drop-copy <locator>`: the vaults the service serves with their
/// backend, a further vault moved to another backend (`vault.relocate`,
/// protocol.md 6.4) and the old copy removed (`vault.dropCopy`), behind
/// the master password as `tsm settings set` asks for it.
///
/// A `tsm:` target's server identity key is read from the server
/// (`GET /v1/identity`, behind a third-party tunnel too, never through a
/// relay's tunnel: there `--identity` gives
/// it, checked against the fingerprint the locator names); its words are
/// computed here and compared with `--words` or, at a terminal, by the
/// user, before anything is sent to the service. The old copy is removed
/// only after the user confirmed (`--remove-old`, or yes at the terminal);
/// otherwise it stays for `tsm vaults drop-copy`.
Future<int> tsmVaults(TsmContext c, TsmArgs a) async {
  final action = a.positional.isEmpty ? 'list' : a.positional.first;
  switch (action) {
    case 'list':
      return _withAdmin(c, (admin) async {
        final report = await admin.request('status');
        final stores = (report['stores'] as List? ?? const []).cast<Map>();
        if (a.flag('json')) {
          _json(c, [
            for (final s in stores)
              {
                'name': s['name'],
                'state': s['state'],
                'backend': s['backend'],
                'source': s['source'],
              },
          ]);
          return TsmExit.ok;
        }
        for (final s in stores) {
          c.io.outln(
            '${s['name']}  ${s['backend'] ?? '?'}  ${s['state']}  '
            '${s['source']}',
          );
        }
        return TsmExit.ok;
      });
    case 'move':
      final store = a.positionalAt(1, 'the store to move');
      final location = a.positionalAt(2, 'the locator it moves to');
      final kind = tsmVaultBackendOf(location);
      if (kind == null) {
        throw TsmFailure.usage(
          'a vault locator starts with file:, github: or tsm:, not '
          '"$location"',
        );
      }
      final identityOption = a.option('identity')?.trim();
      final words = a.option('words')?.trim();
      String? serverIdentity;
      if (kind == 'tsm') {
        serverIdentity = await _tsmServerIdentity(
          c,
          location,
          identityOption,
          words,
        );
      } else if (identityOption != null || words != null) {
        throw TsmFailure.usage('--identity and --words go with a tsm: target');
      }
      final tokenEnv = a.option('token-env')?.trim();
      String? token;
      if (tokenEnv != null) {
        if (kind != 'github') {
          throw TsmFailure.usage('--token-env goes with a github: target');
        }
        token = c.io.environment[tokenEnv]?.trim();
        if (token == null || token.isEmpty) {
          throw TsmFailure.usage('the environment variable $tokenEnv is empty');
        }
      }
      return _withAdmin(c, (admin) async {
        final proven = _Proven(c, admin);
        Future<Map<String, Object?>> request(
          String op,
          Map<String, Object?> fields,
        ) => proven.request(op, fields);

        final answer = await request('vault.relocate', {
          'store': store,
          'location': location,
          'keepSource': true,
          'githubToken': ?token,
          'serverIdentity': ?serverIdentity,
        });
        final previous = answer['previous'] as String?;
        c.io.outln('$store moved to $location');
        if (previous == null || answer['keptSource'] == false) {
          return TsmExit.ok;
        }
        var remove = a.flag('remove-old');
        if (!remove && c.io.stdinIsTerminal()) {
          c.io.outln('Remove the old copy at $previous? [y/N]');
          final line = (await c.io.readLine())?.trim().toLowerCase();
          remove = line == 'y' || line == 'yes';
        }
        if (!remove) {
          c.io.outln(
            'the old copy stays at $previous (tsm vaults drop-copy '
            '$previous removes it)',
          );
          return TsmExit.ok;
        }
        await request('vault.dropCopy', {'location': previous});
        c.io.outln('old copy removed: $previous');
        return TsmExit.ok;
      });
    case 'drop-copy':
      final location = a.positionalAt(1, 'the old copy\'s locator');
      return _withAdmin(c, (admin) async {
        await _Proven(
          c,
          admin,
        ).request('vault.dropCopy', {'location': location});
        c.io.outln('old copy removed: $location');
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage(
        'vaults takes list, move or drop-copy, not "$action"',
      );
  }
}

/// Admin requests behind the master password, asked once (as `tsm
/// settings set` asks it) and sealed under the connection's bundle key,
/// unless the connection claimed the service with it.
final class _Proven {
  _Proven(this.c, this.admin);

  final TsmContext c;
  final TomSecretsAdminClient admin;
  String? _password;

  /// [op] with [fields], the master password added.
  Future<Map<String, Object?>> request(
    String op,
    Map<String, Object?> fields,
  ) async {
    if (admin.claimed) return admin.request(op, fields);
    _password ??= await c.password();
    return admin.requestSealed(
      op,
      fields: fields,
      sealed: {'password': utf8.encode(_password!)},
    );
  }
}

/// The backend a vault [locator] names (`file`, `github`, `tsm`), or null
/// for anything else.
String? tsmVaultBackendOf(String locator) {
  for (final b in const ['file', 'github', 'tsm']) {
    if (locator.startsWith('$b:') && locator.length > b.length + 1) return b;
  }
  return null;
}

/// The identity key (base64) of the tsm server [location] names: [given]
/// (`--identity`), else read from the server; its words compared with
/// [words] or by the user at the terminal. Refused (a usage error, nothing
/// sent to the service) when they differ or nobody compared them.
/// **[D]** The identity key (base64) of the tsm server [location] names
/// (`tsm:<server>/<client>/<realm>/<path>`): [given], or read from it and
/// its words compared with [words] or shown to be confirmed.
Future<String> tsmServerIdentity(
  TsmContext c,
  String location,
  String? given,
  String? words, {
  String wordsOption = '--words',
}) => _tsmServerIdentity(c, location, given, words, wordsOption: wordsOption);

Future<String> _tsmServerIdentity(
  TsmContext c,
  String location,
  String? given,
  String? words, {
  String wordsOption = '--words',
}) async {
  final url = Uri.tryParse(location.substring(4));
  if (url == null || url.host.isEmpty) {
    throw TsmFailure.usage(
      'a tsm: vault is tsm:https://<server>/<client>/<realm>/<path>',
    );
  }
  final tunnel = url.scheme == 'tunnel+https';
  // R4 (protocol.md 6.22): the identity is public, read through the
  // third-party tunnel; its words are compared as for a direct server.
  final e2e = url.scheme.startsWith('e2e+');
  final List<int> key;
  if (given != null) {
    try {
      key = base64.decode(given);
    } on FormatException {
      throw TsmFailure.usage('--identity is the server key in base64');
    }
  } else if (tunnel) {
    throw TsmFailure.usage(
      'a vault through a tunnel needs --identity (the server\'s key, from '
      'its owner: tom_secrets_relay owner show)',
    );
  } else {
    key = await _fetchServerIdentity(
      e2e ? url.replace(scheme: url.scheme.substring('e2e+'.length)) : url,
    );
  }
  if (tunnel) {
    final named = url.pathSegments.isEmpty ? '' : url.pathSegments.first;
    if (tomSecretsIdentityFingerprint(key) != named) {
      throw TsmFailure.usage(
        'the key given is not the server $named the locator names',
      );
    }
  }
  final shown = tomSecretsIdentityWords(key);
  if (words != null) {
    if (!tomSecretsIdentityNamedBy(words, key)) {
      throw TsmFailure.usage(
        'the server\'s words are $shown, not the words given: nothing was '
        'moved',
      );
    }
    return base64.encode(key);
  }
  if (!c.io.stdinIsTerminal()) {
    throw TsmFailure.usage(
      'compare the server\'s words with its owner and pass them: '
      '$wordsOption $shown',
    );
  }
  c.io.outln('The server\'s words: $shown');
  c.io.outln('Are they the words its owner gave you? [y/N]');
  final line = (await c.io.readLine())?.trim().toLowerCase();
  if (line != 'y' && line != 'yes') {
    throw TsmFailure.usage('the words were not confirmed: nothing was moved');
  }
  return base64.encode(key);
}

/// `GET /v1/identity` of the server at [url]'s origin: its identity key.
Future<List<int>> _fetchServerIdentity(Uri url) async {
  final origin = url.replace(path: '/v1/identity', query: null, fragment: null);
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  try {
    final request = await client.getUrl(origin);
    final response = await request.close().timeout(const Duration(seconds: 20));
    final text = await utf8.decodeStream(response);
    if (response.statusCode != 200) {
      throw TsmFailure.usage(
        'the server at ${origin.origin} answered ${response.statusCode}',
      );
    }
    final json = jsonDecode(text);
    final identity = json is Map ? json['identity'] : null;
    if (identity is! String) {
      throw TsmFailure.usage('${origin.origin} answers no server identity');
    }
    return base64.decode(identity);
  } on SocketException catch (e) {
    throw TsmFailure.usage('${origin.origin} cannot be reached: ${e.message}');
  } on FormatException {
    throw TsmFailure.usage('${origin.origin} answers no server identity');
  } finally {
    client.close(force: true);
  }
}

/// [D] A store's mirror on GitHub as `tsm status` names it (protocol.md
/// 6.17).
String tsmMirrorNote(Map mirror) {
  final version = mirror['version'] == null ? '' : ' v${mirror['version']}';
  return switch (mirror['state']) {
    'serving' =>
      'served read-only from its mirror$version: the server '
          'cannot be reached, saves wait for it',
    'pending' => 'mirror push waiting${_because(mirror)}',
    'refused' => 'mirror refused$version${_because(mirror)}',
    'unreadable' => 'mirror not readable${_because(mirror)}',
    _ => 'mirrored$version',
  };
}

String _because(Map mirror) =>
    mirror['reason'] == null ? '' : ' (${mirror['reason']})';

/// **[D]** `tsm tenant-keys` (protocol.md 6.33): the tenant key service of
/// a client of a tsm server, as this device, a client admin: `list`,
/// `create`, `disable`, `enable`, `rotate` and `delete --yes` of a key path,
/// `trust` (an OIDC issuer, subject and audience, or an AWS account and
/// role) and `untrust`, `grant` and `revoke` of a key path and principal,
/// and `audit`: the key service's records of the realms' audits this device
/// keeps.
Future<int> tsmTenantKeys(TsmContext c, TsmArgs a) async {
  final action = a.positionalAt(
    0,
    'list, create, disable, enable, delete, rotate, trust, untrust, grant, '
    'revoke or audit',
  );
  String need(String option) =>
      a.option(option)?.trim() ??
      (throw TsmFailure.usage('tenant-keys $action takes --$option'));
  if (action == 'audit') {
    return _withAdmin(c, (admin) async {
      final stores =
          ((await admin.request('audit.stores'))['stores'] as List? ?? const [])
              .cast<Map>();
      final records = <Map>[];
      for (final store in stores) {
        final audit = '${store['audit']}';
        final answer = await admin.request('audit.store.query', {
          'audit': audit,
        });
        for (final r in (answer['records'] as List? ?? const []).cast<Map>()) {
          if ('${r['event']}'.startsWith('key_')) {
            records.add({...r, 'audit': audit});
          }
        }
      }
      if (a.flag('json')) {
        _json(c, records);
      } else if (records.isEmpty) {
        c.io.outln(
          'no key service records (the realms whose audit this '
          'device keeps)',
        );
      } else {
        for (final r in records) {
          c.io.outln(
            '${r['at'] ?? ''}  ${r['event']}  ${r['key'] ?? r['trust'] ?? ''}'
            '${r['principal'] == null ? '' : '  ${r['principal']}'}'
            '${r['device'] == null ? '' : '  ${r['device']}'}'
            '${r['requestId'] == null ? '' : '  request ${r['requestId']}'}'
            '${r['kind'] == null ? '' : '  ${r['kind']}'}',
          );
        }
      }
      return TsmExit.ok;
    });
  }
  final address = need('server');
  final client = need('client');
  String path() => a.positionalAt(1, 'the key path <realm>/<vault>/<key>');
  final Map<String, Object?> request = switch (action) {
    'list' => {'op': 'key.list'},
    'create' ||
    'disable' ||
    'enable' ||
    'rotate' => {'op': 'key.$action', 'key': path()},
    'delete' =>
      a.flag('yes')
          ? {'op': 'key.delete', 'key': path(), 'confirm': path()}
          : throw TsmFailure.usage(
              'tenant-keys delete removes the key material for good: confirm '
              'with --yes',
            ),
    'trust' => {
      'op': 'key.trust.set',
      'trust': a.option('issuer') != null
          ? {
              'id': a.positionalAt(1, 'the trust id'),
              'kind': 'oidc',
              'issuer': need('issuer'),
              'subject': need('subject'),
              'audience': need('audience'),
            }
          : {
              'id': a.positionalAt(1, 'the trust id'),
              'kind': 'aws',
              'account': need('account'),
              'role': need('role'),
            },
    },
    'untrust' => {
      'op': 'key.trust.remove',
      'id': a.positionalAt(1, 'the trust id'),
    },
    'grant' => {
      'op': 'key.grant.set',
      'key': path(),
      'principal': a.positionalAt(2, 'the principal (a trust id)'),
      'ops': a
          .positionalAt(3, 'the operations, e.g. encrypt,decrypt,read')
          .split(',')
          .map((o) => o.trim())
          .where((o) => o.isNotEmpty)
          .toList(),
    },
    'revoke' => {
      'op': 'key.grant.revoke',
      'key': path(),
      'principal': a.positionalAt(2, 'the principal (a trust id)'),
    },
    _ => throw TsmFailure.usage(
      'tenant-keys takes list, create, disable, '
      'enable, delete, rotate, trust, untrust, grant, revoke or audit',
    ),
  };
  // The request is complete before the server's words are compared.
  final identity = await _tsmServerIdentity(
    c,
    'tsm:$address/$client/realms/realm.kdbx',
    a.option('identity')?.trim(),
    a.option('words')?.trim(),
  );
  return _withAdmin(c, (admin) async {
    final answer = await _Proven(c, admin).request('serverRealm.keys', {
      'server': address,
      'client': client,
      'serverIdentity': identity,
      'request': request,
    });
    final result = (answer['keyService'] as Map?) ?? const {};
    if (a.flag('json')) {
      _json(c, result);
    } else if (action == 'list') {
      for (final k in (result['keys'] as List? ?? const []).cast<Map>()) {
        final grants = ((k['grants'] as Map?) ?? const {}).entries
            .map((g) => '${g.key}: ${(g.value as List).join(',')}')
            .join('; ');
        c.io.outln(
          '${k['key']}  ${k['state']}  version ${k['current']}'
          '${grants.isEmpty ? '' : '  ($grants)'}',
        );
      }
      for (final t in (result['trusts'] as List? ?? const []).cast<Map>()) {
        c.io.outln(
          'trust ${t['id']}: ${t['kind'] == 'oidc' ? '${t['issuer']} ${t['subject']} (audience ${t['audience']})' : '${t['account']} ${t['role']}'}',
        );
      }
    } else {
      c.io.outln(
        result.entries
            .where((e) => e.key != 'op')
            .map(
              (e) =>
                  '${e.key}: ${e.value is List ? (e.value as List).join(',') : e.value}',
            )
            .join('  '),
      );
    }
    return TsmExit.ok;
  });
}

/// **[D]** `tsm realms list|create|adopt|use-server|server-only|migrate`:
/// realms on a tsm server, a direct-access realm's repository adopted with
/// parallel access, switched to server-only, and moved between storage
/// kinds (protocol.md 6.20), as this device, a client admin of the server,
/// behind the master password.
///
/// `list`, `create`, `adopt` and `migrate` name the server (`--server`),
/// the client (`--client`) and, but for `list`, the realm (`--realm`); the
/// server's words are compared (`--words`, or at the terminal) before
/// anything is sent, as `tsm vaults move` compares them. A token is read
/// from the environment variable `--token-env` names, never the command
/// line. `migrate` states what is left behind first (the dry run) and asks
/// (or `--yes`). `use-server` and `server-only` act on the adopted
/// repository of the primary (or `--repository`); `--off` reverses them.
Future<int> tsmRealms(TsmContext c, TsmArgs a) async {
  // The command's --realm names a server's realm: the admin requests name
  // none of the device's.
  c.adminInRealm = false;
  final action = a.positional.isEmpty ? 'list' : a.positional.first;
  // [D] The device's own realms (protocol.md 6.15): without --server.
  if (a.option('server') == null &&
      const {
        'list',
        'add',
        'create',
        'remove',
        'rename',
        'default',
        'leave',
      }.contains(action)) {
    return _deviceRealms(c, a, action);
  }
  String need(String option) =>
      a.option(option)?.trim() ??
      (throw TsmFailure.usage('realms $action takes --$option'));
  String? token() {
    final env = a.option('token-env')?.trim();
    if (env == null) return null;
    final value = c.io.environment[env]?.trim();
    if (value == null || value.isEmpty) {
      throw TsmFailure.usage('the environment variable $env is empty');
    }
    return value;
  }

  Future<Map<String, Object?>> server({bool realm = true}) async {
    final address = need('server');
    final client = need('client');
    final r = realm ? need('realm') : 'realms';
    final identity = await _tsmServerIdentity(
      c,
      'tsm:$address/$client/$r/realm.kdbx',
      a.option('identity')?.trim(),
      a.option('words')?.trim(),
    );
    return {
      'server': address,
      'client': client,
      if (realm) 'realm': r,
      'serverIdentity': identity,
    };
  }

  void realmLines(Object? realms) {
    for (final r in (realms as List? ?? const []).cast<Map>()) {
      final notes = [
        if (r['parallel'] == true) 'parallel access',
        if (r['adopted'] != null) 'adopted',
        if ((r['outsideWrites'] as List?)?.isNotEmpty ?? false)
          '${(r['outsideWrites']! as List).length} outside write(s)',
      ];
      c.io.outln(
        '${r['realm']}  ${r['storage']}  ${r['mode']}  ${r['vaults']} '
        'vault(s)${r['repository'] == null ? '' : '  ${r['repository']}'}'
        '${notes.isEmpty ? '' : '  (${notes.join('; ')})'}',
      );
    }
  }

  switch (action) {
    case 'list':
      final fields = await server(realm: false);
      return _withAdmin(c, (admin) async {
        final answer = await _Proven(
          c,
          admin,
        ).request('serverRealm.list', fields);
        if (a.flag('json')) {
          _json(c, answer['realms']);
        } else {
          realmLines(answer['realms']);
        }
        return TsmExit.ok;
      });
    case 'create':
      final storage = a.option('storage')?.trim() ?? 'local';
      if (storage != 'local' && storage != 'github') {
        throw TsmFailure.usage('--storage is local or github');
      }
      final repository = a.option('repository')?.trim();
      final t = token();
      if (storage == 'github' && (repository == null || t == null)) {
        throw TsmFailure.usage(
          'a github realm takes --repository <owner/name> and --token-env',
        );
      }
      final fields = await server();
      return _withAdmin(c, (admin) async {
        final answer = await _Proven(c, admin).request('serverRealm.create', {
          ...fields,
          'storage': storage,
          'repository': ?repository,
          'token': ?t,
        });
        c.io.outln('realm ${fields['realm']} created ($storage)');
        realmLines(answer['realms']);
        return TsmExit.ok;
      });
    case 'adopt':
      final t =
          token() ??
          (throw TsmFailure.usage(
            'realms adopt takes --token-env (a fine-grained token for the '
            'repository, kept by the server)',
          ));
      final fields = await server();
      return _withAdmin(c, (admin) async {
        final answer = await _Proven(c, admin).request('serverRealm.adopt', {
          ...fields,
          'token': t,
          'repository': ?a.option('repository')?.trim(),
        });
        final heads = (answer['heads'] as List? ?? const []).cast<Map>();
        c.io.outln(
          '${answer['repository']} adopted as realm ${fields['realm']}: '
          '${heads.length} vault(s), nothing copied',
        );
        for (final h in heads) {
          c.io.outln('  ${h['vault']}');
        }
        c.io.outln(
          'each device switches with tsm realms use-server; until the realm '
          'is server-only, devices may still write the repository directly',
        );
        return TsmExit.ok;
      });
    case 'use-server':
      final repository = a.option('repository')?.trim();
      final on = !a.flag('off');
      return _withAdmin(c, (admin) async {
        final answer = await _Proven(c, admin).request(
          'serverRealm.useServer',
          {'repository': ?repository, 'on': on},
        );
        c.io.outln(
          on
              ? '${answer['repository']} is reached through ${answer['realm']} '
                    'on this device'
              : '${answer['repository']} is reached directly on this device',
        );
        return TsmExit.ok;
      });
    case 'server-only':
      final repository = a.option('repository')?.trim();
      final on = !a.flag('off');
      return _withAdmin(c, (admin) async {
        final answer = await _Proven(c, admin).request(
          'serverRealm.serverOnly',
          {'repository': ?repository, 'on': on},
        );
        if (!on) {
          c.io.outln('${answer['repository']}: parallel access allowed again');
          return TsmExit.ok;
        }
        c.io.outln(
          '${answer['repository']} is server-only: every device reaches it '
          'through the server; its tokens were removed from the primary and '
          'this device',
        );
        final revoke = (answer['revoke'] as List? ?? const []).cast<Map>();
        if (revoke.isNotEmpty) {
          c.io.outln('revoke on GitHub the access of:');
          for (final d in revoke) {
            final how = switch (d['githubAuth']) {
              'app' => 'GitHub App sign-in',
              'token' =>
                'fine-grained token'
                    '${d['githubTokenExpires'] == null ? '' : ' (until ${d['githubTokenExpires']})'}',
              _ => 'its GitHub access',
            };
            c.io.outln('  ${d['device']}: $how');
          }
        }
        return TsmExit.ok;
      });
    case 'migrate':
      final to = need('to');
      if (to != 'local' && to != 'github') {
        throw TsmFailure.usage('--to is local or github');
      }
      final repository = a.option('repository')?.trim();
      final t = token();
      if (to == 'github' && (repository == null || t == null)) {
        throw TsmFailure.usage(
          'a move to github takes --repository <owner/name> and --token-env',
        );
      }
      final fields = await server();
      return _withAdmin(c, (admin) async {
        final proven = _Proven(c, admin);
        final request = {
          ...fields,
          'storage': to,
          'repository': ?repository,
          'token': ?t,
        };
        final dry = await proven.request('serverRealm.migrate', {
          ...request,
          'dryRun': true,
        });
        final migration = (dry['migration'] as Map? ?? const {});
        final loss = (migration['loss'] as Map? ?? const {});
        c.io.outln(tsmMigrationLossText(migration, loss));
        var go = a.flag('yes');
        if (!go && c.io.stdinIsTerminal()) {
          c.io.outln('Move realm ${fields['realm']} to $to? [y/N]');
          final line = (await c.io.readLine())?.trim().toLowerCase();
          go = line == 'y' || line == 'yes';
        }
        if (!go) {
          c.io.outln('nothing was moved (--yes moves it)');
          return TsmExit.ok;
        }
        final done = await proven.request('serverRealm.migrate', request);
        c.io.outln('realm ${fields['realm']} moved to $to');
        realmLines((done['migration'] as Map?)?['realms']);
        return TsmExit.ok;
      });
    default:
      throw TsmFailure.usage(
        'realms takes list, add, create, remove, rename, default or leave '
        '(the device\'s realms), or with --server list, create, adopt; and '
        'use-server, server-only or migrate, not "$action"',
      );
  }
}

/// **[D]** `tsm realms [list]`, `tsm realms add NAME PRIMARY`,
/// `tsm realms create NAME PRIMARY`, `tsm realms remove NAME`,
/// `tsm realms rename NAME TO`, `tsm realms default NAME` and
/// `tsm realms leave NAME`: the device's realms over the service's realm
/// requests (protocol.md 6.15).
Future<int> _deviceRealms(TsmContext c, TsmArgs a, String action) async {
  String nameAt(int i, String what) {
    final name = a.positionalAt(i, what).trim();
    if (!tsmIsRealmName(name)) {
      throw TsmFailure.usage(
        'a realm name is a-z, then a-z, 0-9, _ and - (at most 64): $name',
      );
    }
    return name;
  }

  String? token() {
    final env = a.option('token-env')?.trim();
    if (env == null) return null;
    final value = c.io.environment[env]?.trim();
    if (value == null || value.isEmpty) {
      throw TsmFailure.usage('the environment variable $env is empty');
    }
    return value;
  }

  switch (action) {
    case 'list':
      return _withAdmin(c, (admin) async {
        final realms = await admin.realms();
        if (a.flag('json')) {
          _json(c, realms);
        } else {
          for (final r in realms) {
            c.io.outln(tsmRealmLine(r));
          }
        }
        return TsmExit.ok;
      });
    case 'add' || 'create':
      final name = nameAt(1, 'the realm\'s name');
      final primary = a.positionalAt(2, 'the primary\'s locator').trim();
      final t = token();
      if (action == 'add') {
        final keyFile = a.option('key-file');
        final keyBytes = keyFile == null
            ? null
            : await File(keyFile).readAsBytes();
        return _withAdmin(c, (admin) async {
          await admin.realmAdd(
            name,
            primary,
            password: await c.password(),
            keyFile: keyBytes,
            token: t,
          );
          c.io.outln('realm $name added and unlocked ($primary)');
          return TsmExit.ok;
        });
      }
      final password = await _newRealmPassword(c);
      return _withAdmin(c, (admin) async {
        final uid = await admin.realmCreate(
          name,
          primary,
          password: password,
          token: t,
        );
        c.io.outln('realm $name created and unlocked ($primary, uid $uid)');
        return TsmExit.ok;
      });
    case 'remove' || 'leave':
      final name = nameAt(1, 'the realm\'s name');
      return _withAdmin(c, (admin) async {
        final password = await c.password();
        if (action == 'remove') {
          await admin.realmRemove(name, password: password);
          c.io.outln(
            'realm $name removed from this device; its primary stays where '
            'it is',
          );
        } else {
          await admin.realmLeave(name, password: password);
          c.io.outln(
            'left the realm $name: this device\'s revocation waits for its '
            'approvers to confirm, and the realm is gone from this device',
          );
        }
        return TsmExit.ok;
      });
    case 'rename':
      final name = nameAt(1, 'the realm\'s name');
      final to = nameAt(2, 'its new name');
      return _withAdmin(c, (admin) async {
        await admin.realmRename(name, to);
        c.io.outln('realm $name is now $to (locked: unlock it with tsm '
            'unlock --realm $to)');
        return TsmExit.ok;
      });
    default: // 'default'
      final name = nameAt(1, 'the realm\'s name');
      return _withAdmin(c, (admin) async {
        final stopped = await admin.realmDefault(name);
        c.io.outln(
          stopped
              ? '$name is the default realm; the service stopped: start it '
                    'again with tsm start --unlock'
              : '$name is the default realm already',
        );
        return TsmExit.ok;
      });
  }
}

/// **[D]** One realm of `tsm realms` and `tsm status`: its name, whether it
/// is the default, its lock state, kind and primary.
String tsmRealmLine(Map<Object?, Object?> r) {
  final notes = [
    if (r['default'] == true) 'default',
    r['locked'] == true ? 'locked' : 'unlocked',
    if (r['serverMode'] == true) 'server mode',
  ];
  return '${r['name']}  ${notes.join(', ')}  ${r['kind']}  ${r['locator']}';
}

/// **[D]** What a migration leaves behind, as `tsm realms migrate` states it
/// before it asks (protocol.md 6.20).
String tsmMigrationLossText(
  Map<Object?, Object?> migration,
  Map<Object?, Object?> loss,
) {
  final vaults = migration['vaults'];
  final head = 'the newest version of each of $vaults vault(s) is copied';
  if (loss['storage'] == 'github') {
    final commits = loss['commits'];
    return '$head; the GitHub history of '
        '${commits ?? 'an uncounted number of'} commits stays in the '
        'repository but is no longer used';
  }
  final versions = loss['versions'] ?? 0;
  return '$head; the $versions older version(s) kept on the server are not '
      'carried';
}

/// **[D]** [_withAdmin] for the other command files.
Future<int> tsmWithAdmin(
  TsmContext c,
  Future<int> Function(TomSecretsAdminClient admin) run,
) => _withAdmin(c, run);

/// **[D]** [_json] for the other command files.
void tsmJson(TsmContext c, Object? value) => _json(c, value);

/// **[D]** The `state` line of `tsm status` (protocol.md 6.31), or null when
/// nothing was migrated since the last good start.
String? tsmStateLine(Map<Object?, Object?> state) {
  final from = state['migratedFrom'];
  if (from is! Map) return null;
  final service = '${from['service'] ?? ''}';
  final older = from['olderReads'] == true
      ? 'the version before still reads it'
      : 'the version before no longer reads it';
  return 'state    migrated from ${service.isEmpty ? 'a state before state versions' : service}'
      '${from['at'] == null ? '' : ' at ${from['at']}'}; $older; '
      '${from['backups']} backup(s) kept until the next good start '
      '(tsm state rollback goes back)';
}

/// **[D]** [_serviceExecutable] for the other command files.
Future<String?> tsmServiceExecutable(TsmContext c, TsmArgs a) =>
    _serviceExecutable(c, a);
