// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The conformance runner of the Dart client (tom_secrets_client).
//
// Reads one case per line on standard input,
//   {"case": name, "runtimeDir": dir, "action": {...}}
// runs its action with the library against the service in runtimeDir, and
// writes one canonical result line per case on standard output,
//   {"case": name, "result": {...}}
// (keys sorted, compact). conformance/README.md defines the actions and the
// result shapes every runner writes.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/tom_secrets_client.dart';

Future<void> main() async {
  final lines = stdin.transform(utf8.decoder).transform(const LineSplitter());
  await for (final line in lines) {
    if (line.trim().isEmpty) continue;
    final request = jsonDecode(line) as Map<String, Object?>;
    final result = await _runCase(
      request['runtimeDir']! as String,
      (request['action']! as Map).cast<String, Object?>(),
      (request['environment'] as Map? ?? const {}).cast<String, String>(),
    );
    stdout.writeln(_canonical({'case': request['case'], 'result': result}));
    await stdout.flush();
  }
}

Future<Map<String, Object?>> _runCase(
  String runtimeDir,
  Map<String, Object?> action,
  Map<String, String> environment,
) async {
  final options = (action['client'] as Map? ?? const {})
      .cast<String, Object?>();
  final client = TomSecretsClient(
    clientName: 'conformance-runner',
    clientToken: options['clientToken'] as String?,
    environment: {
      ...Platform.environment,
      'TSM_RUNTIME_DIR': runtimeDir,
      ...environment,
    },
    connectTimeout: const Duration(seconds: 5),
    retryWindow: options['retryWindowMs'] is int
        ? Duration(milliseconds: options['retryWindowMs']! as int)
        : tomSecretsDefaultRetryWindow,
  );
  try {
    return await _run(client, action);
  } finally {
    await client.close();
  }
}

Future<Map<String, Object?>> _run(
  TomSecretsClient client,
  Map<String, Object?> action,
) async {
  switch (action['do']) {
    case 'parse':
      return _guard(() async {
        final realms = action['realms'] == true;
        final r = TomSecretReference.parse(
          action['ref']! as String,
          realms: realms,
        );
        if (action['canonicalOnly'] == true) return {'canonical': r.canonical};
        return {'parsed': _shape(r, realms: realms), 'canonical': r.canonical};
      });
    case 'format':
      return _guard(() async {
        final r = _fromShape(
          (action['parsed']! as Map).cast<String, Object?>(),
        );
        return {'formatted': TomSecretReference.format(r)};
      });
    case 'connect':
      return _guard(() async {
        await client.open();
        final w = client.welcome!;
        return {
          'welcome': {
            'host': w.host,
            'platform': w.platform,
            'features': w.features.toList()..sort(),
          },
        };
      });
    case 'get':
      final progress = <Map<String, Object?>>[];
      final result = await _guard(() async {
        final v = await client.get(
          action['ref']! as String,
          field: action['field'] as String?,
          dimensions: (action['dimensions'] as Map?)?.cast<String, String>(),
          wait: action['wait'] as bool? ?? true,
          timeout: _ms(action['timeoutMs']),
          wantClientToken: action['wantClientToken'] as bool? ?? false,
          waitOnRateLimit: action['waitOnRateLimit'] as bool? ?? false,
          onProgress: (p) => progress.add(_progress(p)),
        );
        return {'value': _value(v)};
      });
      return {...result, if (progress.isNotEmpty) 'progress': progress};
    case 'getMany':
      final progress = <Map<String, Object?>>[];
      final result = await _guard(() async {
        final results = await client.getMany(
          [
            for (final r in (action['refs']! as List).cast<Map>())
              TomSecretRequest(
                r['ref']! as String,
                field: r['field'] as String?,
                dimensions: (r['dimensions'] as Map?)?.cast<String, String>(),
              ),
          ],
          wait: action['wait'] as bool? ?? true,
          timeout: _ms(action['timeoutMs']),
          onProgress: (p) => progress.add(_progress(p)),
        );
        return {
          'results': [
            for (final r in results)
              r.value != null
                  ? {'value': _value(r.value!)}
                  : {'error': _error(r.error!)},
          ],
        };
      });
      return {...result, if (progress.isNotEmpty) 'progress': progress};
    case 'getFile':
      return _guard(() async {
        final f = await client.getFile(
          action['ref']! as String,
          field: action['field'] as String?,
        );
        final out = {
          'file': {
            'name': f.name,
            'size': f.size,
            'base64': base64.encode(f.bytes),
          },
        };
        f.dispose();
        return out;
      });
    case 'resolveProfile':
      return _guard(() async {
        final plan = await client.resolveProfile(
          action['profile']! as String,
          dims: (action['dims'] as Map?)?.cast<String, String>() ?? const {},
        );
        return {'plan': _plan(plan)};
      });
    case 'loadProfile':
      return _guard(() async {
        final loaded = await client.loadProfile(
          action['profile']! as String,
          dims: (action['dims'] as Map?)?.cast<String, String>() ?? const {},
        );
        final out = {
          'plan': _plan(loaded.plan),
          'results': [
            for (final r in loaded.results)
              r.value != null
                  ? {'value': _value(r.value!)}
                  : {'error': _error(r.error!)},
          ],
        };
        loaded.dispose();
        return out;
      });
    case 'matchFile':
      final progress = <Map<String, Object?>>[];
      final result = await _guard(() async {
        final found = await client.matchFile(
          action['fileKey']! as String,
          userName: action['userName'] as String?,
          pick: action['pick'] as bool? ?? false,
          onProgress: (p) => progress.add(_progress(p)),
        );
        return {
          'candidates': [
            for (final c in found)
              {
                'entryId': c.entryId,
                'title': c.title,
                'userName': c.userName,
                'matchedUrl': c.matchedUrl,
                'hasTotp': c.hasTotp,
              },
          ],
        };
      });
      return {...result, if (progress.isNotEmpty) 'progress': progress};
    case 'proposeFile':
      return _guard(() async {
        final known = await client.proposeFile(
          fileKey: action['fileKey']! as String,
          title: action['title']! as String,
          password: action['password']! as String,
          userName: action['userName'] as String? ?? '',
          toModify: action['toModify'] as bool? ?? false,
        );
        return {
          'accepted': {'known': known},
        };
      });
    case 'generate':
      final progress = <Map<String, Object?>>[];
      final result = await _guard(() async {
        final g = await client.generate(
          action['ref']! as String,
          kind: action['kind']! as String,
          purpose: action['purpose']! as String,
          params:
              (action['params'] as Map?)?.cast<String, Object?>() ?? const {},
          dimensions: (action['dimensions'] as Map?)?.cast<String, String>(),
          replace: action['replace'] as bool? ?? false,
          wait: action['wait'] as bool? ?? true,
          timeout: switch (action['timeoutMs']) {
            final int ms => Duration(milliseconds: ms),
            _ => null,
          },
          onProgress: (p) => progress.add(_progress(p)),
        );
        return {
          'generated': {
            'ref': g.ref,
            'store': g.store,
            'uuid': g.uuid,
            'replaced': g.replaced,
            if (g.publicHalf case final p?)
              'public': {'format': p.format, 'value': p.value},
          },
        };
      });
      return {...result, if (progress.isNotEmpty) 'progress': progress};
    case 'request':
      return _guard(() async {
        final r = await client.request(
          action['ref']! as String,
          fields: [
            for (final f in (action['fields']! as List).cast<Map>())
              TomSecretRequestedField(
                f['name']! as String,
                kind: TomSecretRequestedFieldKind.values.byName(
                  f['kind'] as String? ?? 'secret',
                ),
                label: f['label'] as String?,
                hint: f['hint'] as String?,
              ),
          ],
          purpose: action['purpose']! as String,
          dimensions: (action['dimensions'] as Map?)?.cast<String, String>(),
        );
        return {
          'requested': {
            'ref': r.ref,
            'store': r.store,
            'uuid': r.uuid,
            'link': r.link,
            'existed': r.existed,
          },
        };
      });
    case 'entryState':
      return _guard(() async {
        final s = await client.entryState(
          action['ref']! as String,
          fields: (action['fields'] as List?)?.cast<String>(),
        );
        return {
          'state': {
            'ref': s.ref,
            'store': s.store,
            'uuid': s.uuid,
            'fields': s.fields,
            if (s.requested case final r?)
              'requested': {
                'program': r.program,
                'client': ?r.client,
                'purpose': r.purpose,
              },
          },
        };
      });
    case 'fingerprint':
      return _guard(() async {
        final results = await client.fingerprints([
          for (final r in (action['refs']! as List).cast<Map>())
            TomSecretRequest(
              r['ref']! as String,
              field: r['field'] as String?,
              dimensions: (r['dimensions'] as Map?)?.cast<String, String>(),
            ),
        ], context: action['context']! as String);
        return {
          'fingerprints': [
            for (final r in results)
              if (r.error case final e?)
                {
                  'error': {'kind': e.kind.wireName, 'reason': ?e.reason},
                }
              else
                {
                  'ref': r.value!.reference,
                  'fingerprint': r.value!.fingerprint,
                  'store': r.value!.store,
                  'uuid': r.value!.uuid,
                  'revision': r.value!.version.revision,
                },
          ],
        };
      });
    case 'compareFingerprint':
      return _guard(() async {
        final candidate = action['candidateBase64'] is String
            ? base64.decode(action['candidateBase64']! as String)
            : action['candidate']! as String;
        final r = await client.compareFingerprint(
          action['ref']! as String,
          context: action['context']! as String,
          candidate: candidate,
        );
        return {
          'compared': {
            'same': r.same,
            'fingerprint': r.fingerprint.fingerprint,
            'revision': r.fingerprint.version.revision,
          },
        };
      });
    case 'config':
      return _guard(() async {
        final c = await client.config(action['ref']! as String);
        return {
          'config': {
            'ref': c.ref,
            'store': c.store,
            'uuid': c.uuid,
            'fields': c.fields,
            'revision': c.version.revision,
          },
        };
      });
    case 'vaults':
      return _guard(() async {
        final vaults = await client.vaults(realm: action['realm'] as String?);
        return {
          'vaults': [
            for (final v in vaults)
              {
                'store': v.store,
                'kind': v.kind,
                'dimensions': v.dimensions,
                'securityProfile': v.securityProfile,
              },
          ],
        };
      });
    case 'rekeyFile':
      return _guard(() async {
        final entries = await client.rekeyFile(
          action['fromKey']! as String,
          action['toKey']! as String,
        );
        return {'entries': entries};
      });
    case 'concurrent':
      final actions = (action['actions']! as List).cast<Map>();
      final results = await Future.wait([
        for (final a in actions) _run(client, a.cast<String, Object?>()),
      ]);
      return {'results': results};
    case 'sequence':
      final steps = <Map<String, Object?>>[];
      for (final a in (action['actions']! as List).cast<Map>()) {
        final step = a.cast<String, Object?>();
        if (step['do'] == 'pause') {
          await Future<void>.delayed(_ms(step['ms'])!);
          continue;
        }
        steps.add(await _run(client, step));
      }
      return {'steps': steps};
    default:
      return {'unsupportedAction': action['do']};
  }
}

Map<String, Object?> _plan(TomSecretsEnvPlan plan) => {
  'profile': plan.profile,
  'dimensions': plan.dimensions,
  'digest': plan.digest,
  'variables': [
    for (final v in plan.variables)
      {
        'name': v.name,
        'reference': v.reference,
        'delivery': v.delivery.wireName,
      },
  ],
};

Duration? _ms(Object? ms) => ms is int ? Duration(milliseconds: ms) : null;

Future<Map<String, Object?>> _guard(
  Future<Map<String, Object?>> Function() body,
) async {
  try {
    return await body();
  } on TomSecretsClientException catch (e) {
    return {'error': _error(e)};
  }
}

Map<String, Object?> _error(TomSecretsClientException e) => {
  'kind': e.kind.wireName,
  if (e.reason != null) 'reason': e.reason,
};

Map<String, Object?> _progress(TomSecretsProgress p) => {
  'pending': p.pending.name,
  if (p.approvalCode != null) 'approvalCode': p.approvalCode,
};

Map<String, Object?> _value(TomSecretValue v) {
  var textRefused = false;
  String? text;
  try {
    text = v.text;
  } on StateError {
    textRefused = true;
  }
  final out = <String, Object?>{
    'encoding': v.encoding.name,
    'base64': base64.encode(v.bytes),
    'text': ?text,
    if (textRefused) 'textRefused': true,
    'entry': {
      'store': v.entry.store,
      'uuid': v.entry.uuid,
      'source': v.entry.source.name,
      'fetchedAtMs': v.entry.fetchedAt.millisecondsSinceEpoch,
      'realm': ?v.entry.realm,
    },
    'bound': v.bound,
    'version': {
      'modifiedMs': v.version.modified.millisecondsSinceEpoch,
      'revision': v.version.revision,
    },
    if (v.expires != null) 'expiresMs': v.expires!.millisecondsSinceEpoch,
    'clientToken': ?v.clientToken,
    // The printable form shows *** and never the value (README, Results);
    // a value that occurs in the reference itself cannot be told apart.
    'masked':
        v.toString().contains('***') &&
        (text == null ||
            v.reference.contains(text) ||
            !v.toString().contains(text)),
  };
  v.dispose();
  return out;
}

Map<String, Object?> _shape(TomSecretReference r, {bool realms = false}) => {
  'qualifiers': [
    for (final q in r.qualifiers) {'dimension': q.dimension, 'value': q.value},
  ],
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
  if (realms) ...{'realm': r.realm, 'realmGiven': r.realmGiven},
};

TomSecretReference _fromShape(Map<String, Object?> m) {
  final t = (m['target']! as Map).cast<String, Object?>();
  return TomSecretReference(
    qualifiers: [
      for (final q in (m['qualifiers']! as List).cast<Map>())
        TomSecretBinding(q['dimension']! as String, q['value']! as String),
    ],
    target: switch (t['kind']) {
      'key' => TomSecretKeyTarget(t['key']! as String),
      'uuid' => TomSecretUuidTarget(
        t['store']! as String,
        t['uuid']! as String,
      ),
      _ => TomSecretPathTarget(
        t['store']! as String,
        (t['segments']! as List).cast<String>(),
      ),
    },
    field: m['field'] as String? ?? tomSecretsDefaultField,
    realm: m['realm'] as String?,
  );
}

/// Compact JSON with every object's keys sorted.
String _canonical(Object? value) => jsonEncode(_sorted(value));

Object? _sorted(Object? value) => switch (value) {
  Map m => {
    for (final k in (m.keys.cast<String>().toList()..sort())) k: _sorted(m[k]),
  },
  List l => [for (final v in l) _sorted(v)],
  _ => value,
};
