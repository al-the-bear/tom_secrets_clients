// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The conformance runner of the Dart function library (tom_secrets_provider's
// gateway.dart and bundle.dart, protocol.md 6.30).
//
// Reads one case of the gateway table per line on standard input,
//   {"case": name, "runtimeDir": dir, "action": {...}, "gateway": {...}}
// runs its action against the fake gateway and KMS the driver started, and
// writes one canonical result line per case on standard output,
//   {"case": name, "result": {...}}
// conformance/README.md defines the actions and the result shapes.

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_provider/bundle.dart';
import 'package:tom_secrets_provider/gateway.dart';

Future<void> main() async {
  final lines = stdin.transform(utf8.decoder).transform(const LineSplitter());
  await for (final line in lines) {
    if (line.trim().isEmpty) continue;
    final request = jsonDecode(line) as Map<String, Object?>;
    final action = (request['action']! as Map).cast<String, Object?>();
    final gateway = (request['gateway']! as Map).cast<String, Object?>();
    final result = switch (action['do']) {
      'gateway' => await _gateway(action, gateway),
      'bundle' => await _bundle(
        action,
        gateway,
        request['runtimeDir']! as String,
      ),
      final other => {
        'error': {'kind': 'unsupported', 'reason': '$other'},
      },
    };
    stdout.writeln(_canonical({'case': request['case'], 'result': result}));
    await stdout.flush();
  }
}

Map<String, Object?> _error(String kind, String? reason) => {
  'error': {'kind': kind, 'reason': ?reason},
};

Map<String, Object?> _value(String text, String version) => {
  'text': text,
  'version': version,
};

/// One client from the environment a function would have, with a
/// Kubernetes proof whose token carries the session's binding; the calls in
/// order.
Future<Map<String, Object?>> _gateway(
  Map<String, Object?> action,
  Map<String, Object?> gateway,
) async {
  final client = TomSecretsGatewayClient.fromEnvironment(
    environment: {
      'TSM_GATEWAY': gateway['url']! as String,
      'TSM_GATEWAY_GROUP': gateway['group']! as String,
      'TSM_GROUP_APPROVERS': jsonEncode(gateway['approvers']),
    },
    proof: (binding) async => {'kind': 'kubernetes', 'jwt': 'demo.$binding'},
  );
  final results = <Object?>[];
  try {
    for (final c in (action['calls']! as List).cast<Map<String, Object?>>()) {
      final refresh = c['refresh'] == true;
      try {
        if (c['get'] case final String ref) {
          final v = await client.get(
            ref,
            field: c['field'] as String?,
            refresh: refresh,
          );
          results.add(_value(v.text, v.version));
        } else {
          final refs = [
            for (final r in (c['getMany']! as List).cast<Map>())
              (r['ref']! as String, r['field'] as String?),
          ];
          final values = await client.getMany(refs, refresh: refresh);
          results.add({
            'values': [
              for (final v in values)
                if (v is TomSecretsGatewayValue)
                  _value(v.text, v.version)
                else
                  _error((v as TomSecretsGatewayException).kind, v.reason),
            ],
          });
        }
      } on TomSecretsGatewayException catch (e) {
        results.add(_error(e.kind, e.reason));
      }
    }
  } finally {
    client.close();
  }
  return {'results': results};
}

/// The bundle in the runtime directory, its data key unwrapped at the fake
/// KMS with the function's environment.
Future<Map<String, Object?>> _bundle(
  Map<String, Object?> action,
  Map<String, Object?> gateway,
  String runtimeDir,
) async {
  final kms = (gateway['kms']! as Map).cast<String, String>();
  try {
    final bundle = await TomSecretsBundle.openFile(
      '$runtimeDir/${action['file']}',
      environment: (gateway['environment']! as Map).cast<String, String>(),
      // AWS and Google Cloud at the fake; an Azure key names its vault.
      endpoint: Uri.parse(kms['aws']!),
    );
    return {
      'subject': bundle.subject,
      'values': [
        for (final ref in (action['refs']! as List).cast<String>())
          _value(bundle.value(ref).text, bundle.value(ref).version),
      ],
    };
  } on TomSecretsBundleException catch (e) {
    return _error(e.code, null);
  }
}

/// [value] as canonical JSON: members sorted, no whitespace.
String _canonical(Object? value) {
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return '{${keys.map((k) => '${jsonEncode(k)}:${_canonical(value[k])}').join(',')}}';
  }
  if (value is List) return '[${value.map(_canonical).join(',')}]';
  return jsonEncode(value);
}
