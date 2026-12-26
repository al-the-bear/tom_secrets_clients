// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The conformance suite's fake network gateway and fake KMS (protocol.md
/// 6.30): what a function library meets where no secrets service runs.
///
/// - The gateway speaks HTTPS with a throwaway demo certificate. It answers
///   `POST /v1/session` with a session signed by a demo composite identity
///   key (ML-DSA-65 + Ed25519, made at each start), whose member statement a
///   demo approver key signed, and `POST /v1/client` (`get`, `getMany`) for
///   the sessions it gave. The script makes it answer wrongly on cue.
/// - The KMS (plain HTTP on loopback) answers AWS KMS `Decrypt`, Google
///   Cloud KMS `:decrypt` and Azure Key Vault `unwrapkey` for the bundles it
///   sealed into the runtime directory, and the identity endpoints a
///   function reaches them with (the metadata server, the managed identity).
///
/// Demo keys and values only; never deployed.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as cg;
import 'package:tom_core_pqc/tom_core_pqc.dart'
    show TomPqcIdentitySigningKey, TomPqcServerIdentity;
import 'package:tom_secrets_age/tom_secrets_age.dart';

/// The group the gateway serves.
const fakeGatewayGroup = 'web-api';

/// The subject every session names (a Kubernetes proof's).
const fakeGatewaySubject = 'k8s:demo/fn/web-api';

/// The access key id the fake AWS KMS accepts.
const fakeAwsAccessKeyId = 'AKIADEMOFUNCTION0001';

/// The token the metadata server hands out and Cloud KMS accepts.
const fakeGcpToken = 'demo-gcp-token';

/// The token the managed identity hands out and Key Vault accepts.
const fakeAzureToken = 'demo-azure-token';

/// The AWS key the fake seals under.
const fakeAwsKey = 'arn:aws:kms:eu-central-1:111122223333:key/demo-bundle';

/// The Google Cloud key the fake seals under.
const fakeGcpKey =
    'projects/acme-demo/locations/europe-west3/keyRings/tsm/cryptoKeys/bundle';

/// The Azure key version the fake seals under.
const fakeAzureVersion = 'v1';

/// The values the gateway serves: `<ref>` or `<ref>#<field>` → value and
/// version. Anything else is refused (`denied`, `approval_needed`).
const fakeGatewayValues = <String, (String, String, String)>{
  'team/Api/Token': ('demo-api-token', '2026-12-24T10:00:00Z', 'r1'),
  'team/Db/Main#UserName': ('demo-user', '2026-12-20T08:00:00Z', 'r2'),
};

/// The values every bundle holds: reference → value and version.
const fakeBundleValues = <String, (String, String)>{
  'team/Api/Token': ('demo-bundle-token', '2026-12-20T08:00:00Z r1'),
  'team/Db/Main#UserName': ('demo-bundle-user', '2026-12-21T09:30:00Z r2'),
};

/// The subject every bundle names.
const fakeBundleSubject = 'pipeline:demo/deploy';

/// The fake gateway and KMS, started from a case's script:
///
/// - `statement`: `approver` (default), `stranger` (signed by a key the
///   client does not trust), `unsigned` (no signature);
/// - `member`: `active` (default) or `removed`;
/// - `tls`: `own` (default) or `other` (the session signed for another
///   certificate);
/// - `session`: `valid` (default) or `expired`;
/// - `signature`: `own` (default) or `other` (the identity signed another
///   token);
/// - `forgetAfterCalls`: after that many client calls answered, the gateway
///   forgets every session (as after a restart);
/// - `restartAfterCalls` (with `downMs`, default 1000): after that many
///   client calls answered, the gateway stops listening for `downMs` (its
///   port refuses), forgets every session and listens again on the same
///   port, as a member restarted in a rolling update (protocol.md 6.31);
/// - `bundles`: `[{file, provider (aws|gcp|azure), expiresIn (seconds,
///   negative: expired), tamper}]`, sealed into the runtime directory;
/// - `kmsRefuse`: the KMS refuses every unwrap.
final class FakeGateway {
  FakeGateway._(this._script, this._directory);

  final Map<String, Object?> _script;
  final String _directory;
  late HttpServer _gateway;
  late final SecurityContext _context;
  late final HttpServer _kms;
  late final TomPqcIdentitySigningKey _identity;
  late final TomSecretsApproverKey _approver;
  late final TomSecretsApproverKey _stranger;
  late final String _tls;
  final Set<String> _tokens = {};
  int _sessions = 0;
  int _clientCalls = 0;
  final List<Map<String, Object?>> _received = [];
  final List<Map<String, Object?>> _kmsCalls = [];
  final Map<String, List<int>> _keys = {}; // wrapped|binding → answer
  final Random _random = Random.secure();

  /// Starts both servers and seals the script's bundles into [directory].
  static Future<FakeGateway> start({
    required String directory,
    required Map<String, Object?> script,
    required String certificate,
    required String privateKey,
  }) async {
    final g = FakeGateway._(script, directory);
    g._identity =
        await const TomPqcServerIdentity().generate()
            as TomPqcIdentitySigningKey;
    g._approver = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 1),
      List.filled(32, 2),
    );
    g._stranger = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 3),
      List.filled(32, 4),
    );
    final cert = File(certificate).readAsStringSync();
    final context = SecurityContext()
      ..useCertificateChainBytes(utf8.encode(cert))
      ..usePrivateKeyBytes(utf8.encode(File(privateKey).readAsStringSync()));
    final der = base64.decode(
      RegExp(
        r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----',
      ).firstMatch(cert)!.group(1)!.replaceAll(RegExp(r'\s'), ''),
    );
    g._tls = crypto.sha256.convert(der).toString();
    g._context = context;
    g._gateway = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    g._kms = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    g._gateway.listen(g._handleGateway);
    g._kms.listen(g._handleKms);
    for (final b in (script['bundles'] as List? ?? const [])) {
      await g._sealBundle((b as Map).cast<String, Object?>());
    }
    return g;
  }

  String get _kmsUrl => 'http://127.0.0.1:${_kms.port}';

  /// What a runner needs: the gateway, its group and approver keys, the
  /// KMS endpoints and the environment a function would have.
  Map<String, Object?> info() => {
    'url': 'https://127.0.0.1:${_gateway.port}',
    'group': fakeGatewayGroup,
    'approvers': [_approver.publicKey.toJson()],
    'kms': {'aws': '$_kmsUrl/', 'gcp': '$_kmsUrl/', 'azure': _kmsUrl},
    'environment': {
      'AWS_ACCESS_KEY_ID': fakeAwsAccessKeyId,
      'AWS_SECRET_ACCESS_KEY': 'demo-secret-access-key',
      'AWS_SESSION_TOKEN': 'demo-session-token',
      'AWS_REGION': 'eu-central-1',
      'GCE_METADATA_HOST': '127.0.0.1:${_kms.port}',
      'IDENTITY_ENDPOINT': '$_kmsUrl/identity',
      'IDENTITY_HEADER': 'demo-identity-header',
    },
  };

  /// Everything received: the gateway's requests as `{path, message}`
  /// (`invalid` for a body that is no JSON object), the KMS calls.
  Map<String, Object?> record() => {
    'connections': _sessions,
    'received': _received,
    'kms': _kmsCalls,
  };

  /// Stops listening for the script's `downMs`, forgets every session and
  /// listens again on the same port.
  Future<void> _restart() async {
    final port = _gateway.port;
    await _gateway.close();
    _tokens.clear();
    await Future<void>.delayed(
      Duration(milliseconds: _script['downMs'] as int? ?? 1000),
    );
    _gateway = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      port,
      _context,
    );
    _gateway.listen(_handleGateway);
  }

  Future<void> stop() async {
    await _gateway.close(force: true);
    await _kms.close(force: true);
  }

  // ------------------------------------------------------------------------
  // The gateway
  // ------------------------------------------------------------------------

  Future<void> _handleGateway(HttpRequest request) async {
    final text = await utf8.decodeStream(request);
    Map<String, Object?>? body;
    try {
      final json = jsonDecode(text);
      if (json is Map<String, Object?>) body = json;
    } on FormatException {
      body = null;
    }
    final path = request.uri.path;
    _received.add(
      body == null
          ? {
              'path': path,
              'invalid': text.length > 200 ? text.substring(0, 200) : text,
            }
          : {'path': path, 'message': body},
    );
    var status = 200;
    Map<String, Object?> answer;
    if (body == null) {
      status = 400;
      answer = _error('malformed', 'not a JSON object', 'format');
    } else if (path == '/v1/session' && request.method == 'POST') {
      (status, answer) = await _session(body);
    } else if (path == '/v1/client' && request.method == 'POST') {
      (status, answer) = _client(body, request.headers.value('authorization'));
      final restart = _script['restartAfterCalls'];
      if (restart is int && _clientCalls == restart && status == 200) {
        // The answer goes out on a connection that is not kept; then the
        // gateway restarts.
        request.response.persistentConnection = false;
        request.response.done.then((_) => _restart()).ignore();
      }
    } else {
      status = 404;
      answer = _error('malformed', 'no such path', 'path');
    }
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(answer));
    await request.response.close();
  }

  static Map<String, Object?> _error(
    String kind,
    String message,
    String reason,
  ) => {
    'op': 'error',
    'kind': kind,
    'message': message,
    'details': {'reason': reason},
  };

  Future<(int, Map<String, Object?>)> _session(Map<String, Object?> b) async {
    final nonceText = b['nonce'];
    final proof = b['proof'];
    if (b['op'] != 'gateway.auth' || nonceText is! String || proof is! Map) {
      return (400, _error('malformed', 'not a gateway.auth', 'format'));
    }
    final List<int> nonce;
    try {
      nonce = base64.decode(nonceText);
    } on FormatException {
      return (400, _error('malformed', 'the nonce is no base64', 'format'));
    }
    // The proof is bound to this session: a Kubernetes token whose
    // audience-bound part the fake takes to be `demo.<binding>`.
    final binding = tomSecretsGatewayBinding(fakeGatewayGroup, nonce);
    if (nonce.length != 32 ||
        proof['kind'] != 'kubernetes' ||
        proof['jwt'] != 'demo.$binding') {
      return (401, _error('denied', 'the proof does not hold', 'proof'));
    }
    _sessions++;
    final token = 'demo-session-$_sessions';
    _tokens.add(token);
    final expired = _script['session'] == 'expired';
    final expires = DateTime.now().toUtc().add(
      expired ? const Duration(minutes: -1) : const Duration(minutes: 15),
    );
    final signedTls = _script['tls'] == 'other'
        ? crypto.sha256.convert(utf8.encode('another certificate')).toString()
        : _tls;
    final publicKey = _identity.publicKey;
    final statementBy = _script['statement'] == 'stranger'
        ? _stranger
        : _approver;
    var statement = await tomSecretsSignWorkload(
      statementBy,
      TomSecretsWorkloadLabels.groupMembers,
      {
        'group': fakeGatewayGroup,
        'version': 2,
        'members': [
          {
            'device': 'web-api-gw1',
            'identity': crypto.sha256.convert(publicKey).toString(),
            'state': _script['member'] == 'removed' ? 'removed' : 'active',
          },
        ],
        'approvers': [statementBy.keyId],
        'written': '2026-12-24T10:00:00Z',
        'writer': 'mbp',
      },
    );
    if (_script['statement'] == 'unsigned') {
      statement = {...statement, 'signatures': <Object?>[]};
    }
    final signature = await _identity.sign(
      tomSecretsGatewaySessionBytes(
        nonce: nonce,
        subject: fakeGatewaySubject,
        // `signature: other`: signed over another token, so the identity's
        // signature does not hold for the session answered.
        token: _script['signature'] == 'other' ? '$token-other' : token,
        tls: signedTls,
      ),
      Uint8List.fromList(utf8.encode(tomSecretsGatewayContext)),
    );
    return (
      200,
      {
        'op': 'gateway.session',
        'token': token,
        'expires': '${expires.toIso8601String().split('.').first}Z',
        'subject': fakeGatewaySubject,
        'identity': base64.encode(publicKey),
        'group': statement,
        'tls': signedTls,
        'signature': base64.encode(signature),
      },
    );
  }

  (int, Map<String, Object?>) _client(
    Map<String, Object?> b,
    String? authorization,
  ) {
    final token = authorization != null && authorization.startsWith('Tsm ')
        ? authorization.substring(4)
        : null;
    if (token == null || !_tokens.contains(token)) {
      return (401, _error('denied', 'no such session', 'session'));
    }
    final Map<String, Object?> answer;
    switch (b['op']) {
      case 'get':
        final ref = b['ref'];
        if (ref is! String) {
          return (400, _error('malformed', 'get names no ref', 'format'));
        }
        answer = _value(ref, b['field'] as String?);
      case 'getMany':
        final refs = b['refs'];
        if (refs is! List) {
          return (400, _error('malformed', 'getMany names no refs', 'format'));
        }
        answer = {
          'op': 'values',
          'results': [
            for (final r in refs)
              if (r is Map && r['ref'] is String)
                _value(r['ref'] as String, r['field'] as String?)
              else
                _error('malformed', 'not a reference', 'format'),
          ],
        };
      default:
        return (400, _error('malformed', 'not a client call', 'format'));
    }
    _clientCalls++;
    final forget = _script['forgetAfterCalls'];
    if (forget is int && _clientCalls == forget) _tokens.clear();
    return (200, answer);
  }

  static Map<String, Object?> _value(String ref, String? field) {
    final served = fakeGatewayValues[field == null ? ref : '$ref#$field'];
    if (served == null) {
      return _error('denied', 'no grant covers it', 'approval_needed');
    }
    return {
      'op': 'value',
      'value': served.$1,
      'encoding': 'utf8',
      'version': {'modified': served.$2, 'revision': served.$3},
    };
  }

  // ------------------------------------------------------------------------
  // Bundles and the KMS
  // ------------------------------------------------------------------------

  List<int> _bytes(int n) => [for (var i = 0; i < n; i++) _random.nextInt(256)];

  static String _second(DateTime t) =>
      '${t.toUtc().toIso8601String().split('.').first}Z';

  Future<void> _sealBundle(Map<String, Object?> spec) async {
    final provider = spec['provider'] as String? ?? 'aws';
    final expiresIn = spec['expiresIn'] as int? ?? 3600;
    final now = DateTime.now().toUtc();
    final created = expiresIn < 0
        ? now.add(Duration(seconds: expiresIn * 2))
        : now;
    final expires = now.add(Duration(seconds: expiresIn));
    final id = base64Url.encode(_bytes(16)).replaceAll('=', '');
    final binding = 'tsm-bundle:$id';
    final nonce = _bytes(12);
    final dataKey = _bytes(32);
    final List<int> wrapped;
    final Map<String, Object?> kms;
    switch (provider) {
      case 'azure':
        final vault = _bytes(256);
        wrapped = [
          fakeAzureVersion.length,
          ...utf8.encode(fakeAzureVersion),
          ...vault,
        ];
        final id0 = utf8.encode(binding);
        final length = 1 + id0.length + dataKey.length;
        final frame = Uint8List((length + 7) ~/ 8 * 8)
          ..[0] = id0.length
          ..setRange(1, 1 + id0.length, id0)
          ..setRange(1 + id0.length, length, dataKey);
        _keys['${base64Url.encode(vault).replaceAll('=', '')}|azure'] = frame;
        kms = {'key': '$_kmsUrl/keys/tsm-bundle', 'provider': 'azure'};
      default:
        wrapped = _bytes(184);
        _keys['${base64.encode(wrapped)}|$binding'] = dataKey;
        kms = {
          'key': provider == 'gcp' ? fakeGcpKey : fakeAwsKey,
          'provider': provider,
        };
    }
    final header = {
      'created': _second(created),
      'expires': _second(expires),
      'format': 'tsm-bundle',
      'id': id,
      'kms': kms,
      'nonce': base64.encode(nonce),
      'version': 1,
      'wrappedKey': base64.encode(wrapped),
    };
    final line = utf8.encode('${_canonical(header)}\n');
    final plain = utf8.encode(
      _canonical({
        'created': _second(created),
        'subject': fakeBundleSubject,
        'values': [
          for (final MapEntry(:key, :value) in fakeBundleValues.entries)
            {'ref': key, 'value': value.$1, 'version': value.$2},
        ],
      }),
    );
    final box = await cg.AesGcm.with256bits().encrypt(
      plain,
      secretKey: cg.SecretKey(dataKey),
      nonce: nonce,
      aad: line,
    );
    final data = [...line, ...box.cipherText, ...box.mac.bytes];
    if (spec['tamper'] == true) data[line.length + 3] ^= 0x01;
    File(
      '$_directory/${spec['file'] ?? '$provider.tsmb'}',
    ).writeAsBytesSync(data);
  }

  Future<void> _handleKms(HttpRequest request) async {
    final text = await utf8.decodeStream(request);
    Map<String, Object?> body = const {};
    try {
      final json = jsonDecode(text);
      if (json is Map<String, Object?>) body = json;
    } on FormatException {
      // An empty body (a token request).
    }
    final path = request.uri.path;
    final auth = request.headers.value('authorization') ?? '';
    var status = 200;
    Object answer;
    final refuse = _script['kmsRefuse'] == true;
    if (path.startsWith('/computeMetadata/')) {
      answer = {
        'access_token': fakeGcpToken,
        'expires_in': 3600,
        'token_type': 'Bearer',
      };
    } else if (path == '/identity') {
      answer = {
        'access_token': fakeAzureToken,
        'expires_in': '3600',
        'expires_on': '${DateTime.now().millisecondsSinceEpoch ~/ 1000 + 3600}',
        'token_type': 'Bearer',
        'resource': request.uri.queryParameters['resource'],
      };
    } else if (request.headers.value('x-amz-target') ==
        'TrentService.Decrypt') {
      final context = body['EncryptionContext'];
      final binding = context is Map ? context['tom-data-key'] : null;
      _kmsCalls.add({'provider': 'aws', 'binding': binding});
      final key = _keys['${body['CiphertextBlob']}|$binding'];
      if (refuse || !auth.contains('Credential=$fakeAwsAccessKeyId/')) {
        status = 400;
        answer = {
          '__type': 'AccessDeniedException',
          'message': 'the role may not use this key',
        };
      } else if (key == null) {
        status = 400;
        answer = {'__type': 'InvalidCiphertextException'};
      } else {
        answer = {'Plaintext': base64.encode(key), 'KeyId': fakeAwsKey};
      }
    } else if (path.endsWith(':decrypt')) {
      final aad = body['additionalAuthenticatedData'];
      final binding = aad is String ? utf8.decode(base64.decode(aad)) : null;
      _kmsCalls.add({'provider': 'gcp', 'binding': binding});
      final key = _keys['${body['ciphertext']}|$binding'];
      if (refuse || auth != 'Bearer $fakeGcpToken') {
        status = 403;
        answer = {
          'error': {'code': 403, 'status': 'PERMISSION_DENIED'},
        };
      } else if (key == null) {
        status = 400;
        answer = {
          'error': {'code': 400, 'status': 'INVALID_ARGUMENT'},
        };
      } else {
        answer = {'plaintext': base64.encode(key)};
      }
    } else if (path == '/keys/tsm-bundle/$fakeAzureVersion/unwrapkey') {
      _kmsCalls.add({'provider': 'azure'});
      final key = _keys['${body['value']}|azure'];
      if (refuse || auth != 'Bearer $fakeAzureToken') {
        status = 403;
        answer = {
          'error': {'code': 'Forbidden', 'message': 'not permitted'},
        };
      } else if (key == null) {
        status = 400;
        answer = {
          'error': {'code': 'BadParameter'},
        };
      } else {
        answer = {
          'kid': '$_kmsUrl/keys/tsm-bundle/$fakeAzureVersion',
          'value': base64Url.encode(key).replaceAll('=', ''),
        };
      }
    } else {
      status = 404;
      answer = {'error': 'no such path'};
    }
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(answer));
    await request.response.close();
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
