// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-B, a function's side of the network gateway (protocol.md
/// 6.30): a session opened with the function's platform identity, checked
/// against the group's approver keys, then `get` / `getMany` over HTTPS,
/// the values kept per process with their versions.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show
        TomAwsCredentials,
        TomAwsIdentityProof,
        TomAwsRoleCredentials,
        TomAwsWebIdentityCredentials,
        TomAzureCredential;
import 'package:tom_core_pqc/tom_core_pqc.dart' show TomPqcServerIdentityCrypto;
import 'package:tom_secrets_age/tom_secrets_age.dart'
    show
        TomSecretsApproverPublicKey,
        TomSecretsGatewaySession,
        TomSecretsGatewaySessionException,
        tomSecretsCheckGatewaySession,
        tomSecretsGatewayBinding,
        tomSecretsGatewaySessionLifetime;
import 'package:tom_secrets_client/admin.dart'
    show tomSecretsIdentityFingerprint;

/// Makes the platform proof (protocol.md 6.27) for a session whose binding
/// is the argument.
typedef TomSecretsGatewayProof =
    Future<Map<String, Object?>> Function(String binding);

/// A gateway call that failed: [kind] the protocol's error kind
/// (`denied`, `unavailable`, `rate_limited`, `malformed`, `not_found`, ...)
/// or `session` (the gateway's session was refused by this function's
/// check: [reason] of [TomSecretsGatewaySessionException]), `transport`.
final class TomSecretsGatewayException implements Exception {
  /// A failure.
  const TomSecretsGatewayException(this.kind, this.message, {this.reason});

  /// The kind.
  final String kind;

  /// What happened.
  final String message;

  /// The reason, when there is one.
  final String? reason;

  @override
  String toString() =>
      'TomSecretsGatewayException($kind${reason == null ? '' : ' $reason'}): '
      '$message';
}

/// A value read through the gateway: its text or bytes and its version.
final class TomSecretsGatewayValue {
  TomSecretsGatewayValue._(this._bytes, this.isText, this.version);

  final Uint8List _bytes;

  /// Whether it is text.
  final bool isText;

  /// The entry's version (`<modified> <revision>`).
  final String version;

  /// The bytes.
  Uint8List get bytes => _bytes;

  /// The text; throws [StateError] for a binary value.
  String get text => isText
      ? utf8.decode(_bytes)
      : throw StateError('a binary value: read bytes');

  /// Never the value.
  @override
  String toString() => 'TomSecretsGatewayValue(@$version)';
}

/// The platform proofs a function makes from its environment (protocol.md
/// 6.27), the kinds a gateway takes.
abstract final class TomSecretsGatewayProofs {
  /// A GCP token's audience for [binding].
  static String gcpAudience(String binding) => 'tsm-enroll:$binding';

  /// An Azure token's resource.
  static const String azureAudience = 'api://tsm-enroll';

  /// The proof of [kind] (`aws-sts`, `gcp`, `azure`, `kubernetes`; default:
  /// `TSM_GATEWAY_PROOF`, else `aws-sts` where AWS credentials or a Lambda
  /// are, `kubernetes` where the projected token is, else `gcp`) from
  /// [environment] (default the process's): AWS the function's role
  /// (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`,
  /// as Lambda gives it, else IRSA's web identity or the container's or
  /// instance's role), signing `GetCallerIdentity` (`TSM_GATEWAY_AWS_REGION`,
  /// default `us-east-1`); GCP the metadata server's identity token; Azure
  /// the pod's own identity's token under AKS workload identity
  /// (`AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`),
  /// else the managed identity's (`AZURE_CLIENT_ID` a user-assigned one);
  /// Kubernetes the projected token
  /// (`TSM_GATEWAY_TOKEN_PATH`, default `/var/run/secrets/tokens/tsm`).
  static TomSecretsGatewayProof fromEnvironment({
    String? kind,
    Map<String, String>? environment,
    http.Client? httpClient,
  }) {
    final env = environment ?? Platform.environment;
    final chosen =
        kind ??
        env['TSM_GATEWAY_PROOF'] ??
        (env['AWS_ACCESS_KEY_ID'] != null ||
                env['AWS_LAMBDA_FUNCTION_NAME'] != null ||
                env['AWS_ROLE_ARN'] != null
            ? 'aws-sts'
            : File(
                env['TSM_GATEWAY_TOKEN_PATH'] ?? '/var/run/secrets/tokens/tsm',
              ).existsSync()
            ? 'kubernetes'
            : 'gcp');
    return (binding) async {
      final client = httpClient ?? http.Client();
      try {
        switch (chosen) {
          case 'aws-sts':
            return {
              'kind': chosen,
              'request': TomAwsIdentityProof.create(
                credentials: await _awsCredentials(env, client),
                serverId: binding,
                region: env['TSM_GATEWAY_AWS_REGION'] ?? 'us-east-1',
              ),
            };
          case 'gcp':
            final host = env['GCE_METADATA_HOST'] ?? 'metadata.google.internal';
            final answer = await client.get(
              Uri.parse(
                'http://$host/computeMetadata/v1/instance/service-accounts/'
                'default/identity',
              ).replace(
                queryParameters: {
                  'audience': gcpAudience(binding),
                  'format': 'full',
                },
              ),
              headers: {'Metadata-Flavor': 'Google'},
            );
            if (answer.statusCode != 200) {
              throw TomSecretsGatewayException(
                'transport',
                'the metadata server answered ${answer.statusCode}',
              );
            }
            return {'kind': chosen, 'jwt': answer.body.trim()};
          case 'azure':
            return {
              'kind': chosen,
              'jwt': await TomAzureCredential.fromEnvironment(
                env,
                resource: azureAudience,
              ).token(client),
            };
          case 'kubernetes':
            final path =
                env['TSM_GATEWAY_TOKEN_PATH'] ?? '/var/run/secrets/tokens/tsm';
            return {
              'kind': chosen,
              'jwt': (await File(path).readAsString()).trim(),
            };
          default:
            throw TomSecretsGatewayException(
              'malformed',
              'TSM_GATEWAY_PROOF is aws-sts, gcp, azure or kubernetes, not '
                  '$chosen',
            );
        }
      } finally {
        if (httpClient == null) client.close();
      }
    };
  }

  static Future<TomAwsCredentials> _awsCredentials(
    Map<String, String> env,
    http.Client client,
  ) async {
    final key = env['AWS_ACCESS_KEY_ID'] ?? '';
    final secret = env['AWS_SECRET_ACCESS_KEY'] ?? '';
    if (key.isNotEmpty && secret.isNotEmpty) {
      return TomAwsCredentials(
        accessKeyId: key,
        secretAccessKey: secret,
        sessionToken: env['AWS_SESSION_TOKEN'],
      );
    }
    final web = TomAwsWebIdentityCredentials.fromEnvironment(
      env,
      httpClient: client,
    );
    if (web != null) return web.current();
    return TomAwsRoleCredentials(environment: env, client: client).current();
  }
}

/// A function's client of a network gateway (protocol.md 6.30): it opens a
/// session with [proof] (the function's platform identity), takes it only
/// when one of [approvers] signed the member statement naming the answering
/// member and that member signed the session for the TLS certificate the
/// connection shows, and then reads values with `get` / `getMany`. The
/// session is opened again when it ends; values are kept per process with
/// their versions until [refresh] or [clear].
final class TomSecretsGatewayClient {
  /// A client of the gateway at [url] serving [group].
  TomSecretsGatewayClient({
    required this.url,
    required this.group,
    required List<TomSecretsApproverPublicKey> approvers,
    required this.proof,
    this.timeout = const Duration(seconds: 30),
    this.retryWindow = const Duration(seconds: 10),
    DateTime Function()? clock,
  }) : approvers = List.unmodifiable(approvers),
       _clock = clock ?? (() => DateTime.now().toUtc()) {
    if (this.approvers.isEmpty) {
      throw ArgumentError.value(approvers, 'approvers', 'none to trust');
    }
  }

  /// A client from [environment] (default the process's): `TSM_GATEWAY`
  /// (`https://host:port`), `TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS` (a
  /// JSON array of the group's approver public keys: each `{ed25519,
  /// mlDsa65}` or `{device, approverKey}`, as `tsm groups bundle` prints
  /// them), the proof from [TomSecretsGatewayProofs.fromEnvironment].
  factory TomSecretsGatewayClient.fromEnvironment({
    Map<String, String>? environment,
    TomSecretsGatewayProof? proof,
  }) {
    final env = environment ?? Platform.environment;
    final url = Uri.tryParse(env['TSM_GATEWAY'] ?? '');
    final group = env['TSM_GATEWAY_GROUP'];
    final keys = env['TSM_GROUP_APPROVERS'];
    if (url == null || url.scheme != 'https' || group == null || keys == null) {
      throw const TomSecretsGatewayException(
        'malformed',
        'TSM_GATEWAY (https), TSM_GATEWAY_GROUP and TSM_GROUP_APPROVERS name '
            'the gateway, its group and the group\'s approver keys',
      );
    }
    return TomSecretsGatewayClient(
      url: url,
      group: group,
      approvers: approverKeysOf(jsonDecode(keys)),
      proof: proof ?? TomSecretsGatewayProofs.fromEnvironment(environment: env),
    );
  }

  /// The approver keys of [json]: a list of `{ed25519, mlDsa65}` or
  /// `{device, approverKey}`.
  static List<TomSecretsApproverPublicKey> approverKeysOf(Object? json) {
    if (json is! List) {
      throw const TomSecretsGatewayException(
        'malformed',
        'TSM_GROUP_APPROVERS is a JSON array of approver keys',
      );
    }
    return [
      for (final k in json)
        TomSecretsApproverPublicKey.fromJson(
          ((k is Map && k['approverKey'] is Map ? k['approverKey'] : k) as Map)
              .cast<String, Object?>(),
        ),
    ];
  }

  /// The gateway.
  final Uri url;

  /// Its group.
  final String group;

  /// The approver keys the function trusts.
  final List<TomSecretsApproverPublicKey> approvers;

  /// Makes the function's platform proof.
  final TomSecretsGatewayProof proof;

  /// How long one call may take.
  final Duration timeout;

  /// How long a request whose connection is refused or dropped is tried
  /// again (protocol.md 6.31 `retryWindowMs`: a gateway member restarted in
  /// a rolling update fails no call); the values read keep through it.
  final Duration retryWindow;

  final DateTime Function() _clock;
  TomSecretsGatewaySession? _session;
  String? _sessionTls;
  final Map<String, TomSecretsGatewayValue> _values = {};
  HttpClient? _http;

  /// The session's subject, once one is open.
  String? get subject => _session?.subject;

  HttpClient _client() => _http ??= HttpClient(
    // No root is trusted: every certificate comes to the check below, where
    // only the one the member signed is taken once a session is open.
    context: SecurityContext(withTrustedRoots: false),
  )..badCertificateCallback = _acceptCertificate;

  // Before a session: any certificate (its hash is checked against the
  // signed one). With a session: only the signed one.
  bool _acceptCertificate(X509Certificate cert, String host, int port) =>
      _sessionTls == null ||
      crypto.sha256.convert(cert.der).toString() == _sessionTls;

  /// [_postOnce], tried again while the connection is refused or drops
  /// (a `SocketException` or an `HttpException`) until [retryWindow] has
  /// passed since the first failure, waiting 100 ms, then twice as long up
  /// to a second (protocol.md 6.31).
  Future<(Map<String, Object?>, String)> _post(
    String path,
    Map<String, Object?> body, {
    String? token,
  }) async {
    DateTime? deadline;
    var wait = const Duration(milliseconds: 100);
    while (true) {
      try {
        return await _postOnce(path, body, token: token);
      } on _Refused catch (refused) {
        final now = DateTime.now();
        deadline ??= now.add(retryWindow);
        if (!now.isBefore(deadline)) {
          throw TomSecretsGatewayException(
            'transport',
            'the gateway cannot be reached: ${refused.cause}',
          );
        }
        final left = deadline.difference(now);
        await Future<void>.delayed(wait < left ? wait : left);
        wait = wait * 2 > const Duration(seconds: 1)
            ? const Duration(seconds: 1)
            : wait * 2;
      }
    }
  }

  Future<(Map<String, Object?>, String)> _postOnce(
    String path,
    Map<String, Object?> body, {
    String? token,
  }) async {
    try {
      final request = await _client()
          .postUrl(url.replace(path: path))
          .timeout(timeout);
      request.headers.contentType = ContentType.json;
      if (token != null) {
        request.headers.set(HttpHeaders.authorizationHeader, 'Tsm $token');
      }
      request.add(utf8.encode(jsonEncode(body)));
      final response = await request.close().timeout(timeout);
      final cert = response.certificate;
      final text = await utf8.decodeStream(response).timeout(timeout);
      final json = jsonDecode(text);
      if (json is! Map) {
        throw const TomSecretsGatewayException(
          'transport',
          'the gateway answered no object',
        );
      }
      return (
        json.cast<String, Object?>(),
        cert == null ? '' : crypto.sha256.convert(cert.der).toString(),
      );
    } on TomSecretsGatewayException {
      rethrow;
    } on SocketException catch (e) {
      throw _Refused(e);
    } on HttpException catch (e) {
      throw _Refused(e);
    } on Object catch (e) {
      throw TomSecretsGatewayException(
        'transport',
        'the gateway cannot be reached: $e',
      );
    }
  }

  static Never _fail(Map<String, Object?> m) {
    final details = m['details'];
    throw TomSecretsGatewayException(
      '${m['kind'] ?? 'internal'}',
      '${m['message'] ?? 'the gateway refused'}',
      reason: details is Map ? details['reason'] as String? : null,
    );
  }

  /// Opens a session (again); throws [TomSecretsGatewayException].
  Future<TomSecretsGatewaySession> openSession() async {
    _session = null;
    _sessionTls = null;
    _http?.close(force: true);
    _http = null;
    final random = Random.secure();
    final nonce = [for (var i = 0; i < 32; i++) random.nextInt(256)];
    final p = await proof(tomSecretsGatewayBinding(group, nonce));
    final (answer, tls) = await _post('/v1/session', {
      'op': 'gateway.auth',
      'proof': p,
      'nonce': base64.encode(nonce),
    });
    if (answer['op'] == 'error') _fail(answer);
    try {
      final session = await tomSecretsCheckGatewaySession(
        answer,
        nonce: nonce,
        group: group,
        approvers: approvers,
        tls: tls,
        fingerprint: tomSecretsIdentityFingerprint,
        verifyIdentity: (key, message, signature, context) =>
            const TomPqcServerIdentityCrypto().verify(
              publicKey: key,
              message: message,
              signature: signature,
              context: context,
            ),
        now: _clock(),
      );
      // From now on this client's connections take only that certificate.
      _sessionTls = tls;
      return _session = session;
    } on TomSecretsGatewaySessionException catch (e) {
      throw TomSecretsGatewayException('session', e.message, reason: e.reason);
    }
  }

  Future<Map<String, Object?>> _call(Map<String, Object?> request) async {
    var session = _session;
    if (session == null ||
        !session.expires.isAfter(_clock().add(const Duration(seconds: 30)))) {
      session = await openSession();
    }
    var (answer, tls) = await _post(
      '/v1/client',
      request,
      token: session.token,
    );
    if (answer['op'] == 'error' &&
        (answer['details'] as Map?)?['reason'] == 'session') {
      // The gateway restarted or forgot it: once more with a new one.
      session = await openSession();
      (answer, tls) = await _post('/v1/client', request, token: session.token);
    }
    if (tls != _sessionTls) {
      throw const TomSecretsGatewayException(
        'session',
        'the answer came over a connection with another certificate',
        reason: 'tls',
      );
    }
    return answer;
  }

  static TomSecretsGatewayValue _valueOf(Map<String, Object?> m) {
    final value = m['value'];
    final version = m['version'];
    if (value is! String || version is! Map) {
      throw const TomSecretsGatewayException(
        'transport',
        'the gateway answered no value',
      );
    }
    final binary = m['encoding'] == 'base64';
    return TomSecretsGatewayValue._(
      Uint8List.fromList(binary ? base64.decode(value) : utf8.encode(value)),
      !binary,
      '${version['modified']} ${version['revision']}',
    );
  }

  static String _key(String ref, String? field) =>
      field == null ? ref : '$ref#$field';

  /// The value of [ref] ([field], default the reference's or `Password`):
  /// the one kept when this process read it before, unless [refresh].
  /// [wait]: wait for an approval or an unlock on the approver side
  /// (default false: `approval_needed` at once). Throws
  /// [TomSecretsGatewayException].
  Future<TomSecretsGatewayValue> get(
    String ref, {
    String? field,
    bool refresh = false,
    bool wait = false,
  }) async {
    final key = _key(ref, field);
    if (!refresh) {
      if (_values[key] case final kept?) return kept;
    }
    final answer = await _call({
      'op': 'get',
      'ref': ref,
      'field': ?field,
      'wait': wait,
      'timeoutMs': timeout.inMilliseconds,
    });
    if (answer['op'] != 'value') _fail(answer);
    return _values[key] = _valueOf(answer);
  }

  /// The values of [refs] (`(ref, field)` pairs) in one request: each a
  /// value or, in its place, a [TomSecretsGatewayException]. Values are kept
  /// as by [get].
  Future<List<Object>> getMany(
    List<(String ref, String? field)> refs, {
    bool refresh = false,
    bool wait = false,
  }) async {
    final missing = [
      for (final r in refs)
        if (refresh || !_values.containsKey(_key(r.$1, r.$2))) r,
    ];
    if (missing.isNotEmpty) {
      final answer = await _call({
        'op': 'getMany',
        'refs': [
          for (final (ref, field) in missing) {'ref': ref, 'field': ?field},
        ],
        'wait': wait,
        'timeoutMs': timeout.inMilliseconds,
      });
      if (answer['op'] != 'values') _fail(answer);
      final results = answer['results'] as List? ?? const [];
      for (var i = 0; i < missing.length && i < results.length; i++) {
        final r = (results[i] as Map).cast<String, Object?>();
        final key = _key(missing[i].$1, missing[i].$2);
        if (r['op'] == 'value') {
          _values[key] = _valueOf(r);
        } else {
          _errors[key] = TomSecretsGatewayException(
            '${r['kind'] ?? 'internal'}',
            '${r['message'] ?? ''}',
            reason: (r['details'] as Map?)?['reason'] as String?,
          );
        }
      }
    }
    return [
      for (final (ref, field) in refs)
        _values[_key(ref, field)] ??
            _errors.remove(_key(ref, field)) ??
            const TomSecretsGatewayException('internal', 'no answer'),
    ];
  }

  final Map<String, TomSecretsGatewayException> _errors = {};

  /// Forgets the values kept.
  void clear() => _values.clear();

  /// The session's remaining time, or zero.
  Duration get sessionLeft {
    final s = _session;
    if (s == null) return Duration.zero;
    final left = s.expires.difference(_clock());
    return left.isNegative ? Duration.zero : left;
  }

  /// How long a session lasts (protocol.md 6.30).
  static const Duration sessionLifetime = tomSecretsGatewaySessionLifetime;

  /// Closes the connections.
  void close() {
    _http?.close(force: true);
    _http = null;
  }
}

/// A connection to the gateway refused or dropped: tried again.
final class _Refused implements Exception {
  _Refused(this.cause);
  final Object cause;
}
