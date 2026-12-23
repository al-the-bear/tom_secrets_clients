// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The client of the tenant key service on a tsm server
/// (protocol.md 6.33): a tenant's own AES-256 key-encryption keys, used by
/// a program that proves a workload identity the tenant trusts. Tom UAM
/// wraps its tenants' token-signing keys with it ("bring your own key").
///
/// ```dart
/// final keys = TomSecretsKeyServiceClient(
///   server: Uri.parse('https://tsm.example.org'),
///   client: 'acme',
///   credential: TomSecretsOidcToken(() async => mintMyIdentityToken()),
/// );
/// final wrapped = await key.wrap('main/uam/tenant-key', dataKey);
/// final again = await key.unwrap('main/uam/tenant-key', wrapped.ciphertext);
/// ```
///
/// Every answer is safe to send again: `unwrap`, `version`, `status` and a
/// confirmation are idempotent, a `wrap` sent twice wraps twice. Errors are
/// [TomSecretsKeyServiceException]s whose [TomSecretsKeyServiceErrorKind]
/// tells a disabled or deleted key (fatal) from a service that is
/// unavailable (retry) or cannot be reached at all.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pointycastle/export.dart' show RSAPublicKey;
import 'package:tom_crypto/tom_crypto.dart' show TomRsaAesKeyWrap;

/// A key of the tenant key service, as Tom UAM's `keyReference` names it:
/// `tsm-key:https://<server>/<client>/<realm>/<vault>/<key>`.
final class TomSecretsKeyReference {
  /// The key [key] in [vault] of [realm] of [client] on [server].
  const TomSecretsKeyReference({
    required this.server,
    required this.client,
    required this.realm,
    required this.vault,
    this.key = defaultKey,
  });

  /// The key name a vault's own key has when none is given.
  static const String defaultKey = 'tenant-key';

  /// The server's address (`https://…`).
  final Uri server;

  /// The tenant: a client of the server.
  final String client;

  /// The realm.
  final String realm;

  /// The vault.
  final String vault;

  /// The key.
  final String key;

  static final RegExp _segment = RegExp(r'^[a-z0-9][a-z0-9._-]{0,63}$');

  /// The reference [text] names (a vault without a key names its
  /// [defaultKey]). Throws [FormatException].
  factory TomSecretsKeyReference.parse(String text) {
    if (!text.startsWith('tsm-key:')) {
      throw FormatException('a key reference starts with tsm-key:', text);
    }
    final uri = Uri.tryParse(text.substring(8));
    if (uri == null ||
        !uri.hasAuthority ||
        !(uri.scheme == 'https' ||
            (uri.scheme == 'http' &&
                (uri.host == '127.0.0.1' || uri.host == 'localhost')))) {
      throw FormatException('a key reference names an https server', text);
    }
    final parts = uri.pathSegments.where((s) => s.isNotEmpty).toList();
    if (parts.length == 3) parts.add(defaultKey);
    if (parts.length != 4 || parts.any((p) => !_segment.hasMatch(p))) {
      throw FormatException(
        'tsm-key:https://<server>/<client>/<realm>/<vault>[/<key>]',
        text,
      );
    }
    return TomSecretsKeyReference(
      server: uri.replace(path: '', query: null, fragment: null),
      client: parts[0],
      realm: parts[1],
      vault: parts[2],
      key: parts[3],
    );
  }

  /// `<realm>/<vault>/<key>`: what a request names.
  String get path => '$realm/$vault/$key';

  @override
  String toString() =>
      'tsm-key:${server.toString().replaceAll(RegExp(r'/$'), '')}/'
      '$client/$realm/$vault/$key';
}

/// How a request proves its workload identity: the `Authorization` header
/// it sends. Asked before every request, so a short-lived token is renewed
/// by its source; nothing is stored.
abstract interface class TomSecretsKeyServiceCredential {
  /// The `Authorization` header's value.
  Future<String> authorization();
}

/// An OIDC identity token of an issuer the tenant trusts (protocol.md
/// 6.33): Tom UAM's own issuer, a Kubernetes service account's projected
/// token, a Google Cloud or Azure identity token. [token] is asked for
/// each request.
final class TomSecretsOidcToken implements TomSecretsKeyServiceCredential {
  /// The token [token] answers.
  TomSecretsOidcToken(this.token);

  /// The token's source.
  final Future<String> Function() token;

  @override
  Future<String> authorization() async => 'Bearer ${(await token()).trim()}';
}

/// An OIDC identity token read from [path] at each request (a projected
/// service-account token, which its platform renews in place).
final class TomSecretsOidcTokenFile implements TomSecretsKeyServiceCredential {
  /// The token in [path].
  TomSecretsOidcTokenFile(this.path);

  /// The token file.
  final String path;

  @override
  Future<String> authorization() async =>
      'Bearer ${(await File(path).readAsString()).trim()}';
}

/// An AWS identity proof (tom_core_cloud_credentials'
/// `TomAwsIdentityProof`, a signed `GetCallerIdentity` request naming the
/// server's identity fingerprint), made fresh for each request by [proof].
final class TomSecretsAwsProof implements TomSecretsKeyServiceCredential {
  /// The proofs [proof] makes.
  TomSecretsAwsProof(this.proof);

  /// The proof's source.
  final Future<String> Function() proof;

  @override
  Future<String> authorization() async => 'TSM-AWS ${await proof()}';
}

/// What went wrong (protocol.md 6.33).
enum TomSecretsKeyServiceErrorKind {
  /// The tenant disabled (revoked) the key: fatal until it enables it.
  keyDisabled('key_disabled'),

  /// The key is deleted: fatal.
  keyDeleted('key_deleted'),

  /// The key is imported and not confirmed yet.
  keyPending('key_pending'),

  /// No trust of this identity, no grant of this operation, or the
  /// identity refused.
  notAuthorized('not_authorized'),

  /// The request could not be read.
  invalidInput('invalid_input'),

  /// No such key (or realm).
  notFound('not_found'),

  /// The service answered but cannot serve now: retry.
  unavailable('unavailable'),

  /// Too many requests: retry later.
  rateLimited('rate_limited'),

  /// The service could not be reached at all (refused, timed out, no TLS):
  /// retry; told apart from every answer above.
  unreachable('unreachable'),

  /// An answer this client cannot read.
  protocol('protocol');

  const TomSecretsKeyServiceErrorKind(this.wireName);

  /// The error kind on the wire.
  final String wireName;

  /// The kind of [wireName]; an unknown one is [protocol].
  static TomSecretsKeyServiceErrorKind of(Object? wireName) =>
      values.where((k) => k.wireName == wireName).firstOrNull ?? protocol;
}

/// A refusal or failure of the key service.
final class TomSecretsKeyServiceException implements Exception {
  /// [kind], told by [message]; [reason] and the HTTP [status] when the
  /// service answered.
  const TomSecretsKeyServiceException(
    this.kind,
    this.message, {
    this.reason,
    this.status,
  });

  /// What went wrong.
  final TomSecretsKeyServiceErrorKind kind;

  /// For people.
  final String message;

  /// `details.reason`.
  final String? reason;

  /// The HTTP status, null when there was no answer.
  final int? status;

  /// Whether the key cannot be used until its tenant acts (disabled,
  /// deleted).
  bool get isFatal =>
      kind == TomSecretsKeyServiceErrorKind.keyDisabled ||
      kind == TomSecretsKeyServiceErrorKind.keyDeleted;

  /// Whether the same request may succeed later.
  bool get isRetryable =>
      kind == TomSecretsKeyServiceErrorKind.unavailable ||
      kind == TomSecretsKeyServiceErrorKind.unreachable ||
      kind == TomSecretsKeyServiceErrorKind.rateLimited;

  @override
  String toString() =>
      'TomSecretsKeyServiceException(${kind.wireName}'
      '${reason == null ? '' : ', $reason'}): $message';
}

/// A wrapped data key: the [ciphertext] and the key [version] it was
/// wrapped with.
typedef TomSecretsWrapped = ({Uint8List ciphertext, int version});

/// A key's metadata (`key.version`).
final class TomSecretsKeyMetadata {
  /// The metadata of [json].
  TomSecretsKeyMetadata.fromJson(Map<String, Object?> json)
    : key = '${json['key']}',
      state = '${json['state']}',
      current = (json['current'] as num?)?.toInt() ?? 0,
      versions = [
        for (final v in (json['versions'] as List? ?? const []).cast<Map>())
          (
            version: (v['version'] as num).toInt(),
            created: DateTime.tryParse('${v['created']}'),
            state: '${v['state']}',
          ),
      ];

  /// The key's path.
  final String key;

  /// `enabled`, `disabled`, `deleted` or `pending`.
  final String state;

  /// The version a `wrap` uses.
  final int current;

  /// Every version: `enabled` (usable for unwrap) or `destroyed`.
  final List<({int version, DateTime? created, String state})> versions;
}

/// A vault's import key (`key.importKey`): RSA, CKM_RSA_AES_KEY_WRAP with
/// OAEP SHA-256.
final class TomSecretsKeyImportKey {
  /// The import key of [json].
  TomSecretsKeyImportKey.fromJson(Map<String, Object?> json)
    : vault = '${json['vault']}',
      kid = '${json['kid']}',
      jwk = ((json['jwk'] as Map?) ?? const {}).cast<String, Object?>();

  /// `<realm>/<vault>`.
  final String vault;

  /// The key's id, named again with the import.
  final String kid;

  /// The public key as a JWK (`kty` RSA, `n`, `e`, `alg` RSA-OAEP-256).
  final Map<String, Object?> jwk;

  /// The public key.
  RSAPublicKey get publicKey => RSAPublicKey(_big(jwk['n']), _big(jwk['e']));

  static BigInt _big(Object? text) {
    var v = BigInt.zero;
    for (final b in base64Url.decode(base64Url.normalize('$text'))) {
      v = (v << 8) | BigInt.from(b);
    }
    return v;
  }
}

/// The client of one tenant's key service on one tsm server.
final class TomSecretsKeyServiceClient {
  /// The key service of [client] on [server], proving itself with
  /// [credential]. [connectTimeout] and [callTimeout] bound each request
  /// (Tom UAM's 5 s and 10 s).
  TomSecretsKeyServiceClient({
    required this.server,
    required this.client,
    required this.credential,
    this.connectTimeout = const Duration(seconds: 5),
    this.callTimeout = const Duration(seconds: 10),
    HttpClient? httpClient,
  }) : _http = httpClient ?? HttpClient() {
    _http.connectionTimeout = connectTimeout;
  }

  /// The key service of [reference]'s server and client.
  factory TomSecretsKeyServiceClient.of(
    TomSecretsKeyReference reference,
    TomSecretsKeyServiceCredential credential, {
    Duration connectTimeout = const Duration(seconds: 5),
    Duration callTimeout = const Duration(seconds: 10),
  }) => TomSecretsKeyServiceClient(
    server: reference.server,
    client: reference.client,
    credential: credential,
    connectTimeout: connectTimeout,
    callTimeout: callTimeout,
  );

  /// The server's address.
  final Uri server;

  /// The tenant.
  final String client;

  /// The workload identity.
  final TomSecretsKeyServiceCredential credential;

  /// See the constructor.
  final Duration connectTimeout;

  /// See the constructor.
  final Duration callTimeout;

  final HttpClient _http;

  /// [plaintext] (a data key, 1 to 4096 bytes) wrapped with [key]'s current
  /// version. Not idempotent: a retry wraps again.
  Future<TomSecretsWrapped> wrap(
    String key,
    List<int> plaintext, {
    String? requestId,
  }) async {
    final a = await _call('key.wrap', key, {
      'plaintext': base64.encode(plaintext),
    }, requestId);
    return (
      ciphertext: base64.decode('${a['ciphertext']}'),
      version: (a['version'] as num).toInt(),
    );
  }

  /// The data key [ciphertext] holds, with whichever version of [key] wrapped
  /// it (any version not destroyed). Idempotent.
  Future<Uint8List> unwrap(
    String key,
    List<int> ciphertext, {
    String? requestId,
  }) async {
    final a = await _call('key.unwrap', key, {
      'ciphertext': base64.encode(ciphertext),
    }, requestId);
    return base64.decode('${a['plaintext']}');
  }

  /// [key]'s metadata: its state, current version and versions.
  Future<TomSecretsKeyMetadata> version(
    String key, {
    String? requestId,
  }) async => TomSecretsKeyMetadata.fromJson(
    await _call('key.version', key, const {}, requestId),
  );

  /// [key]'s state: `enabled`, `disabled`, `deleted` (or `pending`).
  Future<String> status(String key, {String? requestId}) async =>
      '${(await _call('key.status', key, const {}, requestId))['state']}';

  /// A new current version of [key] (where the tenant granted `rotate`);
  /// the older versions stay for unwrap. Answers the new version.
  Future<int> rotate(String key, {String? requestId}) async =>
      ((await _call('key.rotate', key, const {}, requestId))['version'] as num)
          .toInt();

  /// The import key of the vault of [keyOrVault] (`<realm>/<vault>` or a key
  /// path).
  Future<TomSecretsKeyImportKey> importKey(
    String keyOrVault, {
    String? requestId,
  }) async => TomSecretsKeyImportKey.fromJson(
    await _call('key.importKey', keyOrVault, const {}, requestId),
  );

  /// Imports [material] (an AES-256 key, 32 bytes) at [keyOrVault] (a key
  /// path, or `<realm>/<vault>` for its default key): wrapped for the
  /// vault's import key with CKM_RSA_AES_KEY_WRAP, never in clear. The key
  /// is `pending` until [confirm]; unconfirmed, it is discarded after an
  /// hour. Answers the key's path and when it expires.
  Future<({String key, DateTime expires})> importMaterial(
    String keyOrVault,
    List<int> material, {
    String? requestId,
  }) async {
    if (material.length != 32) {
      throw const TomSecretsKeyServiceException(
        TomSecretsKeyServiceErrorKind.invalidInput,
        'the material is no AES-256 key (32 bytes)',
        reason: 'material',
      );
    }
    final import = await importKey(keyOrVault, requestId: requestId);
    final wrapped = TomRsaAesKeyWrap.wrap(import.publicKey, material);
    final a = await _call('key.import', keyOrVault, {
      'kid': import.kid,
      'wrapped': base64.encode(wrapped),
    }, requestId);
    return (key: '${a['key']}', expires: DateTime.parse('${a['expires']}'));
  }

  /// Confirms this principal's pending import at [key]: it is enabled.
  Future<void> confirm(String key, {String? requestId}) =>
      _call('key.confirm', key, const {}, requestId);

  /// Discards this principal's pending import at [key]: the only removal a
  /// principal may make.
  Future<void> discard(String key, {String? requestId}) =>
      _call('key.discard', key, const {}, requestId);

  /// Closes its connections.
  void close() => _http.close(force: true);

  /// The server's identity fingerprint: the server id an AWS identity proof
  /// must name (`TomAwsIdentityProof.create(serverId: ...)`), read once from
  /// `GET /v1/identity` over the TLS connection to [server] and kept.
  Future<String> serverId() => _serverId ??=
      () async {
        final (:status, :text) = await _exchange(
          'GET',
          '/v1/identity',
          const {},
        );
        final json = status == 200 ? _jsonOrNull(text) : null;
        final fingerprint = json is Map ? json['fingerprint'] : null;
        if (fingerprint is! String || fingerprint.isEmpty) {
          throw TomSecretsKeyServiceException(
            status >= 500 || status == 200
                ? TomSecretsKeyServiceErrorKind.unavailable
                : TomSecretsKeyServiceErrorKind.protocol,
            'the server named no identity ($status)',
            status: status,
          );
        }
        return fingerprint;
      }().catchError((Object e) {
        _serverId = null;
        throw e;
      });

  Future<String>? _serverId;

  static Object? _jsonOrNull(String text) {
    try {
      return jsonDecode(text);
    } on FormatException {
      return null;
    }
  }

  /// One HTTP exchange with the server; a failure to reach it is
  /// `unreachable`.
  Future<({int status, String text})> _exchange(
    String method,
    String path,
    Map<String, String> headers, [
    List<int>? body,
  ]) async {
    try {
      final request = await _http
          .openUrl(method, server.resolve(path))
          .timeout(connectTimeout);
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      for (final MapEntry(:key, :value) in headers.entries) {
        request.headers.set(key, value);
      }
      if (body != null) request.add(body);
      final response = await request.close().timeout(callTimeout);
      final text = await response
          .transform(utf8.decoder)
          .join()
          .timeout(callTimeout);
      return (status: response.statusCode, text: text);
    } on SocketException catch (e) {
      throw TomSecretsKeyServiceException(
        TomSecretsKeyServiceErrorKind.unreachable,
        'the key service cannot be reached: ${e.message}',
      );
    } on HandshakeException catch (e) {
      throw TomSecretsKeyServiceException(
        TomSecretsKeyServiceErrorKind.unreachable,
        'no TLS connection to the key service: ${e.message}',
      );
    } on TimeoutException {
      throw const TomSecretsKeyServiceException(
        TomSecretsKeyServiceErrorKind.unreachable,
        'the key service did not answer in time',
      );
    } on HttpException catch (e) {
      throw TomSecretsKeyServiceException(
        TomSecretsKeyServiceErrorKind.unreachable,
        'the connection to the key service failed: ${e.message}',
      );
    }
  }

  Future<Map<String, Object?>> _call(
    String op,
    String key,
    Map<String, Object?> fields,
    String? requestId,
  ) async {
    final authorization = await credential.authorization();
    final body = utf8.encode(
      jsonEncode({
        'op': op,
        'client': client,
        'key': key,
        'requestId': ?requestId,
        ...fields,
      }),
    );
    final (:status, :text) = await _exchange('POST', '/v1/keys', {
      HttpHeaders.authorizationHeader: authorization,
      HttpHeaders.contentTypeHeader: 'application/json',
      'x-request-id': ?requestId,
    }, body);
    Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      json = null;
    }
    if (json is! Map) {
      throw TomSecretsKeyServiceException(
        status >= 500
            ? TomSecretsKeyServiceErrorKind.unavailable
            : TomSecretsKeyServiceErrorKind.protocol,
        'the key service answered $status without JSON',
        status: status,
      );
    }
    final answer = json.cast<String, Object?>();
    if (answer['op'] == 'error' || status >= 400) {
      var kind = TomSecretsKeyServiceErrorKind.of(answer['kind']);
      // A gateway's or proxy's 5xx without a kind of the key service.
      if (kind == TomSecretsKeyServiceErrorKind.protocol && status >= 500) {
        kind = TomSecretsKeyServiceErrorKind.unavailable;
      }
      throw TomSecretsKeyServiceException(
        kind,
        '${answer['message'] ?? 'refused'}',
        reason: (answer['details'] as Map?)?['reason'] as String?,
        status: status,
      );
    }
    return answer;
  }
}
