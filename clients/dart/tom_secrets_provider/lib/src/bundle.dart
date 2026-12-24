// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-C, a KMS-sealed deploy bundle (protocol.md 6.30): chosen
/// secrets written at deploy time, encrypted under a data key a cloud KMS
/// wraps, opened by the function at cold start with one KMS call.
///
/// The file is a header line, the canonical JSON `{created, expires,
/// format: "tsm-bundle", id, kms {provider, key}, nonce, version: 1,
/// wrappedKey}` and a line feed, then AES-256-GCM (ciphertext and tag) of
/// the plaintext under the 32-byte data key, with the header line as the
/// associated data. The data key is wrapped by the KMS key the header
/// names, bound to `tsm-bundle:<id>` (AWS KMS's encryption context
/// `tom-data-key`, Google Cloud KMS's associated data, Azure Key Vault's
/// framing; tom_core's key-encryption keys). The plaintext is the canonical
/// JSON `{created, subject, values: [{ref, value, version[, encoding]}]}`.
library;

import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show
        TomAwsCredentials,
        TomAwsCredentialsSource,
        TomAwsRoleCredentials,
        TomAzureCredential,
        TomGoogleMetadataCredential;
import 'package:tom_core_secrets/tom_core_secrets.dart'
    show
        TomKeyEncryptionKey,
        TomSecretPayload,
        TomSecretReference,
        TomSecretsException,
        TomSecretsProvider;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey;
import 'package:tom_core_secrets_providers/azure.dart'
    show TomAzureKeyVaultKeyEncryptionKey, TomAzureKeyVaultSecretsProvider;
import 'package:tom_core_secrets_providers/gcp.dart'
    show TomGcpKmsKeyEncryptionKey;

import 'local_secrets_provider.dart' show TomLocalSecretsProvider;

/// The format a bundle's header names.
const String tomSecretsBundleFormat = 'tsm-bundle';

/// The extension a bundle file has.
const String tomSecretsBundleExtension = '.tsmb';

/// The longest a bundle may live: a year.
const Duration tomSecretsBundleMaxLifetime = Duration(days: 365);

const int _maxHeader = 4096;
const Set<String> _headerMembers = {
  'created',
  'expires',
  'format',
  'id',
  'kms',
  'nonce',
  'version',
  'wrappedKey',
};
final RegExp _timestamp = RegExp(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$');

/// A bundle that cannot be written or read: [code] is `format` (no bundle,
/// or one this reader does not take), `expired`, `kms` (the KMS refused to
/// unwrap its data key, or cannot be reached), `sealed` (it does not open
/// under its data key: changed, or another key), `missing` (it holds no
/// value at a reference) or `invalid` (an argument).
final class TomSecretsBundleException implements Exception {
  /// A failure of [code], told by [message].
  const TomSecretsBundleException(this.code, this.message);

  /// What failed.
  final String code;

  /// What is wrong and what to do.
  final String message;

  @override
  String toString() => 'TomSecretsBundleException($code): $message';
}

/// The KMS providers a bundle may name.
enum TomSecretsKmsProvider {
  /// AWS KMS: `aws:<key id, ARN or alias>`.
  aws,

  /// Google Cloud KMS:
  /// `gcp:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
  gcp,

  /// Azure Key Vault:
  /// `azure:https://<vault>.vault.azure.net/keys/<name>[/<version>]`.
  azure,
}

/// The KMS key a bundle's data key is wrapped by: [provider] and its
/// [key] at the provider.
final class TomSecretsKmsKey {
  /// A KMS key.
  const TomSecretsKmsKey(this.provider, this.key);

  /// `<provider>:<key>` read; throws [TomSecretsBundleException] (`invalid`)
  /// for another provider or a key the provider does not name so.
  factory TomSecretsKmsKey.parse(String text) {
    final colon = text.indexOf(':');
    final provider = colon < 0
        ? null
        : TomSecretsKmsProvider.values
              .where((p) => p.name == text.substring(0, colon))
              .firstOrNull;
    final key = colon < 0 ? '' : text.substring(colon + 1);
    if (provider == null || key.isEmpty) {
      throw TomSecretsBundleException(
        'invalid',
        'a KMS key is aws:<key>, gcp:<key name> or azure:<key URL>, not '
            '"$text"',
      );
    }
    final ok = switch (provider) {
      TomSecretsKmsProvider.aws => !key.contains(RegExp(r'\s')),
      TomSecretsKmsProvider.gcp =>
        TomGcpKmsKeyEncryptionKey.keyNamePattern.hasMatch(key),
      TomSecretsKmsProvider.azure => RegExp(
        r'^https?://[^/]+/keys/[^/]+(/[^/]+)?/?$',
      ).hasMatch(key),
    };
    if (!ok) {
      throw TomSecretsBundleException('invalid', switch (provider) {
        TomSecretsKmsProvider.gcp =>
          'gcp:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k> is '
              'expected, not "$text"',
        TomSecretsKmsProvider.azure =>
          'azure:https://<vault>.vault.azure.net/keys/<name>[/<version>] '
              'is expected, not "$text"',
        TomSecretsKmsProvider.aws => 'an AWS KMS key has no spaces: "$text"',
      });
    }
    return TomSecretsKmsKey(provider, key);
  }

  /// The provider.
  final TomSecretsKmsProvider provider;

  /// The key's id at the provider.
  final String key;

  /// `<provider>:<key>`.
  @override
  String toString() => '${provider.name}:$key';

  /// The key-encryption key at the KMS, reached with the cloud identity
  /// [environment] describes (default the process's): AWS the static
  /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (`AWS_SESSION_TOKEN`)
  /// when set — a Lambda function's role is given so —, else the role it
  /// runs under; Google Cloud the workload's service account from the
  /// metadata server; Azure workload identity or the managed identity.
  /// [endpoint] replaces the provider's public one (a VPC endpoint, an
  /// emulator, a test; Azure takes the vault from the key); [region] the
  /// AWS region (default the ARN's, else `AWS_REGION`).
  TomKeyEncryptionKey keyEncryptionKey({
    Map<String, String>? environment,
    Uri? endpoint,
    String? region,
  }) {
    final env = environment ?? Platform.environment;
    switch (provider) {
      case TomSecretsKmsProvider.aws:
        final arn = RegExp(r'^arn:aws[^:]*:kms:([^:]+):').firstMatch(key);
        final r =
            region ??
            arn?.group(1) ??
            env['AWS_REGION'] ??
            env['AWS_DEFAULT_REGION'];
        if (r == null || r.isEmpty) {
          throw const TomSecretsBundleException(
            'invalid',
            'the AWS region is needed: a key ARN names it, else set '
                'AWS_REGION',
          );
        }
        return TomAwsKmsKeyEncryptionKey(
          id: 'tsm-bundle',
          kmsKeyId: key,
          region: r,
          credentials: _awsCredentials(env),
          endpoint: endpoint,
        );
      case TomSecretsKmsProvider.gcp:
        return TomGcpKmsKeyEncryptionKey(
          id: 'tsm-bundle',
          keyName: key,
          token: TomGoogleMetadataCredential(environment: env).source,
          endpoint: endpoint,
        );
      case TomSecretsKmsProvider.azure:
        final uri = Uri.parse(key);
        final segments = uri.pathSegments.where((s) => s.isNotEmpty).toList();
        return TomAzureKeyVaultKeyEncryptionKey(
          id: 'tsm-bundle',
          provider: TomAzureKeyVaultSecretsProvider(
            vaultUri: uri.replace(path: '/'),
            credential: TomAzureCredential.fromEnvironment(env),
          ),
          keyName: segments[1],
          keyVersion: segments.length > 2 ? segments[2] : null,
        );
    }
  }

  static TomAwsCredentialsSource _awsCredentials(Map<String, String> env) {
    final id = env['AWS_ACCESS_KEY_ID'];
    final secret = env['AWS_SECRET_ACCESS_KEY'];
    if (id != null && id.isNotEmpty && secret != null && secret.isNotEmpty) {
      final credentials = TomAwsCredentials(
        accessKeyId: id,
        secretAccessKey: secret,
        sessionToken: env['AWS_SESSION_TOKEN'],
      );
      return () async => credentials;
    }
    return TomAwsRoleCredentials(environment: env).source;
  }
}

/// One value of a bundle: [ref] (`<tsm reference>[#<field>]`, as it was
/// asked for), its text or bytes, and its [version] (the entry's last
/// modification and revision).
final class TomSecretsBundleValue {
  /// A text value.
  TomSecretsBundleValue.text(this.ref, String value, {required this.version})
    : _text = value,
      _bytes = null;

  /// A binary value.
  TomSecretsBundleValue.bytes(
    this.ref,
    List<int> value, {
    required this.version,
  }) : _text = null,
       _bytes = Uint8List.fromList(value);

  /// The reference.
  final String ref;

  /// Its version.
  final String version;

  final String? _text;
  final Uint8List? _bytes;

  /// Whether it is text.
  bool get isText => _text != null;

  /// The text; throws [StateError] for a binary value.
  String get text => _text ?? (throw StateError('$ref is binary: read bytes'));

  /// The bytes (UTF-8 of a text value).
  Uint8List get bytes => _bytes ?? Uint8List.fromList(utf8.encode(_text!));

  /// Never the value.
  @override
  String toString() => 'TomSecretsBundleValue($ref @$version)';

  Map<String, Object?> _toJson() => {
    'ref': ref,
    'value': _text ?? base64.encode(_bytes!),
    'version': version,
    if (_text == null) 'encoding': 'base64',
  };

  static TomSecretsBundleValue _fromJson(Object? json) {
    if (json is! Map ||
        json['ref'] is! String ||
        json['value'] is! String ||
        json['version'] is! String ||
        (json['encoding'] != null && json['encoding'] != 'base64')) {
      throw const TomSecretsBundleException(
        'format',
        'a value of the bundle is not {ref, value, version[, encoding]}',
      );
    }
    final ref = json['ref'] as String;
    final value = json['value'] as String;
    final version = json['version'] as String;
    return json['encoding'] == 'base64'
        ? TomSecretsBundleValue.bytes(
            ref,
            base64.decode(value),
            version: version,
          )
        : TomSecretsBundleValue.text(ref, value, version: version);
  }
}

/// The header of a bundle (protocol.md 6.30) as read: [header] the object,
/// [aad] the header line, [cipherOffset] where the ciphertext starts.
final class TomSecretsBundleHeader {
  const TomSecretsBundleHeader._(this.header, this.aad, this.cipherOffset);

  /// The header [data] begins with; throws [TomSecretsBundleException]
  /// (`format`) for anything 6.30 refuses: no header line within 4 KiB,
  /// not JSON, another format, members missing or extra, another version,
  /// a KMS provider other than aws, gcp or azure, a nonce not 12 bytes, a
  /// time not `YYYY-MM-DDTHH:MM:SSZ`, a header not in canonical form, no
  /// ciphertext.
  factory TomSecretsBundleHeader.read(List<int> data) {
    Never bad(String why) =>
        throw TomSecretsBundleException('format', 'not a tsm bundle: $why');
    var end = -1;
    for (var i = 0; i < data.length && i <= _maxHeader; i++) {
      if (data[i] == 0x0a) {
        end = i;
        break;
      }
    }
    if (end < 0) bad('no header line');
    final line = Uint8List.fromList(data.sublist(0, end + 1));
    final Object? json;
    try {
      json = jsonDecode(utf8.decode(line));
    } on FormatException {
      bad('the header is not JSON');
    }
    if (json is! Map<String, Object?> ||
        json['format'] != tomSecretsBundleFormat) {
      bad('the header names another format');
    }
    if (json.keys.toSet().length != _headerMembers.length ||
        !json.keys.toSet().containsAll(_headerMembers) ||
        json['version'] != 1) {
      bad('the header\'s members or version');
    }
    final kms = json['kms'];
    if (kms is! Map ||
        kms.length != 2 ||
        !TomSecretsKmsProvider.values.any((p) => p.name == kms['provider']) ||
        kms['key'] is! String ||
        (kms['key'] as String).isEmpty) {
      bad('the KMS key');
    }
    try {
      if (base64.decode('${json['nonce']}').length != 12) bad('the nonce');
      base64.decode('${json['wrappedKey']}');
    } on FormatException {
      bad('the nonce or wrapped key');
    }
    for (final name in ['created', 'expires']) {
      if (json[name] is! String ||
          !_timestamp.hasMatch(json[name]! as String)) {
        bad(name);
      }
    }
    if (json['id'] is! String || (json['id'] as String).isEmpty) bad('id');
    final canonical = utf8.encode('${_canonicalJson(json)}\n');
    if (canonical.length != line.length || !_bytesEqual(canonical, line)) {
      bad('the header is not in canonical form');
    }
    if (data.length < end + 1 + 16) bad('no ciphertext');
    return TomSecretsBundleHeader._(json, line, end + 1);
  }

  /// The header object.
  final Map<String, Object?> header;

  /// The header line, the associated data of the sealing.
  final Uint8List aad;

  /// Where the ciphertext starts.
  final int cipherOffset;

  /// The bundle's id.
  String get id => header['id']! as String;

  /// The KMS key its data key is wrapped by.
  TomSecretsKmsKey get kms {
    final k = header['kms']! as Map;
    return TomSecretsKmsKey(
      TomSecretsKmsProvider.values.byName(k['provider'] as String),
      k['key'] as String,
    );
  }

  /// When it was sealed.
  DateTime get created => DateTime.parse(header['created']! as String);

  /// When it expires.
  DateTime get expires => DateTime.parse(header['expires']! as String);

  /// What the data key is bound to at the KMS: `tsm-bundle:<id>`.
  String get dataKeyId => 'tsm-bundle:$id';
}

/// An opened bundle: its values by reference, who it was sealed for
/// ([subject]), when it was sealed and when it expires.
final class TomSecretsBundle {
  TomSecretsBundle._(this.header, this.subject, this.values);

  /// The header.
  final TomSecretsBundleHeader header;

  /// Who it was sealed for (the function, as `tsm bundle --subject` named
  /// it).
  final String subject;

  /// The values, in the order they were sealed.
  final List<TomSecretsBundleValue> values;

  /// When it was sealed.
  DateTime get created => header.created;

  /// When it expires: a bundle past it is refused at [open].
  DateTime get expires => header.expires;

  /// The value at [ref]; throws [TomSecretsBundleException] (`missing`).
  TomSecretsBundleValue value(String ref) =>
      values.where((v) => v.ref == ref).firstOrNull ??
      (throw TomSecretsBundleException(
        'missing',
        'the bundle holds no value at "$ref": seal it with that reference',
      ));

  /// Writes a bundle of [values] for [subject], expiring at [expires]
  /// (after now, at most a year), its data key wrapped by [kms] through
  /// [kek] (default the key [kms] names, reached with [environment]).
  static Future<Uint8List> seal({
    required List<TomSecretsBundleValue> values,
    required TomSecretsKmsKey kms,
    required DateTime expires,
    String subject = '',
    TomKeyEncryptionKey? kek,
    Map<String, String>? environment,
    DateTime? now,
  }) async {
    final created = _second(now ?? DateTime.now());
    final until = _second(expires);
    if (!until.isAfter(created) ||
        until.isAfter(created.add(tomSecretsBundleMaxLifetime))) {
      throw const TomSecretsBundleException(
        'invalid',
        'a bundle expires after now and at most a year from now',
      );
    }
    final refs = <String>{};
    for (final v in values) {
      if (!refs.add(v.ref)) {
        throw TomSecretsBundleException('invalid', '${v.ref} is named twice');
      }
    }
    final random = Random.secure();
    List<int> bytes(int n) => [for (var i = 0; i < n; i++) random.nextInt(256)];
    final id = base64Url.encode(bytes(16)).replaceAll('=', '');
    final nonce = bytes(12);
    final dataKey = Uint8List.fromList(bytes(32));
    final key = kek ?? kms.keyEncryptionKey(environment: environment);
    try {
      final List<int> wrapped;
      try {
        wrapped = await key.wrap(dataKey, keyId: 'tsm-bundle:$id');
      } on Object catch (e) {
        throw TomSecretsBundleException(
          'kms',
          'the KMS key $kms did not wrap the data key ($e)',
        );
      }
      final header = <String, Object?>{
        'created': _iso(created),
        'expires': _iso(until),
        'format': tomSecretsBundleFormat,
        'id': id,
        'kms': {'key': kms.key, 'provider': kms.provider.name},
        'nonce': base64.encode(nonce),
        'version': 1,
        'wrappedKey': base64.encode(wrapped),
      };
      final line = utf8.encode('${_canonicalJson(header)}\n');
      final plain = utf8.encode(
        _canonicalJson({
          'created': _iso(created),
          'subject': subject,
          'values': [for (final v in values) v._toJson()],
        }),
      );
      final box = await AesGcm.with256bits().encrypt(
        plain,
        secretKey: SecretKey(dataKey),
        nonce: nonce,
        aad: line,
      );
      plain.fillRange(0, plain.length, 0);
      return Uint8List.fromList([...line, ...box.cipherText, ...box.mac.bytes]);
    } finally {
      dataKey.fillRange(0, dataKey.length, 0);
    }
  }

  /// The bundle [data] opened: its data key unwrapped by the KMS key its
  /// header names (one KMS call) through [kek] (default that key, reached
  /// with [environment], at [endpoint] and in [region] as
  /// [TomSecretsKmsKey.keyEncryptionKey] reads them). An expired bundle is
  /// refused (`expired`) unless [allowExpired]: the values were fixed at
  /// deploy, a rotation needs a new bundle.
  static Future<TomSecretsBundle> open(
    List<int> data, {
    TomKeyEncryptionKey? kek,
    Map<String, String>? environment,
    Uri? endpoint,
    String? region,
    DateTime? now,
    bool allowExpired = false,
  }) async {
    final header = TomSecretsBundleHeader.read(data);
    if (!allowExpired && !header.expires.isAfter(now ?? DateTime.now())) {
      throw TomSecretsBundleException(
        'expired',
        'the bundle expired at ${header.header['expires']}: deploy a new '
            'one (tsm bundle)',
      );
    }
    final key =
        kek ??
        header.kms.keyEncryptionKey(
          environment: environment,
          endpoint: endpoint,
          region: region,
        );
    final List<int> dataKey;
    try {
      dataKey = await key.unwrap(
        base64.decode(header.header['wrappedKey']! as String),
        keyId: header.dataKeyId,
      );
    } on Object catch (e) {
      throw TomSecretsBundleException(
        'kms',
        'the KMS key ${header.kms} did not unwrap the bundle\'s data key '
            '($e): this function\'s identity may not decrypt with it, or the '
            'key is disabled',
      );
    }
    final List<int> plain;
    try {
      final rest = data.sublist(header.cipherOffset);
      plain = await AesGcm.with256bits().decrypt(
        SecretBox(
          rest.sublist(0, rest.length - 16),
          nonce: base64.decode(header.header['nonce']! as String),
          mac: Mac(rest.sublist(rest.length - 16)),
        ),
        secretKey: SecretKey(dataKey),
        aad: header.aad,
      );
    } on SecretBoxAuthenticationError {
      throw const TomSecretsBundleException(
        'sealed',
        'the bundle does not open under its data key: it was changed, or '
            'its header belongs to another bundle',
      );
    } finally {
      if (dataKey is Uint8List) dataKey.fillRange(0, dataKey.length, 0);
    }
    final Object? json;
    try {
      json = jsonDecode(utf8.decode(plain));
    } on FormatException {
      throw const TomSecretsBundleException(
        'format',
        'the bundle\'s plaintext is not JSON',
      );
    } finally {
      if (plain is Uint8List) plain.fillRange(0, plain.length, 0);
    }
    if (json is! Map ||
        json['values'] is! List ||
        json['subject'] is! String ||
        json['created'] != header.header['created']) {
      throw const TomSecretsBundleException(
        'format',
        'the bundle\'s plaintext is not {created, subject, values}',
      );
    }
    return TomSecretsBundle._(header, json['subject'] as String, [
      for (final v in json['values'] as List)
        TomSecretsBundleValue._fromJson(v),
    ]);
  }

  /// [open] of the file at [path].
  static Future<TomSecretsBundle> openFile(
    String path, {
    TomKeyEncryptionKey? kek,
    Map<String, String>? environment,
    Uri? endpoint,
    String? region,
    DateTime? now,
  }) async => open(
    await File(path).readAsBytes(),
    kek: kek,
    environment: environment,
    endpoint: endpoint,
    region: region,
    now: now,
  );
}

/// A Tom server's secrets provider over a deployed bundle:
/// `secret:bundle:<tsm reference>[#<field>]` in its configuration reads the
/// value sealed under that reference (the reference exactly as `tsm bundle`
/// was given it). The bundle is opened once, at the first fetch.
class TomBundleSecretsProvider implements TomSecretsProvider {
  /// A provider registered as [name] over the bundle [open] answers.
  TomBundleSecretsProvider(this._open, {this.name = 'bundle'});

  /// A provider over the bundle file at [path] (default `TSM_BUNDLE`, else
  /// `secrets.tsmb` in the working directory), its data key unwrapped with
  /// the process's cloud identity.
  factory TomBundleSecretsProvider.file({
    String? path,
    String name = 'bundle',
    Map<String, String>? environment,
  }) {
    final env = environment ?? Platform.environment;
    final file = path ?? env['TSM_BUNDLE'] ?? 'secrets.tsmb';
    return TomBundleSecretsProvider(
      () => TomSecretsBundle.openFile(file, environment: env),
      name: name,
    );
  }

  final Future<TomSecretsBundle> Function() _open;
  Future<TomSecretsBundle>? _bundle;

  @override
  final String name;

  @override
  Future<TomSecretPayload> fetch(TomSecretReference reference) async {
    final ref = TomLocalSecretsProvider.tsmReferenceOf(reference);
    try {
      final value = (await (_bundle ??= _open())).value(ref);
      if (!value.isText) {
        throw TomSecretsException(
          'secrets.bundle.binary_not_text',
          'The bundled secret "$ref" is binary; a configuration value is '
              'text.',
          parameters: {'provider': name, 'reference': ref},
        );
      }
      return TomSecretPayload.field(value.text, version: value.version);
    } on TomSecretsBundleException catch (e) {
      if (e.code != 'missing') _bundle = null;
      throw TomSecretsException(
        e.code == 'missing'
            ? 'secrets.fetch.not_found'
            : 'secrets.fetch.failed',
        e.message,
        parameters: {'provider': name, 'reference': ref, 'code': e.code},
      );
    }
  }

  @override
  Future<void> close() async {}
}

DateTime _second(DateTime t) {
  final u = t.toUtc();
  return DateTime.utc(u.year, u.month, u.day, u.hour, u.minute, u.second);
}

String _iso(DateTime t) => '${_second(t).toIso8601String().split('.').first}Z';

/// JSON with object members sorted by name and no whitespace (protocol.md
/// 9.1's canonical form, as the header and the plaintext are written).
String _canonicalJson(Object? value) => jsonEncode(_sorted(value));

Object? _sorted(Object? value) => switch (value) {
  final Map<Object?, Object?> m => SplayTreeMap<String, Object?>.fromIterables(
    m.keys.map((k) => '$k'),
    m.values.map(_sorted),
  ),
  final List<Object?> l => [for (final x in l) _sorted(x)],
  _ => value,
};

bool _bytesEqual(List<int> a, List<int> b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
