// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The client endpoint (protocol.md section 5): the connection, `hello`,
/// `get`, `getMany` and `getFile` [B].
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'discovery.dart';
import 'file_key.dart';
import 'errors.dart';
import 'frames.dart';
import 'entry_request.dart';
import 'fingerprints.dart';
import 'generated.dart';
import 'peer_check.dart';
import 'reference.dart';
import 'env_profile.dart';
import 'value.dart';
import 'vault_listing.dart';
import 'version.dart';

/// Receives the progress notices of a waiting request.
typedef TomSecretsProgressCallback = void Function(TomSecretsProgress progress);

/// What the service said in `welcome`.
final class TomSecretsWelcome {
  /// The welcome's members.
  const TomSecretsWelcome({
    required this.protocol,
    required this.serviceVersion,
    required this.features,
    required this.host,
    required this.platform,
  });

  /// The protocol version spoken on this connection.
  final int protocol;

  /// The service's version.
  final String serviceVersion;

  /// The optional features the service offers (section 8).
  final Set<String> features;

  /// The service's host name (the current value of the `host` dimension).
  final String host;

  /// `macos`, `linux`, `windows`, `ios` or `android`.
  final String platform;
}

/// The protocol version this library speaks.
const int tomSecretsProtocol = 1;

/// The features this library takes (protocol.md 8): binary frames,
/// `getFile`, `match` and `propose` [B], `passkey` [C], realms in
/// references, environment profiles, file keys, generated and requested
/// entries, fingerprints, configuration entries, the vault listing [D].
const List<String> tomSecretsClientFeatures = [
  'binary',
  'getFile',
  'match',
  'propose',
  'passkey',
  'realms',
  'profiles',
  'fileKeys',
  'generate',
  'requests',
  'fingerprints',
  'config',
  'vaults',
];

/// How long a call is tried again after `not_running` or a dropped
/// connection by default (protocol.md 6.31 `retryWindowMs`).
const Duration tomSecretsDefaultRetryWindow = Duration(seconds: 10);

/// The most references one `getMany` carries.
const int tomSecretsMaxGetMany = 256;

/// A client of the Tom Secrets Manager's secrets service.
///
/// One connection, opened by the first call (or [open]); after `not_running`
/// or a dropped connection the next call connects again. A call that finds
/// the service not running, or whose connection drops while it waits, is
/// tried again for [retryWindow] (protocol.md 6.31: a service restarting
/// in a rolling update fails no request). Calls may overlap.
/// A Dart isolate has its own client; there is no `fork` to guard against.
/// The library logs nothing: no value, token or payload.
final class TomSecretsClient {
  /// A client that connects on its first call.
  ///
  /// - [clientName]: shown in approval prompts, never trusted; default the
  ///   executable's name.
  /// - [clientToken]: a client token the program was given before (7.4),
  ///   sent in every `hello`; the library never stores one itself.
  /// - [environment] and [operatingSystem]: where the service is looked for
  ///   (default the process's; `TSM_RUNTIME_DIR` names the directory for
  ///   containers and tests).
  /// - [connectTimeout]: how long connecting and the `welcome` may take.
  /// - [retryWindow]: how long a call is tried again after `not_running` or
  ///   a dropped connection (protocol.md 6.31 `retryWindowMs`; default 10
  ///   seconds; [Duration.zero]: never).
  /// - [inspector]: what the client measures of the endpoint before it sends
  ///   anything (protocol.md 3.3); default this OS's. For tests that run
  ///   another OS's layout ([operatingSystem]) on this one.
  TomSecretsClient({
    String? clientName,
    this.clientToken,
    Map<String, String>? environment,
    String? operatingSystem,
    this.connectTimeout = const Duration(seconds: 10),
    this.retryWindow = tomSecretsDefaultRetryWindow,
    TomSecretsClientInspector? inspector,
  }) : clientName = clientName ?? _executableName(),
       _environment = environment ?? Platform.environment,
       _operatingSystem = operatingSystem ?? Platform.operatingSystem,
       _inspector = inspector ?? const TomSecretsSystemClientInspector();

  /// Creates a client and connects it, so a missing service shows at once
  /// (`not_running`).
  static Future<TomSecretsClient> connect({
    String? clientName,
    String? clientToken,
    Map<String, String>? environment,
    String? operatingSystem,
    Duration connectTimeout = const Duration(seconds: 10),
    Duration retryWindow = tomSecretsDefaultRetryWindow,
    TomSecretsClientInspector? inspector,
  }) async {
    final client = TomSecretsClient(
      clientName: clientName,
      clientToken: clientToken,
      environment: environment,
      operatingSystem: operatingSystem,
      connectTimeout: connectTimeout,
      retryWindow: retryWindow,
      inspector: inspector,
    );
    await client.open();
    return client;
  }

  /// The process's shared client, created on first use with the defaults.
  static TomSecretsClient get shared => _shared ??= TomSecretsClient();
  static TomSecretsClient? _shared;

  /// The name `hello` gives the program.
  final String clientName;

  /// The client token sent in every `hello`, when the program has one.
  final String? clientToken;

  /// How long connecting and the `welcome` may take.
  final Duration connectTimeout;

  /// How long a call is tried again after `not_running` or a dropped
  /// connection (protocol.md 6.31).
  final Duration retryWindow;
  final Map<String, String> _environment;
  final String _operatingSystem;
  final TomSecretsClientInspector _inspector;

  _Connection? _connection;
  Future<_Connection>? _connecting;

  /// Raised by [close]: a call the caller's close ended is not tried again.
  int _closes = 0;

  /// The `welcome` of the current connection, or null when not connected.
  TomSecretsWelcome? get welcome =>
      _connection?.closed ?? true ? null : _connection!.welcome;

  /// Connects, unless a connection is open.
  Future<void> open() async {
    await _connected();
  }

  /// Closes the connection; a later call connects again.
  Future<void> close() async {
    _closes++;
    final connection = _connection;
    _connection = null;
    await connection?.close();
  }

  /// Reads one secret.
  ///
  /// [reference] is parsed locally first; a malformed one fails as
  /// `malformed` without a round trip. [field] names the field when the
  /// reference names none (the same field in both is sent once; two
  /// different ones are `malformed`, reason `field_twice`). With [wait]
  /// (default true) the service waits for an unlock or an approval, up to
  /// [timeout] (sent as `timeoutMs`, capped by the service); [onProgress]
  /// hears why it waits, with the approval code when there is one. With
  /// [wait] false it answers at once: `locked` when locked, `denied` reason
  /// `approval_needed` when no grant covers the request, whose prompt still
  /// goes to the approvers (an "always" there covers the next request).
  /// [wantClientToken] asks for a client token with an "always" approval.
  /// With [waitOnRateLimit] a `rate_limited` answer is waited out and the
  /// request sent again; `denied`, `ambiguous` and `not_found` are never
  /// retried. [command] is the real path of the program the caller starts
  /// with the value: `tsm run` sends it, and the service believes it only
  /// from its own `tsm`, binding a lasting grant to that program
  /// (protocol.md 5.2, 7.3). **[D]** [purpose] says why the value is read
  /// (one line of at most 512 bytes, `deploy web-api to integration`): the
  /// approval prompt shows it and the audit records it with the reference;
  /// it never decides anything, and a service that does not know it ignores
  /// it.
  Future<TomSecretValue> get(
    String reference, {
    String? field,
    Map<String, String>? dimensions,
    bool wait = true,
    Duration? timeout,
    bool wantClientToken = false,
    TomSecretsProgressCallback? onProgress,
    bool waitOnRateLimit = false,
    String? command,
    String? purpose,
  }) async {
    final item = _item(reference, field, dimensions);
    if (purpose != null) _checkPurpose(purpose);
    if (_namesRealm(reference)) await _requireRealms();
    final answer = await _request(
      {
        'op': 'get',
        ...item,
        if (!wait) 'wait': false,
        if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
        if (wantClientToken) 'wantClientToken': true,
        'command': ?command,
        'purpose': ?purpose,
      },
      onProgress: onProgress,
      waitOnRateLimit: waitOnRateLimit,
    );
    return _valueOf(reference, answer);
  }

  /// Reads several secrets under one approval prompt (1 to 256); the results
  /// come in request order, each a value or an error. Every reference is
  /// parsed locally first.
  ///
  /// An empty list or one over [tomSecretsMaxGetMany] is a mistake of the
  /// caller, not an answer of the service: it throws [ArgumentError] before
  /// anything is sent, as the other language clients throw their argument
  /// error (TypeScript a `RangeError`). [command] is the real path of the
  /// program the caller starts with the values, and [purpose] why they are
  /// read, as for [get].
  Future<List<TomSecretResult>> getMany(
    List<TomSecretRequest> requests, {
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
    bool waitOnRateLimit = false,
    String? command,
    TomSecretsEnvPlan? profile,
    String? purpose,
  }) async {
    if (requests.isEmpty || requests.length > tomSecretsMaxGetMany) {
      throw ArgumentError.value(
        requests.length,
        'requests',
        'a getMany carries 1 to $tomSecretsMaxGetMany references',
      );
    }
    final items = [
      for (final r in requests) _item(r.reference, r.field, r.dimensions),
    ];
    if (purpose != null) _checkPurpose(purpose);
    if (requests.any((r) => _namesRealm(r.reference))) await _requireRealms();
    final answer = await _request(
      {
        'op': 'getMany',
        'refs': items,
        if (!wait) 'wait': false,
        if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
        'command': ?command,
        'purpose': ?purpose,
        'profile': ?profile?.request,
      },
      onProgress: onProgress,
      waitOnRateLimit: waitOnRateLimit,
    );
    if (answer['op'] != 'values' || answer['results'] is! List) {
      throw _protocolError('getMany was answered ${answer['op']}');
    }
    final results = (answer['results']! as List).cast<Object?>();
    if (results.length != requests.length) {
      throw _protocolError('getMany got ${results.length} results');
    }
    return [
      for (var i = 0; i < results.length; i++)
        _resultOf(requests[i].reference, results[i]),
    ];
  }

  /// **[D]** The plan of environment profile [profile] under [dims]
  /// (protocol.md 5.9): its variables with their references, deliveries and
  /// the overlays that won, never a value. Fails as `unsupported` when the
  /// service does not offer the feature `profiles`; a profile that does not
  /// resolve as the service answers it (`not_found`, `malformed` with its
  /// reason).
  Future<TomSecretsEnvPlan> resolveProfile(
    String profile, {
    Map<String, String> dims = const {},
  }) async {
    final connection = await _connected();
    _requireFeatures(connection, 'profile.resolve', const ['profiles']);
    if (_namesRealm(profile)) await _requireRealms();
    final answer = await _request({
      'op': 'profile.resolve',
      'profile': profile,
      'dims': dims,
    });
    if (answer['op'] != 'profile.plan') {
      throw _protocolError('profile.resolve was answered ${answer['op']}');
    }
    return TomSecretsEnvPlan.fromJson(answer);
  }

  /// **[D]** Loads environment profile [profile] under [dims] (protocol.md
  /// 5.9): its plan, then every variable's value in one `getMany` naming
  /// the profile (one approval for all of them). A profile changed between
  /// the two is resolved once more. [command] is the program the caller
  /// starts with the values, [purpose] why, as for [getMany]. Dispose the
  /// answer.
  Future<TomSecretsLoadedProfile> loadProfile(
    String profile, {
    Map<String, String> dims = const {},
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
    bool waitOnRateLimit = false,
    String? command,
    String? purpose,
  }) async {
    for (var attempt = 0; ; attempt++) {
      final plan = await resolveProfile(profile, dims: dims);
      if (plan.variables.isEmpty) return TomSecretsLoadedProfile(plan, []);
      try {
        final results = await getMany(
          [
            for (final v in plan.variables)
              TomSecretRequest(v.reference, dimensions: plan.dimensions),
          ],
          wait: wait,
          timeout: timeout,
          onProgress: onProgress,
          waitOnRateLimit: waitOnRateLimit,
          command: command,
          profile: plan,
          purpose: purpose,
        );
        return TomSecretsLoadedProfile(plan, results);
      } on TomSecretsClientException catch (e) {
        if (attempt > 0 || e.details['reason'] != 'profile_changed') rethrow;
      }
    }
  }

  /// **[B]** Reads an attachment or a typed key as bytes, over binary
  /// frames. Fails as `unsupported` when the service does not offer the
  /// features `binary` and `getFile`. [command] is the real path of the
  /// program the caller starts with the file, and [purpose] why it is read,
  /// as for [get].
  Future<TomSecretFile> getFile(
    String reference, {
    String? field,
    Map<String, String>? dimensions,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
    String? command,
    String? purpose,
  }) async {
    final item = _item(reference, field, dimensions);
    if (purpose != null) _checkPurpose(purpose);
    final connection = await _connected();
    _requireFeatures(connection, 'getFile', const ['binary', 'getFile']);
    if (_namesRealm(reference)) {
      _requireFeatures(connection, 'a reference naming a realm', const [
        'realms',
      ]);
    }
    final answer = await _request({
      'op': 'getFile',
      ...item,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
      'command': ?command,
      'purpose': ?purpose,
    }, onProgress: onProgress);
    if (answer['op'] != 'end') {
      throw _protocolError('getFile was answered ${answer['op']}');
    }
    final file = answer['_file']! as Map<String, Object?>;
    final bytes = answer['_bytes']! as Uint8List;
    final sha = crypto.sha256.convert(bytes).toString();
    if (file['size'] != bytes.length || answer['sha256'] != sha) {
      bytes.fillRange(0, bytes.length, 0);
      throw _protocolError('the file does not match its size or sha256');
    }
    return TomSecretFile(reference, file['name']! as String, bytes);
  }

  /// Whether [reference] (parsed already) names a realm (protocol.md 4.8).
  static bool _namesRealm(String reference) =>
      TomSecretReference.parse(reference).realmGiven;

  /// A reference naming a realm goes only to a service that offers the
  /// feature `realms` (protocol.md 4.8); to another it fails here as
  /// `unsupported`, so it is never read in the default realm.
  Future<void> _requireRealms() async => _requireFeatures(
    await _connected(),
    'a reference naming a realm',
    const ['realms'],
  );

  void _requireFeatures(
    _Connection connection,
    String op,
    List<String> features,
  ) {
    final missing = features.where(
      (f) => !connection.welcome.features.contains(f),
    );
    if (missing.isNotEmpty) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.unsupported,
        'the service does not offer $op (features ${missing.join(', ')})',
        details: {'features': missing.toList()},
      );
    }
  }

  /// **[B]** The login entries of the web page [url] (a login form in a
  /// frame: [frameUrl]) that this client's grants cover, never a value
  /// (protocol.md 5.5 `match`): the exact host first, then the last used.
  /// Answered only for the browser host and the developer-tool helpers;
  /// any other client gets `denied` (reason `not_allowed_op`). Fails as
  /// `unsupported` when the service does not offer `match`.
  ///
  /// [userName] keeps only that user's logins. [pick] (the helpers only,
  /// git's lookup) asks for one login of the host: the one the grants
  /// decide, else the one the user picks at the app's prompt (remembered
  /// with "always"; with "once" this connection may read it once); none
  /// when nobody answers. [onProgress] hears `pending` `unlock` or
  /// `approval` meanwhile.
  Future<List<TomSecretsLoginCandidate>> match(
    String url, {
    String? frameUrl,
    String? userName,
    bool pick = false,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
  }) async {
    _requireFeatures(await _connected(), 'match', const ['match']);
    final answer = await _request({
      'op': 'match',
      'url': url,
      'frameUrl': ?frameUrl,
      'userName': ?userName,
      if (pick) 'pick': true,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    }, onProgress: onProgress);
    if (answer['op'] != 'matches') {
      throw _protocolError('match was answered ${answer['op']}');
    }
    return [
      for (final c in (answer['candidates'] as List? ?? const []))
        if (c is Map) TomSecretsLoginCandidate.fromJson(c.cast()),
    ];
  }

  /// **[B]** Proposes a login for the user to save in the manager app
  /// (protocol.md 5.5 `propose`): the service passes it to the attached app
  /// and keeps nothing. Only for the browser host and the helpers with a
  /// grant; with no app attached `unavailable` (reason `no_app`). Fails as
  /// `unsupported` when the service does not offer `propose`. Answers
  /// whether the vaults hold the credential already (a helper's, which is
  /// then not proposed, DP-52).
  Future<bool> propose({
    required String url,
    required String userName,
    required String password,
    String? title,
  }) async {
    _requireFeatures(await _connected(), 'propose', const ['propose']);
    final answer = await _request({
      'op': 'propose',
      'url': url,
      'title': ?title,
      'userName': userName,
      'password': password,
    });
    if (answer['op'] != 'accepted') {
      throw _protocolError('propose was answered ${answer['op']}');
    }
    return answer['known'] == true;
  }

  /// **[D]** The login entries naming the file [fileKey]
  /// (`tom-file:sha256:<hex>`, protocol.md 5.7 the `file` rule) that this
  /// client's grants cover, never a value (`match` with `fileKey`, 5.5).
  /// For the helpers only; any other client gets `denied` (reason
  /// `not_allowed_op`). [pick] asks for one login, as git's lookup does:
  /// the one the grants decide, else the one the user picks at the app's
  /// prompt. Fails as `unsupported` when the service does not offer
  /// `fileKeys`, and throws [ArgumentError] for a text that is no file key.
  Future<List<TomSecretsLoginCandidate>> matchFile(
    String fileKey, {
    String? userName,
    bool pick = false,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
  }) async {
    _checkFileKey(fileKey, 'fileKey');
    _requireFeatures(await _connected(), 'match', const ['match', 'fileKeys']);
    final answer = await _request({
      'op': 'match',
      'fileKey': fileKey,
      'userName': ?userName,
      if (pick) 'pick': true,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    }, onProgress: onProgress);
    if (answer['op'] != 'matches') {
      throw _protocolError('match was answered ${answer['op']}');
    }
    return [
      for (final c in (answer['candidates'] as List? ?? const []))
        if (c is Map) TomSecretsLoginCandidate.fromJson(c.cast()),
    ];
  }

  /// **[D]** Proposes the password of the file [fileKey] for the user to save
  /// in the manager app (`propose` with `fileKey`, protocol.md 5.5): [title]
  /// the file's name, [toModify] when it is the password to modify (kept in
  /// the entry field `OfficeModifyPassword`). For the helpers with a grant;
  /// with no app attached `unavailable` (reason `no_app`). Answers whether
  /// the vaults hold that password for the file already (then not
  /// proposed).
  Future<bool> proposeFile({
    required String fileKey,
    required String title,
    required String password,
    String userName = '',
    bool toModify = false,
  }) async {
    _checkFileKey(fileKey, 'fileKey');
    _requireFeatures(await _connected(), 'propose', const [
      'propose',
      'fileKeys',
    ]);
    final answer = await _request({
      'op': 'propose',
      'fileKey': fileKey,
      'title': title,
      'userName': userName,
      'password': password,
      if (toModify) 'toModify': true,
    });
    if (answer['op'] != 'accepted') {
      throw _protocolError('propose was answered ${answer['op']}');
    }
    return answer['known'] == true;
  }

  /// **[D]** Moves the file key [fromKey] to [toKey] on the login entries
  /// this client's grants cover (`rekeyFile`, protocol.md 5.5): a file saved
  /// with new bytes keeps its password. The service writes the vaults
  /// itself, without a prompt; an entry no grant covers is left alone. For
  /// the helpers only. Answers how many entries were changed.
  Future<int> rekeyFile(String fromKey, String toKey) async {
    _checkFileKey(fromKey, 'fromKey');
    _checkFileKey(toKey, 'toKey');
    _requireFeatures(await _connected(), 'rekeyFile', const ['fileKeys']);
    final answer = await _request({
      'op': 'rekeyFile',
      'fromKey': fromKey,
      'toKey': toKey,
    });
    if (answer['op'] != 'rekeyed') {
      throw _protocolError('rekeyFile was answered ${answer['op']}');
    }
    final entries = answer['entries'];
    return entries is int ? entries : 0;
  }

  /// **[D]** Has the service make the value of the entry [reference] names
  /// (`generate`, protocol.md 5.10): a [kind] of [tomSecretsGenerationKinds]
  /// with its [params], as the overlay of [dimensions], for [purpose] (one
  /// line, shown to the approver and audited). Answers the entry's
  /// reference and, for a key pair, its public half; never the value, which
  /// [get] or [getFile] read when a tool needs it. An entry there is
  /// `denied` reason `exists` unless [replace] (the old value kept in its
  /// history). An approver confirms the generation ([onProgress] hears
  /// `pending` `approval`), except in a development vault on a device whose
  /// profile relaxes its checks, where this client's grant decides it.
  ///
  /// [reference] is checked locally first: a path reference without a
  /// field (`malformed`, reason `ref`), [kind] a known kind and [purpose]
  /// one line (`malformed`, reasons `kind`, `purpose`). Fails as
  /// `unsupported` when the service does not offer `generate`.
  Future<TomSecretGenerated> generate(
    String reference, {
    required String kind,
    required String purpose,
    Map<String, Object?> params = const {},
    Map<String, String>? dimensions,
    bool replace = false,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
  }) async {
    final parsed = TomSecretReference.parse(reference);
    if (parsed.target is! TomSecretPathTarget || parsed.fieldGiven) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'generate names an entry by its store and path, without a field',
        details: {'reason': 'ref'},
      );
    }
    if (!tomSecretsGenerationKinds.contains(kind)) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'no kind $kind (${tomSecretsGenerationKinds.join(', ')})',
        details: {'reason': 'kind'},
      );
    }
    _checkPurpose(purpose);
    final connection = await _connected();
    _requireFeatures(connection, 'generate', const ['generate']);
    if (parsed.realmGiven) {
      _requireFeatures(connection, 'a reference naming a realm', const [
        'realms',
      ]);
    }
    final answer = await _request({
      'op': 'generate',
      'ref': reference,
      'kind': kind,
      if (params.isNotEmpty) 'params': params,
      if (dimensions != null && dimensions.isNotEmpty) 'dimensions': dimensions,
      'purpose': purpose,
      if (replace) 'replace': true,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    }, onProgress: onProgress);
    if (answer['op'] != 'generated') {
      throw _protocolError('generate was answered ${answer['op']}');
    }
    final public = answer['public'];
    return TomSecretGenerated(
      ref: answer['ref']! as String,
      store: answer['store']! as String,
      uuid: answer['uuid']! as String,
      replaced: answer['replaced'] == true,
      publicHalf: public is Map
          ? TomSecretPublicHalf(
              public['format']! as String,
              public['value']! as String,
            )
          : null,
    );
  }

  /// **[D]** Asks the user to fill the entry [reference] names
  /// (`entry.request`, protocol.md 5.11): the service makes it with
  /// [fields] empty (or adds the fields an existing entry lacks, its values
  /// kept) and marks it requested for [purpose]; the apps list it until the
  /// user filled it. Answers the entry's reference and the link that opens
  /// it in the app, never a value. Decided by this client's grant of the
  /// reference, with no prompt: none is `denied` (reason `not_granted`).
  ///
  /// Checked locally first: a path reference without a field (`malformed`,
  /// reason `ref`), 1 to 32 fields each named once (`fields`), a purpose of
  /// one line (`purpose`). Fails as `unsupported` when the service does not
  /// offer `requests`.
  Future<TomSecretRequested> request(
    String reference, {
    required List<TomSecretRequestedField> fields,
    required String purpose,
    Map<String, String>? dimensions,
    bool wait = true,
    Duration? timeout,
  }) async {
    final parsed = _requestTarget(reference);
    final names = {for (final f in fields) f.name};
    if (fields.isEmpty || fields.length > 32 || names.length != fields.length) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'a request names 1 to 32 fields, each once',
        details: {'reason': 'fields'},
      );
    }
    _checkPurpose(purpose);
    await _requireRequests(parsed);
    final answer = await _request({
      'op': 'entry.request',
      'ref': reference,
      'fields': [for (final f in fields) f.toJson()],
      if (dimensions != null && dimensions.isNotEmpty) 'dimensions': dimensions,
      'purpose': purpose,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    });
    if (answer['op'] != 'entry.requested') {
      throw _protocolError('entry.request was answered ${answer['op']}');
    }
    return TomSecretRequested(
      ref: answer['ref']! as String,
      store: answer['store']! as String,
      uuid: answer['uuid']! as String,
      link: answer['link']! as String,
      existed: answer['existed'] == true,
    );
  }

  /// **[D]** Which fields of the entry [reference] names are set
  /// (`entry.state`, protocol.md 5.11): [fields], or the fields it was
  /// requested with; never a value. Decided by this client's grant of the
  /// reference (none: `denied`, reason `not_granted`). Fails as
  /// `unsupported` when the service does not offer `requests`.
  Future<TomSecretFieldStates> entryState(
    String reference, {
    Map<String, String>? dimensions,
    List<String>? fields,
    bool wait = true,
    Duration? timeout,
  }) async {
    final parsed = TomSecretReference.parse(reference);
    await _requireRequests(parsed);
    final answer = await _request({
      'op': 'entry.state',
      'ref': reference,
      if (dimensions != null && dimensions.isNotEmpty) 'dimensions': dimensions,
      'fields': ?fields,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    });
    if (answer['op'] != 'entry.fields') {
      throw _protocolError('entry.state was answered ${answer['op']}');
    }
    final requested = answer['requested'];
    return TomSecretFieldStates(
      ref: answer['ref']! as String,
      store: answer['store']! as String,
      uuid: answer['uuid']! as String,
      fields: {
        for (final MapEntry(:key, :value)
            in ((answer['fields'] as Map?) ?? const {}).entries)
          key as String: value == 'set',
      },
      requested: requested is Map
          ? TomSecretRequestMarker(
              program: requested['program'] as String? ?? '',
              client: requested['client'] as String?,
              purpose: requested['purpose'] as String? ?? '',
              at:
                  DateTime.tryParse(requested['at'] as String? ?? '') ??
                  DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
            )
          : null,
    );
  }

  /// [reference] parsed as an entry a request names: a path reference
  /// without a field, else `malformed` (reason `ref`).
  static TomSecretReference _requestTarget(String reference) {
    final parsed = TomSecretReference.parse(reference);
    if (parsed.target is! TomSecretPathTarget || parsed.fieldGiven) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'a request names an entry by its store and path, without a field',
        details: {'reason': 'ref'},
      );
    }
    return parsed;
  }

  static void _checkPurpose(String purpose) {
    if (purpose.trim().isEmpty ||
        purpose.contains('\n') ||
        utf8.encode(purpose).length > 512) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'the purpose is one line of at most 512 bytes',
        details: {'reason': 'purpose'},
      );
    }
  }

  /// **[D]** The fingerprints of [requests]' values in [context]
  /// (protocol.md 5.12): a keyed hash of each value with its entry's
  /// version, one result per request in order, never a value. Decided as a
  /// [getMany] of the same references (a grant, else a prompt naming the
  /// context). [context] is one line of 1 to 256 bytes (else `malformed`,
  /// reason `context`, nothing sent); all references of one realm. Fails as
  /// `unsupported` when the service does not offer the feature
  /// `fingerprints`. [purpose] as for [get].
  Future<List<TomSecretFingerprintResult>> fingerprints(
    List<TomSecretRequest> requests, {
    required String context,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
    String? purpose,
  }) async {
    if (requests.isEmpty || requests.length > tomSecretsMaxGetMany) {
      throw ArgumentError.value(
        requests.length,
        'requests',
        'a fingerprint request carries 1 to $tomSecretsMaxGetMany references',
      );
    }
    final items = [
      for (final r in requests) _item(r.reference, r.field, r.dimensions),
    ];
    _checkContext(context);
    if (purpose != null) _checkPurpose(purpose);
    await _requireFingerprints(requests.map((r) => r.reference));
    final answer = await _request({
      'op': 'fingerprint',
      'refs': items,
      'context': context,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
      'purpose': ?purpose,
    }, onProgress: onProgress);
    if (answer['op'] != 'fingerprints' || answer['results'] is! List) {
      throw _protocolError('fingerprint was answered ${answer['op']}');
    }
    final results = (answer['results']! as List).cast<Object?>();
    if (results.length != requests.length) {
      throw _protocolError('fingerprint got ${results.length} results');
    }
    return [
      for (final r in results)
        switch (r) {
          {'op': 'error'} => TomSecretFingerprintResult.error(
            TomSecretsClientException.fromError((r as Map).cast()),
          ),
          final Map m => TomSecretFingerprintResult.fingerprint(
            _fingerprintOf(m.cast()),
          ),
          _ => throw _protocolError('a fingerprint result is no object'),
        },
    ];
  }

  /// **[D]** Whether [candidate] (a `String`, sent as text, or a
  /// `List<int>`, sent as bytes) is the same value as [reference]'s in
  /// [context] (protocol.md 5.12): the service computes both fingerprints
  /// and compares them, so its key never leaves it. Answers the value's
  /// fingerprint and version too, never the value. Decided as a [get] of
  /// the reference; [context] and [purpose] as for [fingerprints].
  Future<TomSecretFingerprintComparison> compareFingerprint(
    String reference, {
    required String context,
    required Object candidate,
    String? field,
    Map<String, String>? dimensions,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
    String? purpose,
  }) async {
    final item = _item(reference, field, dimensions);
    _checkContext(context);
    if (purpose != null) _checkPurpose(purpose);
    final String text;
    final String encoding;
    switch (candidate) {
      case final String t:
        text = t;
        encoding = 'utf8';
      case final List<int> bytes:
        text = base64.encode(bytes);
        encoding = 'base64';
      default:
        throw ArgumentError.value(
          candidate,
          'candidate',
          'a candidate is a String or bytes',
        );
    }
    await _requireFingerprints([reference]);
    final answer = await _request({
      'op': 'fingerprint.compare',
      ...item,
      'context': context,
      'candidate': text,
      if (encoding != 'utf8') 'encoding': encoding,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
      'purpose': ?purpose,
    }, onProgress: onProgress);
    if (answer['op'] != 'fingerprint.compared' || answer['same'] is! bool) {
      throw _protocolError('fingerprint.compare was answered ${answer['op']}');
    }
    return TomSecretFingerprintComparison(
      same: answer['same']! as bool,
      fingerprint: _fingerprintOf(answer),
    );
  }

  /// **[D]** The plain fields of the configuration entry [reference]
  /// names (protocol.md 5.13): configuration shared like a secret but not
  /// secret, such as a publisher profile. Decided by the caller's grant of
  /// the reference with no prompt; an entry of another type is refused
  /// (`denied`, reason `not_config`), so it never answers a secret.
  /// [reference] names an entry, not a field (else `malformed`, reason
  /// `ref`, nothing sent). Fails as `unsupported` when the service does not
  /// offer the feature `config`. [purpose] as for [get].
  Future<TomSecretConfig> config(
    String reference, {
    Map<String, String>? dimensions,
    bool wait = true,
    Duration? timeout,
    String? purpose,
  }) async {
    final parsed = TomSecretReference.parse(reference);
    if (parsed.fieldGiven) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'config.get names an entry, not a field',
        details: {'reason': 'ref'},
      );
    }
    if (purpose != null) _checkPurpose(purpose);
    final connection = await _connected();
    _requireFeatures(connection, 'a configuration entry', const ['config']);
    if (parsed.realmGiven) {
      _requireFeatures(connection, 'a reference naming a realm', const [
        'realms',
      ]);
    }
    final answer = await _request({
      'op': 'config.get',
      'ref': reference,
      if (dimensions != null && dimensions.isNotEmpty) 'dimensions': dimensions,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
      'purpose': ?purpose,
    });
    final version = answer['version'];
    final fields = answer['fields'];
    if (answer['op'] != 'config' || version is! Map || fields is! Map) {
      throw _protocolError('config.get was answered ${answer['op']}');
    }
    return TomSecretConfig(
      ref: answer['ref']! as String,
      store: answer['store']! as String,
      uuid: answer['uuid']! as String,
      fields: Map.unmodifiable(fields.cast<String, String>()),
      version: TomSecretVersion(
        modified: DateTime.parse(version['modified']! as String),
        revision: version['revision']! as String,
      ),
    );
  }

  /// **[D]** The vaults this device serves, with their kinds, environments
  /// and the realm's security profile (protocol.md 5.14): no entry and no
  /// value. Answered to a client holding at least one grant, with no
  /// prompt (`denied`, reason `not_granted`, otherwise); [realm] a further
  /// realm's (the feature `realms`). Fails as `unsupported` when the
  /// service does not offer the feature `vaults`.
  Future<List<TomSecretVault>> vaults({
    String? realm,
    bool wait = true,
    Duration? timeout,
  }) async {
    final connection = await _connected();
    _requireFeatures(connection, 'the vault listing', const ['vaults']);
    if (realm != null) {
      _requireFeatures(connection, 'a realm', const ['realms']);
    }
    final answer = await _request({
      'op': 'vaults.list',
      'realm': ?realm,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    });
    final items = answer['items'];
    if (answer['op'] != 'vaults' || items is! List) {
      throw _protocolError('vaults.list was answered ${answer['op']}');
    }
    return [
      for (final i in items.cast<Map>())
        TomSecretVault(
          store: i['store']! as String,
          realm: i['realm'] as String?,
          kind: i['kind']! as String,
          dimensions: {
            for (final MapEntry(:key, :value)
                in ((i['dimensions'] as Map?) ?? const {}).entries)
              key as String: List.unmodifiable((value as List).cast<String>()),
          },
          securityProfile: i['securityProfile']! as String,
        ),
    ];
  }

  TomSecretFingerprint _fingerprintOf(Map<String, Object?> m) {
    final entry = m['entry'];
    final version = m['version'];
    final fingerprint = m['fingerprint'];
    if (entry is! Map ||
        version is! Map ||
        fingerprint is! String ||
        !RegExp(r'^tsmfp1:[0-9a-f]{64}$').hasMatch(fingerprint)) {
      throw _protocolError('a fingerprint answer lacks its members');
    }
    return TomSecretFingerprint(
      reference: m['ref'] as String? ?? '',
      fingerprint: fingerprint,
      store: entry['store']! as String,
      uuid: entry['uuid']! as String,
      realm: entry['realm'] as String?,
      version: TomSecretVersion(
        modified: DateTime.parse(version['modified']! as String),
        revision: version['revision']! as String,
      ),
    );
  }

  static void _checkContext(String context) {
    if (context.trim().isEmpty ||
        context.codeUnits.any((c) => c < 0x20 || c == 0x7f) ||
        utf8.encode(context).length > 256) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'the context is one line of at most 256 bytes',
        details: {'reason': 'context'},
      );
    }
  }

  Future<void> _requireFingerprints(Iterable<String> references) async {
    final connection = await _connected();
    _requireFeatures(connection, 'a fingerprint', const ['fingerprints']);
    if (references.any(_namesRealm)) {
      _requireFeatures(connection, 'a reference naming a realm', const [
        'realms',
      ]);
    }
  }

  Future<void> _requireRequests(TomSecretReference parsed) async {
    final connection = await _connected();
    _requireFeatures(connection, 'a requested entry', const ['requests']);
    if (parsed.realmGiven) {
      _requireFeatures(connection, 'a reference naming a realm', const [
        'realms',
      ]);
    }
  }

  /// Refuses [key] locally (`malformed`, reason `fileKey`) when it is no
  /// file key (protocol.md 5.7), before anything is sent.
  static void _checkFileKey(String key, String name) {
    if (!tomSecretsIsFileKey(key)) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        '$name is no tom-file:sha256:<hex> key',
        details: {'reason': 'fileKey'},
      );
    }
  }

  /// **[C]** The passkeys of the relying party [rpId] for the page [url]
  /// that this client may use (protocol.md 5.8 `passkeys`): their names and
  /// credential ids, never a key; with [allowCredentials] (base64url) only
  /// those. For the browser host only; any other client gets `denied`
  /// (reason `not_allowed_op`), a relying party the page may not use
  /// `denied` (reason `rp_id`). When no grant covers them the user is asked
  /// in the app ([onProgress] hears `pending` `approval`). Fails as
  /// `unsupported` when the service does not offer `passkey`.
  Future<List<TomSecretsPasskeyCandidate>> passkeys(
    String url,
    String rpId, {
    List<String>? allowCredentials,
    bool wait = true,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
  }) async {
    _requireFeatures(await _connected(), 'passkeys', const ['passkey']);
    final answer = await _request({
      'op': 'passkeys',
      'url': url,
      'rpId': rpId,
      'allowCredentials': ?allowCredentials,
      if (!wait) 'wait': false,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    }, onProgress: onProgress);
    if (answer['op'] != 'passkeyCandidates') {
      throw _protocolError('passkeys was answered ${answer['op']}');
    }
    return [
      for (final c in (answer['candidates'] as List? ?? const []))
        if (c is Map) TomSecretsPasskeyCandidate.fromJson(c.cast()),
    ];
  }

  /// **[C]** A sign-in at [rpId] for the page [url] signed with the passkey
  /// [entryId] the user picked (protocol.md 5.8 `passkeyGet`):
  /// [clientDataHash] is the SHA-256 of the client data (32 bytes). The
  /// service signs; the key never leaves it. Only a passkey `passkeys`
  /// answers for the page (else `denied`, reason `not_matched`). Fails as
  /// `unsupported` when the service does not offer `passkey`.
  Future<TomSecretsPasskeySignature> passkeyGet({
    required String url,
    required String rpId,
    required String entryId,
    required List<int> clientDataHash,
  }) async {
    _requireFeatures(await _connected(), 'passkeyGet', const ['passkey']);
    final answer = await _request({
      'op': 'passkeyGet',
      'url': url,
      'rpId': rpId,
      'entryId': entryId,
      'clientDataHash': _base64Url(clientDataHash),
    });
    if (answer['op'] != 'passkeyAssertion') {
      throw _protocolError('passkeyGet was answered ${answer['op']}');
    }
    return TomSecretsPasskeySignature.fromJson(answer);
  }

  /// **[C]** A new passkey at [rpId] for the page [url] and the user
  /// [userId] (the user handle) / [userName] (protocol.md 5.8
  /// `passkeyCreate`), once the user confirms it in the app: made with the
  /// first of [algorithms] (COSE, the site's order) the service makes,
  /// ES256 or Ed25519, and kept in a vault before it answers. Refused:
  /// [excludeCredentials] held (`denied`, `excluded`), no algorithm made
  /// (`unsupported`, `algorithm`), not confirmed (`denied`: `refused`,
  /// `timeout`, `no_approver`), no vault written (`unavailable`). Fails as
  /// `unsupported` when the service does not offer `passkey`.
  Future<TomSecretsPasskeyCreated> passkeyCreate({
    required String url,
    required String rpId,
    required List<int> userId,
    required String userName,
    String? displayName,
    required List<int> algorithms,
    List<String>? excludeCredentials,
    Duration? timeout,
    TomSecretsProgressCallback? onProgress,
  }) async {
    _requireFeatures(await _connected(), 'passkeyCreate', const ['passkey']);
    final answer = await _request({
      'op': 'passkeyCreate',
      'url': url,
      'rpId': rpId,
      'userId': _base64Url(userId),
      'userName': userName,
      'displayName': ?displayName,
      'algorithms': algorithms,
      'excludeCredentials': ?excludeCredentials,
      if (timeout != null) 'timeoutMs': timeout.inMilliseconds,
    }, onProgress: onProgress);
    if (answer['op'] != 'passkeyCreated') {
      throw _protocolError('passkeyCreate was answered ${answer['op']}');
    }
    return TomSecretsPasskeyCreated.fromJson(answer);
  }

  static String _base64Url(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  Map<String, Object?> _item(
    String reference,
    String? field,
    Map<String, String>? dimensions,
  ) {
    final parsed = TomSecretReference.parse(reference);
    if (field != null && parsed.fieldGiven && field != parsed.field) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'the field is named in the reference and as field',
        details: {'reason': 'field_twice'},
      );
    }
    return {
      'ref': reference,
      if (dimensions != null && dimensions.isNotEmpty) 'dimensions': dimensions,
      if (field != null && !parsed.fieldGiven) 'field': field,
    };
  }

  Future<Map<String, Object?>> _request(
    Map<String, Object?> request, {
    TomSecretsProgressCallback? onProgress,
    bool waitOnRateLimit = false,
  }) async {
    while (true) {
      final answer = await _retrying(() async {
        final connection = await _ensureConnection();
        return connection.send(request, onProgress);
      });
      if (answer['op'] != 'error') return answer;
      final error = TomSecretsClientException.fromError(answer);
      if (error.kind == TomSecretsErrorKind.rateLimited && waitOnRateLimit) {
        final ms = error.details['retryAfterMs'];
        await Future<void>.delayed(
          Duration(milliseconds: ms is int && ms > 0 ? ms : 1000),
        );
        continue;
      }
      throw error;
    }
  }

  TomSecretValue _valueOf(String reference, Map<String, Object?> answer) {
    if (answer['op'] != 'value') {
      throw _protocolError('get was answered ${answer['op']}');
    }
    return TomSecretValue.fromMessage(reference, answer);
  }

  TomSecretResult _resultOf(String reference, Object? result) {
    if (result is! Map) throw _protocolError('a getMany result is no object');
    final m = result.cast<String, Object?>();
    if (m['op'] == 'error') {
      return TomSecretResult.error(TomSecretsClientException.fromError(m));
    }
    return TomSecretResult.value(_valueOf(reference, m));
  }

  /// A connection, tried again within [retryWindow].
  Future<_Connection> _connected() => _retrying(_ensureConnection);

  /// [attempt], tried again while it fails as `not_running` (no service, a
  /// refused or dropped connection) until [retryWindow] has passed since
  /// the first failure, waiting 100 ms, then twice as long each time up to
  /// a second (protocol.md 6.31). A call the caller's [close] ended is not
  /// tried again.
  Future<T> _retrying<T>(Future<T> Function() attempt) async {
    final closes = _closes;
    DateTime? deadline;
    var wait = const Duration(milliseconds: 100);
    while (true) {
      try {
        return await attempt();
      } on TomSecretsClientException catch (e) {
        if (e.kind != TomSecretsErrorKind.notRunning || closes != _closes) {
          rethrow;
        }
        final now = DateTime.now();
        deadline ??= now.add(retryWindow);
        if (!now.isBefore(deadline)) rethrow;
        final left = deadline.difference(now);
        await Future<void>.delayed(wait < left ? wait : left);
        if (closes != _closes) rethrow;
        wait = wait * 2 > _maxRetryWait ? _maxRetryWait : wait * 2;
      }
    }
  }

  static const Duration _maxRetryWait = Duration(seconds: 1);

  Future<_Connection> _ensureConnection() async {
    final open = _connection;
    if (open != null && !open.closed) return open;
    return _connecting ??= _connect().whenComplete(() => _connecting = null);
  }

  Future<_Connection> _connect() async {
    final location = discoverTomSecrets(
      operatingSystem: _operatingSystem,
      environment: _environment,
      lookFor: TomSecretsEndpointKind.client,
    );
    if (location is! TomSecretsEndpoints) {
      throw _notRunning('no runtime directory can be named');
    }
    final windows = _operatingSystem == 'windows';
    final node = !windows && tomSecretsNodeService(_environment);
    final Socket socket;
    String? token;
    try {
      if (windows) {
        final port = _readFile(location.clientPortFile!);
        final number = port == null ? null : readTomSecretsPortFile(port);
        if (number == null) throw _notRunning('no readable client.port');
        token = _readFile(location.clientTokenFile!);
        if (token == null) throw _notRunning('no client.token');
        token = token.endsWith('\r\n')
            ? token.substring(0, token.length - 2)
            : token.endsWith('\n')
            ? token.substring(0, token.length - 1)
            : token;
        socket = await Socket.connect(
          InternetAddress.loopbackIPv4,
          number,
          timeout: connectTimeout,
        );
      } else {
        // Who answers (protocol.md 3.3): the directory and the socket are
        // this user's alone, before anything is opened; a node service's
        // (`TSM_NODE_SERVICE=1`, K-A) are root's.
        if (node) {
          tomSecretsCheckNodeFiles(location, _inspector);
        } else {
          tomSecretsCheckClientFiles(location, _inspector);
        }
        socket = await Socket.connect(
          InternetAddress(
            location.clientSocket!,
            type: InternetAddressType.unix,
          ),
          0,
          timeout: connectTimeout,
        );
      }
    } on SocketException {
      throw _notRunning('the connection was refused');
    }
    try {
      // ... and the process answering runs as this user (a node service's:
      // as root), before `hello`.
      if (node) {
        tomSecretsCheckNodePeer(socket, _inspector);
      } else {
        tomSecretsCheckClientPeer(socket, _inspector);
      }
    } on Object {
      socket.destroy();
      rethrow;
    }
    final connection = _Connection(socket);
    try {
      connection.sendFrame({
        'op': 'hello',
        'protocol': tomSecretsProtocol,
        'client': {
          'name': clientName,
          'version': tomSecretsClientVersion,
          'language': 'dart',
        },
        'token': ?token,
        'clientToken': ?clientToken,
        'features': tomSecretsClientFeatures,
      });
      await connection.welcomed.timeout(connectTimeout);
    } on TimeoutException {
      await connection.close();
      throw _notRunning('no welcome within $connectTimeout');
    } on SocketException {
      // The service closed the connection before it answered hello.
      await connection.close();
      throw _notRunning('the service closed the connection');
    } on Object {
      await connection.close();
      rethrow;
    }
    _connection = connection;
    return connection;
  }

  static String? _readFile(String path) {
    try {
      return File(path).readAsStringSync();
    } on FileSystemException {
      return null;
    }
  }

  static String _executableName() {
    final parts = Platform.resolvedExecutable.split(RegExp(r'[/\\]'));
    final name = parts.last;
    return name.toLowerCase().endsWith('.exe')
        ? name.substring(0, name.length - 4)
        : name;
  }
}

TomSecretsClientException _notRunning(String why) => TomSecretsClientException(
  TomSecretsErrorKind.notRunning,
  'the secrets service is not running: $why',
);

TomSecretsClientException _protocolError(String why) =>
    TomSecretsClientException(
      TomSecretsErrorKind.internal,
      'the service broke the protocol: $why',
      details: {'code': 'protocol'},
    );

final class _Pending {
  _Pending(this.onProgress);
  final TomSecretsProgressCallback? onProgress;
  final Completer<Map<String, Object?>> answer = Completer();
  Map<String, Object?>? file;
  BytesBuilder? chunks;
}

/// One connection: frames in and out, the open requests by id.
final class _Connection {
  _Connection(this._socket) {
    _subscription = _socket.listen(
      _onData,
      onError: (Object _) => _fail(_dropped()),
      onDone: () => _fail(_dropped()),
      cancelOnError: true,
    );
    // A write the peer did not take (it hung up) fails the socket's done
    // future; taken here, it is the dropped connection, not an unhandled
    // error.
    unawaited(
      _socket.done.then<void>((_) {}, onError: (Object _) => _fail(_dropped())),
    );
  }

  final Socket _socket;
  late final StreamSubscription<Uint8List> _subscription;
  final TomSecretsFrameReader _reader = TomSecretsFrameReader(
    maxPayload: tomSecretsMaxAnswerPayload,
  );
  final Completer<void> _welcomed = Completer();
  final Map<int, _Pending> _pending = {};
  late TomSecretsWelcome welcome;
  int _nextId = 1;
  bool closed = false;

  Future<void> get welcomed => _welcomed.future;

  static TomSecretsClientException _dropped() =>
      _notRunning('the connection to the service dropped');

  void sendFrame(Map<String, Object?> message) {
    final payload = tomSecretsJsonPayload(message);
    if (payload.length > tomSecretsMaxRequestPayload) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.malformed,
        'the request is ${payload.length} bytes, over '
        '$tomSecretsMaxRequestPayload',
        details: {'reason': 'frame'},
      );
    }
    _socket.add(tomSecretsEncodeFrame(tomSecretsFrameJson, payload));
  }

  Future<Map<String, Object?>> send(
    Map<String, Object?> request,
    TomSecretsProgressCallback? onProgress,
  ) {
    if (closed) return Future.error(_dropped());
    final id = _nextId++;
    final pending = _Pending(onProgress);
    sendFrame({...request, 'id': id});
    _pending[id] = pending;
    return pending.answer.future;
  }

  void _onData(Uint8List bytes) {
    try {
      for (final frame in _reader.add(bytes)) {
        if (frame.type == tomSecretsFrameBinary) {
          _onChunk(frame.payload);
        } else {
          _onMessage(tomSecretsDecodePayload(frame.payload));
        }
        if (closed) return;
      }
    } on TomSecretsFrameException catch (e) {
      _fail(_protocolError(e.message));
    } on TomSecretsClientException catch (e) {
      _fail(e);
    }
  }

  void _onMessage(Map<String, Object?> message) {
    final op = message['op'];
    final id = message['id'];
    if (!_welcomed.isCompleted) {
      if (op == 'welcome') {
        welcome = _welcomeOf(message);
        _reader.binaryAllowed = welcome.features.contains('binary');
        _welcomed.complete();
      } else if (op == 'error' && id == null) {
        _fail(TomSecretsClientException.fromError(message));
      } else {
        _fail(_protocolError('the first frame is $op, not welcome'));
      }
      return;
    }
    if (op == 'error' && id == null) {
      _fail(TomSecretsClientException.fromError(message));
      return;
    }
    final pending = id is int ? _pending[id] : null;
    if (pending == null) return; // an answer nobody waits for; ignored
    switch (op) {
      case 'progress':
        pending.onProgress?.call(
          TomSecretsProgress(
            message['pending'] == 'unlock'
                ? TomSecretsPending.unlock
                : TomSecretsPending.approval,
            approvalCode: message['approvalCode'] as String?,
          ),
        );
      case 'file':
        pending
          ..file = message
          ..chunks = BytesBuilder(copy: false);
      case 'end':
        if (pending.file == null) {
          throw _protocolError('end without file');
        }
        _complete(id! as int, {
          ...message,
          '_file': pending.file,
          '_bytes': pending.chunks!.takeBytes(),
        });
      case 'value' ||
          'values' ||
          'matches' ||
          'accepted' ||
          'passkeyCandidates' ||
          'passkeyAssertion' ||
          'passkeyCreated' ||
          'profile.plan' ||
          'rekeyed' ||
          'generated' ||
          'entry.requested' ||
          'entry.fields' ||
          'fingerprints' ||
          'fingerprint.compared' ||
          'config' ||
          'vaults' ||
          'error':
        _complete(id! as int, message);
      default:
        // An answer this library does not know; section 8 says ignore it.
        break;
    }
  }

  void _onChunk(Uint8List payload) {
    if (payload.length < 8) throw _protocolError('a binary chunk without id');
    final id = ByteData.sublistView(payload).getUint64(0);
    final pending = _pending[id];
    if (pending?.chunks == null) throw _protocolError('a chunk without file');
    pending!.chunks!.add(Uint8List.sublistView(payload, 8));
  }

  void _complete(int id, Map<String, Object?> message) {
    _pending.remove(id)?.answer.complete(message);
  }

  static TomSecretsWelcome _welcomeOf(Map<String, Object?> m) {
    final protocol = m['protocol'];
    if (protocol != tomSecretsProtocol) {
      throw TomSecretsClientException(
        TomSecretsErrorKind.unsupported,
        'the service speaks protocol $protocol',
        details: {
          'protocols': [protocol],
        },
      );
    }
    final service = m['service'];
    final features = m['features'];
    return TomSecretsWelcome(
      protocol: tomSecretsProtocol,
      serviceVersion: service is Map ? '${service['version']}' : '',
      features: features is List ? features.whereType<String>().toSet() : {},
      host: m['host'] is String ? m['host']! as String : '',
      platform: m['platform'] is String ? m['platform']! as String : '',
    );
  }

  void _fail(TomSecretsClientException error) {
    if (closed) return;
    closed = true;
    if (!_welcomed.isCompleted) _welcomed.completeError(error);
    for (final pending in _pending.values) {
      final partial = pending.chunks?.takeBytes();
      partial?.fillRange(0, partial.length, 0);
      pending.answer.completeError(error);
    }
    _pending.clear();
    unawaited(_subscription.cancel());
    _socket.destroy();
  }

  Future<void> close() async {
    _fail(_notRunning('the client closed the connection'));
  }
}
