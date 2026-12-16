// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service executable's invitation mode (protocol.md 6.19):
/// `tsm invite` admits this device to a tsm server by an invitation without
/// linking the core itself. It starts the service executable and talks to
/// it in JSON lines:
///
/// 1. tsm writes the handover, `{"mode":"invite","dataDirectory","link",
///    "device","platform","address"?,"create"?}`; the service fetches the
///    server's identity key, checks it against the link and answers
///    `{"status":"server","fingerprint","words","identity"}`, or an error
///    and ends.
/// 2. Once the user compared the words, tsm writes `{"code"}` (typed, never
///    an argument). The service redeems the invitation: `{"status":
///    "enrolled","client","clientName","realm","storage"}`, or
///    `{"status":"error","code":"wrong_code","left"}` and waits for another
///    code while tries are left, or another error and ends.
/// 3. tsm writes `{"password"}`, the realm's new master password; the
///    service writes the realm's primary to the server and the record of
///    the realm (`invited-realms.json` in the data directory, no secret)
///    and answers `{"status":"created","locator","record"}`, then ends.
///
/// tsm closes the input to stop (the words did not match); the service ends
/// without redeeming.
///
/// **Offline admission** (protocol.md 6.23): with `offline` (the path of the
/// owner's invitation file `<invitation>.tsm-invite`) instead of `link`, the
/// service checks the file (no network) and answers `server`; with the
/// `{"code"}` it writes the admission request `<invitation>.tsm-admission`
/// into `outDirectory` and answers `{"status":"requested","file"}`. With
/// `answer` (the path of the answer `<invitation>.tsm-admitted`) it answers
/// `server` from the pending admission; with the `{"code"}` (typed again)
/// it imports the answer (`enrolled`), and with the `{"password"}` reaches
/// the server by the answer's reach (`address` overriding it) and writes
/// the realm's primary (`created`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// The code of a wrong verification code; another may be sent while tries
/// are left.
const String tomSecretsInvitationWrongCode = 'wrong_code';

/// The record of the realms this device was admitted to by invitations,
/// in its data directory.
const String tomSecretsInvitedRealmsFile = 'invited-realms.json';

/// The invitation mode's handover line.
final class TomSecretsInvitationHandover {
  /// A handover: redeem [link] as [device] ([platform]) for the data
  /// directory [dataDirectory]; [address] reaches the server at another
  /// address; [create] the first realm to create (`{realm?, storage,
  /// repository?, token?}`), none to take the realm the owner prepared.
  const TomSecretsInvitationHandover({
    required this.dataDirectory,
    required this.link,
    required this.device,
    required this.platform,
    this.address,
    this.create,
    this.offline,
    this.answer,
    this.outDirectory,
  });

  /// The handover of [json], or null for another mode's.
  static TomSecretsInvitationHandover? fromJson(Object? json) {
    if (json is! Map || json['mode'] != 'invite') return null;
    final create = json['create'];
    return TomSecretsInvitationHandover(
      dataDirectory: '${json['dataDirectory']}',
      link: '${json['link']}',
      device: '${json['device']}',
      platform: '${json['platform']}',
      address: json['address'] as String?,
      create: create is Map ? create.cast<String, Object?>() : null,
      offline: json['offline'] as String?,
      answer: json['answer'] as String?,
      outDirectory: json['outDirectory'] as String?,
    );
  }

  /// The data directory of this device.
  final String dataDirectory;

  /// The invitation link.
  final String link;

  /// This device's name.
  final String device;

  /// Its platform (`macos`, `linux`, `windows`).
  final String platform;

  /// Another address of the server, or null.
  final String? address;

  /// The first realm to create, or null.
  final Map<String, Object?>? create;

  /// **[D]** The owner's invitation file to write an admission request for
  /// (offline admission), or null.
  final String? offline;

  /// **[D]** The admission answer file to import, or null.
  final String? answer;

  /// **[D]** Where the admission request is written (default the working
  /// directory).
  final String? outDirectory;

  /// The handover as its line.
  String toLine() => jsonEncode({
    'mode': 'invite',
    'dataDirectory': dataDirectory,
    'link': link,
    'device': device,
    'platform': platform,
    'address': ?address,
    'create': ?create,
    'offline': ?offline,
    'answer': ?answer,
    'outDirectory': ?outDirectory,
  });
}

/// A failure the invitation mode reported: [code] (`handover`,
/// `has_primary`, `service_impostor`, `unreachable`, `wrong_code`,
/// `closed`, `refused`, `write`, `ended`), [reason] the server's when it
/// gave one, [left] the tries left after a wrong code.
final class TomSecretsInvitationModeException implements Exception {
  /// A failure.
  const TomSecretsInvitationModeException(
    this.code,
    this.message, {
    this.reason,
    this.left,
  });

  /// What failed.
  final String code;

  /// For people.
  final String message;

  /// The server's reason (`burnt`, `used`, `policy`, ...).
  final String? reason;

  /// After [tomSecretsInvitationWrongCode]: the tries left.
  final int? left;

  @override
  String toString() => '$code: $message';
}

/// The server the invitation names, as the service checked it.
typedef TomSecretsInvitedServer = ({
  String fingerprint,
  String words,
  Uint8List identity,
});

/// The admission the server answered.
typedef TomSecretsInvitationEnrolled = ({
  String client,
  String clientName,
  String realm,
  String storage,
});

/// tsm's side of the invitation mode: the service executable started with
/// a handover, its lines read.
final class TomSecretsServiceInvitation {
  TomSecretsServiceInvitation._(this._process, this._lines);

  /// Starts [executable] (with [arguments]) and hands it [handover].
  static Future<TomSecretsServiceInvitation> start({
    required String executable,
    List<String> arguments = const [],
    required TomSecretsInvitationHandover handover,
    Map<String, String>? environment,
  }) async {
    final process = await Process.start(
      executable,
      arguments,
      environment: environment,
    );
    unawaited(process.stderr.drain<void>());
    process.stdin.writeln(handover.toLine());
    await process.stdin.flush();
    return TomSecretsServiceInvitation._(
      process,
      StreamIterator(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      ),
    );
  }

  final Process _process;
  final StreamIterator<String> _lines;

  Future<Map<String, Object?>> _answer(String expected) async {
    if (!await _lines.moveNext()) {
      throw const TomSecretsInvitationModeException(
        'ended',
        'the service ended without an answer',
      );
    }
    final Object? json;
    try {
      json = jsonDecode(_lines.current);
    } on FormatException {
      throw const TomSecretsInvitationModeException('ended', 'not an answer');
    }
    if (json is! Map) {
      throw const TomSecretsInvitationModeException('ended', 'not an answer');
    }
    final m = json.cast<String, Object?>();
    if (m['status'] == expected) return m;
    throw TomSecretsInvitationModeException(
      '${m['code'] ?? 'error'}',
      '${m['message'] ?? ''}',
      reason: m['reason'] as String?,
      left: (m['left'] as num?)?.toInt(),
    );
  }

  Future<void> _send(Map<String, Object?> line) async {
    _process.stdin.writeln(jsonEncode(line));
    await _process.stdin.flush();
  }

  /// The server, its identity key checked against the link. Throws
  /// [TomSecretsInvitationModeException] (the service has ended then).
  Future<TomSecretsInvitedServer> server() async {
    final m = await _answer('server');
    return (
      fingerprint: '${m['fingerprint']}',
      words: '${m['words']}',
      identity: base64.decode('${m['identity']}'),
    );
  }

  /// Redeems the invitation with the [code] the user typed. Throws
  /// [TomSecretsInvitationModeException]; after
  /// [tomSecretsInvitationWrongCode] with tries left, another code may be
  /// sent.
  Future<TomSecretsInvitationEnrolled> redeem(String code) async {
    await _send({'code': code});
    final m = await _answer('enrolled');
    return (
      client: '${m['client']}',
      clientName: '${m['clientName']}',
      realm: '${m['realm']}',
      storage: '${m['storage']}',
    );
  }

  /// **[D]** Writes the offline admission request with the [code] typed;
  /// answers the file's path. Throws [TomSecretsInvitationModeException].
  Future<String> request(String code) async {
    await _send({'code': code});
    final m = await _answer('requested');
    return '${m['file']}';
  }

  /// Writes the realm's primary under [password]; answers its `tsm:`
  /// locator. Throws [TomSecretsInvitationModeException].
  Future<String> create(String password) async {
    await _send({'password': password});
    final m = await _answer('created');
    return '${m['locator']}';
  }

  /// Ends the service process (closing its input first).
  Future<void> close() async {
    try {
      await _process.stdin.close();
    } on Object {
      // Gone already.
    }
    await _process.exitCode.timeout(
      const Duration(seconds: 10),
      onTimeout: () {
        _process.kill();
        return -1;
      },
    );
  }
}
