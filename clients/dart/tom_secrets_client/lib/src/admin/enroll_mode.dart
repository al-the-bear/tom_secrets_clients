// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service executable's enrollment mode (protocol.md 6.27):
/// `tsm enroll --request` (E2) and `tsm start` with an enrollment token
/// (E3) set a workload machine up to join a server group without linking
/// the core. tsm starts the service executable and talks to it in JSON
/// lines:
///
/// 1. tsm writes the handover `{"mode":"enroll","dataDirectory","bundle",
///    "device","platform","send"}`: `bundle` the enrollment bundle (the
///    group, its key file's locator, its approvers' public keys, its
///    relays), `send` whether the request goes into the approvers'
///    mailboxes (E3) or is only answered (E2).
/// 2. tsm writes `{"token"}`: the enrollment token for E3, or `{}` for E2.
///    It is passed here, never as an argument or in the service's
///    environment.
/// 3. The service makes the machine's own keys (identity, approver, slot),
///    sets the machine up in server mode reading the group's key file
///    (`bootstrap.yaml`), keeps the request and the bundle's public part in
///    `enrollment.json` (sent again while it is no member), and answers
///    `{"status":"enrolled","request","identity","words","sent"}`, or an
///    error, and ends.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// The file of a machine's waiting enrollment, in its data directory.
const String tomSecretsEnrollmentFile = 'enrollment.json';

/// The environment variable a deployment gives an enrollment token in.
const String tomSecretsEnrollTokenVariable = 'TSM_ENROLL_TOKEN';

/// The environment variable naming a file that holds the token.
const String tomSecretsEnrollTokenFileVariable = 'TSM_ENROLL_TOKEN_FILE';

/// **[D]** The environment variable naming the platform proof a machine
/// enrolls with (E4, protocol.md 6.27): `aws-sts`, `aws-iid`, `gcp`,
/// `azure` or `kubernetes`. No secret: the proof comes from the platform.
const String tomSecretsEnrollProofVariable = 'TSM_ENROLL_PROOF';

/// **[D]** The platform proof kinds a machine may enroll with.
const List<String> tomSecretsEnrollProofKinds = [
  'aws-sts',
  'aws-iid',
  'gcp',
  'azure',
  'kubernetes',
];

/// The environment variable naming the enrollment bundle's file.
const String tomSecretsEnrollBundleFileVariable = 'TSM_ENROLL_BUNDLE_FILE';

/// The enrollment mode's handover line.
final class TomSecretsEnrollHandover {
  /// A handover: set the machine [device] ([platform]) up in [dataDirectory]
  /// to join the group of [bundle]; [send] puts the request into the
  /// approvers' mailboxes.
  const TomSecretsEnrollHandover({
    required this.dataDirectory,
    required this.bundle,
    required this.device,
    required this.platform,
    this.send = false,
  });

  /// The handover of [json], or null for another mode's.
  static TomSecretsEnrollHandover? fromJson(Object? json) {
    if (json is! Map || json['mode'] != 'enroll') return null;
    final bundle = json['bundle'];
    return TomSecretsEnrollHandover(
      dataDirectory: '${json['dataDirectory']}',
      bundle: bundle is Map ? bundle.cast<String, Object?>() : const {},
      device: '${json['device']}',
      platform: '${json['platform']}',
      send: json['send'] == true,
    );
  }

  /// The machine's data directory.
  final String dataDirectory;

  /// The enrollment bundle (`tsm-enrollment-bundle`).
  final Map<String, Object?> bundle;

  /// The machine's name.
  final String device;

  /// Its platform.
  final String platform;

  /// Whether the request goes into the approvers' mailboxes.
  final bool send;

  /// The handover as its line.
  String toLine() => jsonEncode({
    'mode': 'enroll',
    'dataDirectory': dataDirectory,
    'bundle': bundle,
    'device': device,
    'platform': platform,
    'send': send,
  });
}

/// A failure the enrollment mode reported: [code] (`handover`, `bundle`,
/// `token`, `set_up`, `setup`, `ended`).
final class TomSecretsEnrollModeException implements Exception {
  /// A failure.
  const TomSecretsEnrollModeException(this.code, this.message);

  /// What failed.
  final String code;

  /// For people.
  final String message;

  @override
  String toString() => '$code: $message';
}

/// What the enrollment mode answered: the request (the machine's public
/// keys, signed), the service's identity key and its words, and how many
/// mailbox puts went through.
typedef TomSecretsEnrolled = ({
  Map<String, Object?> request,
  String identity,
  String words,
  int sent,
});

/// Runs the enrollment mode: starts [executable] (with [arguments]), hands
/// it [handover] and the [token] (E3; null for E2) or the platform proof's
/// kind [proof] (E4: `aws-sts`, `aws-iid`, `gcp`, `azure`, `kubernetes`,
/// made by the mode from the platform), and answers what it set up. Throws
/// [TomSecretsEnrollModeException].
Future<TomSecretsEnrolled> tomSecretsRunEnrollment({
  required String executable,
  List<String> arguments = const [],
  required TomSecretsEnrollHandover handover,
  String? token,
  String? proof,
  Map<String, String>? environment,
}) async {
  final process = await Process.start(
    executable,
    arguments,
    environment: environment,
    // The token never sits in the service's environment.
    includeParentEnvironment: environment == null,
  );
  unawaited(process.stderr.drain<void>());
  process.stdin
    ..writeln(handover.toLine())
    ..writeln(jsonEncode({'token': ?token, 'proof': ?proof}));
  await process.stdin.flush();
  await process.stdin.close();
  final lines = process.stdout
      .transform(utf8.decoder)
      .transform(const LineSplitter());
  Map<String, Object?>? last;
  await for (final line in lines) {
    try {
      final json = jsonDecode(line);
      if (json is Map) last = json.cast<String, Object?>();
    } on FormatException {
      // A line of no protocol: ignored.
    }
  }
  await process.exitCode;
  final answer = last;
  if (answer == null) {
    throw const TomSecretsEnrollModeException(
      'ended',
      'the service ended without an answer',
    );
  }
  if (answer['status'] != 'enrolled') {
    throw TomSecretsEnrollModeException(
      '${answer['code'] ?? 'error'}',
      '${answer['message'] ?? 'the enrollment failed'}',
    );
  }
  return (
    request: (answer['request']! as Map).cast<String, Object?>(),
    identity: '${answer['identity']}',
    words: '${answer['words']}',
    sent: answer['sent'] is int ? answer['sent']! as int : 0,
  );
}
