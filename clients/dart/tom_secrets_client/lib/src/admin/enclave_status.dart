// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The status of a Nitro enclave, as its parent relays it
/// (protocol.md 6.11, security.md Measured key release): the enclave has no
/// admin endpoint, so the parent, started with `tsm enclave parent <file>`,
/// answers on `enclave-status.sock` in its runtime directory. Each
/// connection gets one JSON line, `{parent, enclave?, error?}`: the parent's
/// own facts and the status the enclave answered it, which leaves out every
/// vault and repository name, key and link.
///
/// The parent relays it and could alter it: it shows the operator what
/// runs, it decides nothing. What protects the keys is the KMS key policy.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_local_service/tom_local_service.dart';

import '../errors.dart';
import '../peer_check.dart';
import 'runtime.dart';

/// The status socket's name in the parent's runtime directory.
const String tomSecretsEnclaveStatusSocketName = 'enclave-status.sock';

/// The parent's answer on its status socket, read in [runtime]: null when
/// no parent answers there (no socket, whatever the directory, or nobody
/// listening on it). Checks,
/// as a client does (protocol.md 3.3), that the directory and the socket
/// are the user's alone and the process answering runs as the user; throws
/// [TomSecretsClientException] `service_untrusted` otherwise.
Future<Map<String, Object?>?> tomSecretsReadEnclaveStatus(
  TomSecretsRuntime runtime, {
  Duration timeout = const Duration(seconds: 15),
  TomSecretsClientInspector? inspector,
}) async {
  if (runtime.transport != TomSecretsTransport.unix) return null;
  final path = runtime.enclaveStatusSocket;
  // No socket: no parent, and nothing to judge the directory for.
  if (FileSystemEntity.typeSync(path, followLinks: false) ==
      FileSystemEntityType.notFound) {
    return null;
  }
  final check = inspector ?? TomSecretsSystemClientInspector();
  try {
    tomLocalCheckFiles([
      ('runtime directory', runtime.directory, 'directory'),
      ('enclave status socket', path, 'socket'),
    ], inspector: check);
  } on TomLocalEndpointMissing {
    return null;
  } on TomLocalUntrustedException catch (untrusted) {
    throw tomSecretsUntrustedError((
      reason: untrusted.reason,
      message: untrusted.message,
    ), untrusted.path);
  }
  final Socket socket;
  try {
    socket = await Socket.connect(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    ).timeout(timeout);
  } on Object {
    return null;
  }
  try {
    tomSecretsCheckClientPeer(socket, check);
    final line = await socket
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(timeout);
    final json = jsonDecode(line);
    if (json is! Map) {
      throw const FormatException('the parent answered no status');
    }
    return json.cast<String, Object?>();
  } finally {
    socket.destroy();
  }
}
