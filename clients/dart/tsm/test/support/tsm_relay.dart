// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The real tsm server for tsm's invitation tests: started from
/// the checkout `TSM_RELAY_DIR` names (`buildkit :pipeline ci -- :test` sets it; without it
/// the tests are skipped), owner requests signed with the owner key it
/// made. Demo data only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

/// The relay's checkout, or null: the tests are skipped.
final String? tsmRelayDir = Platform.environment['TSM_RELAY_DIR'];

/// The tsm server (`tom_secrets_relay`) started from its checkout for a
/// test file, on the loopback address.
final class TsmRelay {
  TsmRelay(this.process, this.port, this.storage);
  final Process process;
  final int port;
  final Directory storage;

  String get address => 'http://127.0.0.1:$port';

  /// Starts it; [githubApi] the GitHub API its `github` realms reach;
  /// [port] and [storage] those of a server started again; [publicUrl]
  /// its public URL (invitations need one).
  static Future<TsmRelay> start({
    String? githubApi,
    String? publicUrl,
    int? watchSeconds,
    int? port,
    Directory? storage,
  }) async {
    storage ??= await Directory.systemTemp.createTemp('tsm_relay_e2e');
    if (port == null) {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      port = probe.port;
      await probe.close();
    }
    final config = File('${storage.path}/relay.yaml')
      ..writeAsStringSync('''
port: $port
host: 127.0.0.1
logLevel: warn
store:
  enabled: true
${githubApi == null ? '' : '  githubApi: $githubApi\n'}${watchSeconds == null ? '' : '  watchSeconds: $watchSeconds\n'}relay:
  mode: open
  storage: ${storage.path}/data
${publicUrl == null ? '' : '  publicUrl: $publicUrl\n'}  dos:
    perSecond: 1000
    perMinute: 100000
    perDay: 1000000
''');
    final process = await Process.start(Platform.resolvedExecutable, [
      'run',
      'bin/tom_secrets_relay.dart',
      'config=${config.path}',
    ], workingDirectory: tsmRelayDir);
    unawaited(process.stdout.drain<void>());
    final errors = StringBuffer();
    process.stderr.transform(utf8.decoder).listen(errors.write);
    final client = HttpClient();
    try {
      for (var i = 0; i < 240; i++) {
        try {
          final r = await (await client.getUrl(
            Uri.parse('http://127.0.0.1:$port/health'),
          )).close();
          await r.drain<void>();
          if (r.statusCode == 200) return TsmRelay(process, port, storage);
        } on SocketException {
          // Not listening yet.
        }
        await Future<void>.delayed(const Duration(milliseconds: 500));
      }
    } finally {
      client.close(force: true);
    }
    process.kill();
    throw StateError('the relay did not start: $errors');
  }

  Future<Map<String, Object?>> json(
    String method,
    String path, [
    Object? body,
  ]) async {
    final client = HttpClient();
    try {
      final request = await client.openUrl(method, Uri.parse('$address$path'));
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }
      final response = await request.close();
      return (jsonDecode(await utf8.decodeStream(response)) as Map)
          .cast<String, Object?>();
    } finally {
      client.close(force: true);
    }
  }

  /// The server's identity key.
  Future<Uint8List> identity() async =>
      base64.decode((await json('GET', '/v1/identity'))['identity']! as String);

  /// An owner request signed with the owner key the server made.
  Future<Map<String, Object?>> owner(Map<String, Object?> request) async {
    final keyFile =
        jsonDecode(
              File(
                '${storage.path}/data/store/keys/owner-key.json',
              ).readAsStringSync(),
            )
            as Map;
    final pair = await MlDsa65Ed25519.keyPairFromSecretKey(
      SecretBytes.fromBytes(base64.decode(keyFile['secretKey'] as String)),
    );
    final server =
        (await json('GET', '/v1/identity'))['fingerprint']! as String;
    final body = jsonEncode(request);
    final r = Random.secure();
    final nonce = base64.encode([for (var i = 0; i < 16; i++) r.nextInt(256)]);
    final time = DateTime.now().toUtc().toIso8601String().replaceFirst(
      RegExp(r'\.\d+'),
      '',
    );
    final message = BytesBuilder()
      ..add(tomLps(server))
      ..add(tomLps(body))
      ..add(tomLps(nonce))
      ..add(tomLps(time));
    final signature = await MlDsa65Ed25519.sign(
      message.toBytes(),
      pair.secretKey,
      context: Uint8List.fromList(utf8.encode('tsm-owner-request-v1')),
    );
    pair.dispose();
    return json('POST', '/v1/owner', {
      'op': 'owner.request',
      'body': body,
      'nonce': nonce,
      'time': time,
      'signature': base64.encode(signature),
    });
  }

  Future<void> stop({bool keepStorage = false}) async {
    await _killTree(process);
    if (!keepStorage && storage.existsSync()) {
      await storage.delete(recursive: true);
    }
  }
}

Future<void> _killTree(Process process) async {
  if (Platform.isWindows) {
    await Process.run('taskkill', ['/PID', '${process.pid}', '/T', '/F']);
  } else {
    process.kill();
  }
  await process.exitCode;
}
