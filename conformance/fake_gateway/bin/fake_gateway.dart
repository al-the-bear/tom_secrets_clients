// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The conformance suite's fake network gateway and fake KMS.
//
//   fake_gateway --dir <runtime dir> --script <script.json> --record <file>
//                --tls-cert <pem> --tls-key <pem>
//
// Seals the script's bundles into the runtime directory, listens on two
// loopback ports (the gateway over HTTPS, the KMS over HTTP), prints
// `ready <json>` on standard output (what a runner needs: the gateway's
// address, group and approver keys, the KMS endpoints, the environment),
// follows the script, and when its standard input closes writes everything
// it received to the record file and exits.

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_fake_gateway/fake_gateway.dart';

Future<void> main(List<String> args) async {
  String? option(String name) {
    final i = args.indexOf('--$name');
    return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
  }

  final dir = option('dir');
  final scriptPath = option('script');
  final recordPath = option('record');
  final cert = option('tls-cert');
  final key = option('tls-key');
  if (dir == null ||
      scriptPath == null ||
      recordPath == null ||
      cert == null ||
      key == null) {
    stderr.writeln(
      'usage: fake_gateway --dir <dir> --script <file> --record <file> '
      '--tls-cert <pem> --tls-key <pem>',
    );
    exit(64);
  }
  final script =
      jsonDecode(File(scriptPath).readAsStringSync()) as Map<String, Object?>;
  final gateway = await FakeGateway.start(
    directory: dir,
    script: script,
    certificate: cert,
    privateKey: key,
  );
  stdout.writeln('ready ${jsonEncode(gateway.info())}');
  await stdout.flush();
  await stdin.drain<void>();
  await gateway.stop();
  File(recordPath).writeAsStringSync(jsonEncode(gateway.record()));
  exit(0);
}
