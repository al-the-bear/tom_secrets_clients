// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A stand-in in-app service (protocol.md 6.7), run as a child process by
/// the tests: it reads the handover line, answers its status line naming a
/// fake identity key, then speaks the admin protocol over its standard
/// input and output (challenge, identify, auth, and `status`) until its
/// input ends. With the argument `fail` it answers an error status line
/// instead; with `impostor` it presents another key than its status line
/// named. Demo keys only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'fake_identity.dart';

Future<void> main(List<String> args) async {
  final input = StreamIterator(stdin);
  final first = BytesBuilder();
  List<int>? rest;
  while (await input.moveNext()) {
    final bytes = input.current;
    final end = bytes.indexOf(0x0a);
    if (end < 0) {
      first.add(bytes);
      continue;
    }
    first.add(bytes.sublist(0, end));
    rest = bytes.sublist(end + 1);
    break;
  }
  final handover = TomSecretsHandover.parse(utf8.decode(first.takeBytes()));
  if (args.contains('fail')) {
    stdout.writeln(
      jsonEncode({'status': 'error', 'code': 'device_key', 'message': 'no'}),
    );
    await stdout.flush();
    exit(5);
  }
  if (!handover.inApp) {
    stdout.writeln(jsonEncode({'status': 'error', 'code': 'handover'}));
    exit(2);
  }
  final key = FakeIdentityKey();
  final presented = args.contains('impostor') ? FakeIdentityKey() : key;
  stdout.writeln(
    jsonEncode({'status': 'ready', 'identity': base64.encode(key.publicKey)}),
  );
  const start = 1700000000000;
  final nonce = Uint8List(32);
  stdout.add(
    tomSecretsJsonFrame({
      'op': 'challenge',
      'serviceNonce': base64.encode(nonce),
      'serviceStart': start,
      'protocol': 1,
      'features': const [tomSecretsIdentityFeature],
    }),
  );
  await stdout.flush();
  final reader = TomSecretsFrameReader(maxPayload: tomSecretsMaxRequestPayload);
  Future<void> take(List<int> bytes) async {
    for (final frame in reader.add(bytes)) {
      final m = tomSecretsDecodePayload(frame.payload);
      switch (m['op']) {
        case 'identify':
          stdout.add(
            tomSecretsJsonFrame(
              fakeIdentityAnswer(
                key: presented,
                oneTime: FakeOneTimeKey(),
                identify: m,
                serviceNonce: nonce,
                serviceStart: start,
              ),
            ),
          );
        case 'auth':
          stdout.add(
            tomSecretsJsonFrame({
              'op': 'authed',
              'mac2': base64.encode(
                tomSecretsChallengeMac(
                  handover.adminKey,
                  tomSecretsServiceLabel,
                  nonce,
                  base64.decode(m['adminNonce']! as String),
                  start,
                ),
              ),
            }),
          );
        case 'status':
          stdout.add(
            tomSecretsJsonFrame({
              'op': 'statusReport',
              'id': m['id'],
              'locked': true,
              'inApp': true,
            }),
          );
      }
      await stdout.flush();
    }
  }

  if (rest != null && rest.isNotEmpty) await take(rest);
  while (await input.moveNext()) {
    await take(input.current);
  }
  // The input ended: the app closed it, so the service ends.
  exit(0);
}
