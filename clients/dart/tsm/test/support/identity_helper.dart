// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service executable's helper mode for tests (`--identity-helper`):
/// the handover line, then one answer per request, as
/// `tom_secrets_service`'s executable gives them (core's answers, and
/// `release.hash` from the file's pinned state). Demo use only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart'
    show TomSecretsFileHashes, tomSecretsPinnedState;

Future<void> main(List<String> args) async {
  final lines = StreamIterator(
    stdin.transform(utf8.decoder).transform(const LineSplitter()),
  );
  if (!await lines.moveNext()) exit(1);
  while (await lines.moveNext()) {
    final request = jsonDecode(lines.current);
    stdout.writeln(
      jsonEncode(
        await tomSecretsIdentityHelperAnswer(
          request,
          more: (r) async {
            if (r['op'] != 'release.hash') return null;
            final file = File(r['file']! as String).absolute.path;
            final state = tomSecretsPinnedState(
              file,
              TomSecretsFileHashes(),
              canWrite: (_) => r['withFolder'] == true,
            );
            return state == null
                ? {'error': 'unreadable'}
                : {'hash': state, 'path': file};
          },
        ),
      ),
    );
    await stdout.flush();
  }
  exit(0);
}
