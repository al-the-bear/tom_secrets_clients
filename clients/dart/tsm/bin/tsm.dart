// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm` — built as a native executable (`dart build cli`): the service
/// identifies a client by its executable, and `dart run` would show up as
/// the Dart VM.
library;

import 'dart:io';

import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

Future<void> main(List<String> arguments) async {
  // Multi-call (part-os-integration): git runs tsm as git-credential-tsm,
  // Docker as docker-credential-tsm, office applications as
  // office-credential-tsm.
  final io = TsmIo.system();
  final code = switch (tsmInvokedName(Platform.executable)) {
    tsmGitCredentialName => await tsmGitCredential(arguments, io),
    tsmDockerCredentialName => await tsmDockerCredential(arguments, io),
    tsmOfficeCredentialName => await tsmOfficeCredential(arguments, io),
    _ => await tsmMain(arguments, io),
  };
  try {
    await stdout.flush();
    await stderr.flush();
  } on Object catch (e) {
    // The reader of the output went (`tsm status | head -1`): quietly.
    if (tsmIsBrokenPipe(e)) tsmEndAtClosedPipe();
    rethrow;
  }
  exit(code);
}
