// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Holds the in-app lock of the runtime directory given as the argument
/// until its standard input ends, as an in-app service does (a child
/// process of the in-app lock test). Prints `held` once it holds it.
library;

import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

Future<void> main(List<String> args) async {
  final runtime = TomSecretsRuntime(
    args.single,
    transport: TomSecretsTransport.unix,
  );
  await runtime.acquireInApp();
  stdout.writeln('held');
  await stdout.flush();
  await stdin.drain<void>();
  await runtime.releaseInApp();
}
