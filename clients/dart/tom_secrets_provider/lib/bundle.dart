// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// @docImport 'src/bundle.dart';
/// KMS-sealed deploy bundles (protocol.md 6.30, L-C): secrets sealed at
/// deploy time by `tsm bundle`, opened by a serverless function at cold
/// start with one KMS call.
///
/// - [TomSecretsBundle.open] / [TomSecretsBundle.openFile] — the values of a
///   `.tsmb` file, its data key unwrapped by the AWS KMS, Google Cloud KMS
///   or Azure Key Vault key its header names, with the function's own cloud
///   identity; an expired bundle is refused.
/// - [TomSecretsBundle.seal] — what `tsm bundle` writes.
/// - [TomBundleSecretsProvider] — `secret:bundle:<reference>[#<field>]` in a
///   Tom server's configuration, read from the deployed bundle.
library;

export 'src/bundle.dart';
