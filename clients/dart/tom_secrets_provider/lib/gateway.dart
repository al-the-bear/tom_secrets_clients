// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// @docImport 'src/gateway_client.dart';
/// The network gateway's client for serverless functions (protocol.md 6.30,
/// L-B).
///
/// - [TomSecretsGatewayClient] — opens a session with the function's
///   platform identity, takes it only when the group's approvers signed the
///   member that answers and that member signed the connection's
///   certificate, then reads values with `get` / `getMany`, kept per process
///   with their versions. [TomSecretsGatewayClient.fromEnvironment] reads
///   `TSM_GATEWAY`, `TSM_GATEWAY_GROUP` and `TSM_GROUP_APPROVERS`.
/// - [TomSecretsGatewayProofs] — the platform proofs a function makes (AWS
///   `GetCallerIdentity` signed with its role, the GCP metadata server's
///   identity token, the Azure managed identity's token, the Kubernetes
///   projected token).
library;

export 'src/gateway_client.dart';
