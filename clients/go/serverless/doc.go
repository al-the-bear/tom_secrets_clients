// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Package serverless reads Tom Secrets Manager secrets where no secrets
// service runs: a serverless function or a container that only starts
// (protocol.md 6.30).
//
// Two ways are offered:
//
//   - [GatewayClient] (L-B): a session at the group's network gateway,
//     opened with the function's platform identity (AWS STS
//     GetCallerIdentity signed with SigV4, a Google Cloud or Azure identity
//     token, a Kubernetes service-account token), taken only when one of the
//     group's approvers signed the member statement that names the
//     answering member and that member signed the session for the TLS
//     certificate the connection shows; then get and getMany over HTTPS,
//     each value kept with its version.
//   - [OpenBundle] (L-C): a deploy bundle (.tsmb) sealed by `tsm bundle`,
//     its data key unwrapped by the cloud KMS with one call bound to
//     tsm-bundle:<id> (AWS KMS, Google Cloud KMS, Azure Key Vault).
//
// The command tsm-lambda-extension (cmd/tsm-lambda-extension) is an AWS
// Lambda extension built on both.
//
// The base client (package tsm, the module one level up) uses the standard
// library alone. This module also needs ML-DSA-65 for the gateway session's
// composite signature and the approvers' statement, which Go's standard
// library does not have: it takes github.com/cloudflare/circl (BSD-3) for
// it and the standard library for everything else.
package serverless
