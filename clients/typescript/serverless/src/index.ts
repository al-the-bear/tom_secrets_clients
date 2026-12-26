// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/**
 * Tom Secrets Manager secrets for serverless functions on Node.js
 * (protocol.md 6.30): the network gateway (L-B) and deploy bundles (L-C).
 *
 * ```ts
 * const gateway = GatewayClient.fromEnvironment();
 * const token = (await gateway.get('team/Api/Token')).text();
 *
 * const bundle = await TomSecretsBundle.openFile('secrets.tsmb');
 * const password = bundle.value('team/Db/Main').text();
 * ```
 */

export { awsCredentialsFromEnvironment, awsIdentityProof, sigV4, type AwsCredentials } from './aws.js';
export { TomSecretsBundle, bundleFormat, readBundleHeader, type BundleHeader, type OpenOptions } from './bundle.js';
export { ServerlessError } from './errors.js';
export { defaultRetryWindowMs, GatewayClient, type GatewayClientOptions, type GetOptions, type Ref } from './gateway.js';
export { environmentOf, processEnvironment, type Environment } from './http.js';
export { kmsUnwrapper, unframeAzure, type KmsOptions, type Unwrapper } from './kms.js';
export { proofFromEnvironment, type Proof, type ProofKind } from './proof.js';
export { binding, checkSession, gatewayContext, sessionBytes, sessionLifetimeMs, type Session } from './session.js';
export { approverKeyId, parseApproverKeys, signedByApprover, signedBytes, verifyComposite, type ApproverKey } from './signatures.js';
export { ServerlessValue } from './value.js';
