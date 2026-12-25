// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { existsSync, readFileSync } from 'node:fs';

import { awsCredentialsFromEnvironment, awsIdentityProof } from './aws.js';
import { ServerlessError } from './errors.js';
import { processEnvironment, send, type Environment } from './http.js';

/**
 * Makes the function's platform proof (protocol.md 6.27) for a session
 * whose binding is the argument: `{kind, request}` for `aws-sts`,
 * `{kind, jwt}` for the others.
 */
export type Proof = (binding: string) => Promise<Record<string, unknown>>;

/** The proof kinds a gateway takes. */
export type ProofKind = 'aws-sts' | 'gcp' | 'azure' | 'kubernetes';

const defaultTokenPath = '/var/run/secrets/tokens/tsm';
const azureProofAudience = 'api://tsm-enroll';

/**
 * The proof of `kind` (default `TSM_GATEWAY_PROOF`, else `aws-sts` where
 * AWS credentials, a Lambda function or a role ARN are, `kubernetes` where
 * the projected token is, else `gcp`) from `env`:
 *
 * - `aws-sts`: the function's role (`awsCredentialsFromEnvironment`)
 *   signing GetCallerIdentity for `TSM_GATEWAY_AWS_REGION` (default
 *   `us-east-1`);
 * - `gcp`: the metadata server's identity token for the audience
 *   `tsm-enroll:<binding>` (`GCE_METADATA_HOST` names another server);
 * - `azure`: the managed identity's token for `api://tsm-enroll`;
 * - `kubernetes`: the projected token at `TSM_GATEWAY_TOKEN_PATH` (default
 *   `/var/run/secrets/tokens/tsm`).
 */
export function proofFromEnvironment(kind?: string, env: Environment = processEnvironment): Proof {
  const tokenPath = env('TSM_GATEWAY_TOKEN_PATH') ?? defaultTokenPath;
  const chosen =
    kind ??
    env('TSM_GATEWAY_PROOF') ??
    (env('AWS_ACCESS_KEY_ID') || env('AWS_LAMBDA_FUNCTION_NAME') || env('AWS_ROLE_ARN')
      ? 'aws-sts'
      : existsSync(tokenPath)
        ? 'kubernetes'
        : 'gcp');
  return async (binding) => {
    switch (chosen) {
      case 'aws-sts':
        return {
          kind: chosen,
          request: awsIdentityProof(
            await awsCredentialsFromEnvironment(env),
            binding,
            env('TSM_GATEWAY_AWS_REGION') ?? 'us-east-1',
          ),
        };
      case 'gcp': {
        const host = env('GCE_METADATA_HOST') ?? 'metadata.google.internal';
        const q = new URLSearchParams({ audience: `tsm-enroll:${binding}`, format: 'full' });
        const jwt = await send(
          `http://${host}/computeMetadata/v1/instance/service-accounts/default/identity?${q.toString()}`,
          { headers: { 'Metadata-Flavor': 'Google' } },
        );
        return { kind: chosen, jwt: jwt.trim() };
      }
      case 'azure':
        return { kind: chosen, jwt: await azureManagedIdentityToken(env, azureProofAudience) };
      case 'kubernetes':
        return { kind: chosen, jwt: readFileSync(tokenPath, 'utf8').trim() };
      default:
        throw new ServerlessError(
          'malformed',
          `TSM_GATEWAY_PROOF is aws-sts, gcp, azure or kubernetes, not ${chosen}`,
        );
    }
  };
}

function accessToken(text: string, who: string): string {
  const token = (JSON.parse(text) as Record<string, unknown>)['access_token'];
  if (typeof token !== 'string' || token === '') throw new ServerlessError('transport', `${who} answered no token`);
  return token;
}

/**
 * A token for `resource` from the managed identity: App Service, Functions
 * and Container Apps through `IDENTITY_ENDPOINT` / `IDENTITY_HEADER`, a VM
 * through the instance metadata endpoint; `AZURE_CLIENT_ID` picks a
 * user-assigned identity.
 */
export async function azureManagedIdentityToken(env: Environment, resource: string): Promise<string> {
  const endpoint = env('IDENTITY_ENDPOINT');
  const header = env('IDENTITY_HEADER');
  const appService = Boolean(endpoint && header);
  const q = new URLSearchParams({ resource, 'api-version': appService ? '2019-08-01' : '2018-02-01' });
  const clientId = env('AZURE_CLIENT_ID');
  if (clientId) q.set('client_id', clientId);
  const url = `${appService ? endpoint : 'http://169.254.169.254/metadata/identity/oauth2/token'}?${q.toString()}`;
  const text = await send(url, { headers: appService ? { 'X-IDENTITY-HEADER': header! } : { Metadata: 'true' } });
  return accessToken(text, 'the managed identity');
}

/**
 * A token for `resource`: workload identity (`AZURE_FEDERATED_TOKEN_FILE`
 * with `AZURE_CLIENT_ID` and `AZURE_TENANT_ID`, exchanged at
 * `AZURE_AUTHORITY_HOST`, default login.microsoftonline.com) where it is
 * set up, else the managed identity.
 */
export async function azureToken(env: Environment, resource: string): Promise<string> {
  const file = env('AZURE_FEDERATED_TOKEN_FILE');
  const clientId = env('AZURE_CLIENT_ID');
  const tenant = env('AZURE_TENANT_ID');
  if (!file || !clientId || !tenant) return azureManagedIdentityToken(env, resource);
  const authority = (env('AZURE_AUTHORITY_HOST') ?? 'https://login.microsoftonline.com').replace(/\/$/, '');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: clientId,
    scope: `${resource}/.default`,
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: readFileSync(file, 'utf8').trim(),
  });
  const text = await send(`${authority}/${tenant}/oauth2/v2.0/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  return accessToken(text, 'Microsoft Entra');
}

/** The access token of the service account the workload runs as, from the metadata server. */
export async function googleAccessToken(env: Environment): Promise<string> {
  const host = env('GCE_METADATA_HOST') ?? 'metadata.google.internal';
  const text = await send(`http://${host}/computeMetadata/v1/instance/service-accounts/default/token`, {
    headers: { 'Metadata-Flavor': 'Google' },
  });
  return accessToken(text, 'the metadata server');
}
