# Tom Secrets Manager for serverless functions (Node.js)

`@al-the-bear/tom-secrets-serverless` reads Tom Secrets Manager secrets where
no secrets service runs: an AWS Lambda function on Node.js, a Google Cloud
Run service or function, an Azure Function, a container that only starts.
It is the Node.js side of protocol.md 6.30:

- **`GatewayClient`** (L-B): a session at the group's network gateway,
  opened with the function's platform identity and checked before anything
  is read, then `get` and `getMany` over HTTPS, each value kept with its
  version.
- **`TomSecretsBundle.open()`** (L-C): a deploy bundle (`.tsmb`) that `tsm
  bundle` sealed, opened with one call to the cloud KMS.

The base client, `@al-the-bear/tom-secrets-client` (`../`), talks to a
secrets service on the same machine and has no runtime dependencies. This
package is separate because the gateway session is signed with ML-DSA-65,
which no Node.js release has: it takes `@noble/post-quantum` (MIT, with
`@noble/curves` and `@noble/hashes`, MIT) for ML-DSA-65 and `node:crypto`
for everything else (Ed25519, AES-GCM, SHA-2, HMAC). An ES module; Node.js
20.19 or later (`@noble/post-quantum`'s floor; a CommonJS caller on that
Node can `require()` it).

## Install

```bash
npm install @al-the-bear/tom-secrets-serverless
```

## Through the gateway

```ts
import { GatewayClient } from '@al-the-bear/tom-secrets-serverless';

const gateway = GatewayClient.fromEnvironment();
const value = await gateway.get('team/Api/Token');
const token = value.text(); // value.version is the entry's version
```

The configuration holds no secret:

| Variable | What |
| --- | --- |
| `TSM_GATEWAY` | the gateway, `https://host:port` |
| `TSM_GATEWAY_GROUP` | its server group |
| `TSM_GROUP_APPROVERS` | the group's approver public keys, as `tsm groups bundle <group>` prints them |
| `TSM_GATEWAY_PROOF` | `aws-sts`, `gcp`, `azure` or `kubernetes`; default guessed from the environment |
| `TSM_GATEWAY_AWS_REGION` | the STS region an `aws-sts` proof is signed for (default `us-east-1`) |
| `TSM_GATEWAY_TOKEN_PATH` | a `kubernetes` proof's token (default `/var/run/secrets/tokens/tsm`) |

What the client checks before it sends a request:

- one of the approver keys signed the member statement
  (`tsm-groupmembers-v1`, Ed25519 and ML-DSA-65);
- the statement names the answering identity as an active member of the
  group;
- that identity signed the session (composite ML-DSA-65 + Ed25519) for this
  client's nonce and for the TLS certificate the connection shows;
- the session has not expired.

A refusal is a `ServerlessError` of kind `session` with the reason (`group`,
`member`, `signature`, `tls`, `expired`, `format`); no request follows it.
No root certificate is trusted: once a session is open, a new connection
must show the certificate the member signed before anything is sent on it.

`getMany` reads several references in one request, each answer a value or
a `ServerlessError` in its place. `{ refresh: true }` reads again instead of
the value kept; `{ wait: true }` waits for an approval on the approver side
(a cold start wants the default, `approval_needed` at once). A reference is
sent as written; the gateway's service parses it. A `ServerlessValue`
never shows its value in `String()`, `util.inspect` or `JSON.stringify`.

A request whose connection is refused, reset or closed before an answer is
tried again until the option `retryWindowMs` (`new GatewayClient({...})`,
in milliseconds; default `10000`, `0` never) has passed since its first
failure, waiting 100 ms, then twice as long up to 1 s; then it fails as
`transport`. Only the transport is retried, never an HTTP status: a gateway
member restarting in a rolling update fails no call. The values kept and
the session survive it; a session the restarted gateway forgot is opened
again. `timeoutMs` (default `30000`) bounds one call.

## From a bundle

```ts
import { TomSecretsBundle } from '@al-the-bear/tom-secrets-serverless';

const bundle = await TomSecretsBundle.openFile('secrets.tsmb');
const user = bundle.value('team/Db/Main#UserName').text();
```

The data key is unwrapped by the KMS key the bundle's header names, bound
to `tsm-bundle:<id>`, with the process's cloud identity:

- **AWS KMS:** `Decrypt` signed with SigV4; the credentials from
  `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` (how
  Lambda gives them), else a web identity (`AWS_ROLE_ARN`,
  `AWS_WEB_IDENTITY_TOKEN_FILE`), the container credentials endpoint, the
  instance metadata service; `AWS_ENDPOINT_URL_KMS` names another endpoint.
- **Google Cloud KMS:** the metadata server's token (`GCE_METADATA_HOST`).
- **Azure Key Vault:** workload identity (`AZURE_FEDERATED_TOKEN_FILE`,
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`), else the managed identity
  (`IDENTITY_ENDPOINT` / `IDENTITY_HEADER`, else the instance metadata
  endpoint).

An expired bundle is refused (`expired`), a changed one does not open
(`sealed`), a key the identity may not use is `kms`. `kmsUnwrapper({...})`
takes other endpoints (`awsEndpoint`, `gcpEndpoint`, `azureEndpoint`), and
the `unwrapper` option any other unwrapper.

## On AWS Lambda

Open the client or the bundle outside the handler, so a warm container
reuses it:

```ts
import { GatewayClient } from '@al-the-bear/tom-secrets-serverless';

const gateway = GatewayClient.fromEnvironment();

export const handler = async () => {
  const token = (await gateway.get('team/Api/Token')).text();
  // ...
};
```

A function that links no client can take the Lambda extension instead
(`tsm-lambda-extension`, in the Go module): it serves the secrets on
`127.0.0.1:2774`. The serverless guide compares them:
[serverless.md](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/serverless.md).

## Tests

```bash
npm test
```

They check the shared vectors (`protocol/vectors/serverless.json`, written
from the Dart implementation: the composite signature, the approvers'
statement, ten gateway sessions accepted or refused, an `aws-sts` proof
byte for byte, a bundle of each KMS against fake KMS servers) and run the
client against a fake gateway on loopback with real keys.

## Limits

- No sealing: bundles are written by `tsm bundle`.
- HTTP/1.1 to the gateway (Node's `https`); the gateway speaks both.
- The proofs are the platforms' own; a function outside AWS, Google Cloud,
  Azure and Kubernetes has none and needs a bundle.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE). Its runtime closure is
`@noble/post-quantum`, `@noble/curves` and `@noble/hashes` (MIT).
