# Tom Secrets Manager for serverless functions (Go)

Reads Tom Secrets Manager secrets where no secrets service runs: an AWS
Lambda function, a Google Cloud Run service or function, an Azure Function,
a container that only starts. It is the Go side of protocol.md 6.30:

- **`GatewayClient`** (L-B): a session at the group's network gateway,
  opened with the function's platform identity and checked before anything
  is read, then `Get` and `GetMany` over HTTPS, each value kept with its
  version.
- **`OpenBundle`** (L-C): a deploy bundle (`.tsmb`) that `tsm bundle` sealed,
  opened with one call to the cloud KMS.
- **`tsm-lambda-extension`** (`cmd/tsm-lambda-extension`): an AWS Lambda
  extension built on both, for functions in any language.

The base Go client (`../`, package `tsm`) talks to a secrets service on the
same machine and uses the standard library alone. This module is separate
because the gateway session is signed with ML-DSA-65, which Go's standard
library does not have: it takes `github.com/cloudflare/circl` (BSD-3) for
ML-DSA-65 and the standard library for everything else (Ed25519, AES-GCM,
SigV4, TLS). Go 1.25 or later (circl's floor).

## Install

```bash
go get github.com/al-the-bear/tom_secrets_clients/clients/go/serverless
```

## Through the gateway

```go
import "github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"

gateway, err := serverless.GatewayClientFromEnvironment(nil)
if err != nil {
	return err
}
v, err := gateway.Get(ctx, "team/Api/Token", serverless.GetOptions{})
if err != nil {
	return err
}
token := v.Text() // v.Version is the entry's version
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

What the client checks before it sends a request: one of the approver keys
signed the member statement (`tsm-groupmembers-v1`, Ed25519 and ML-DSA-65),
the statement names the answering identity as an active member of the group,
that identity signed the session (composite ML-DSA-65 + Ed25519) for this
client's nonce and for the TLS certificate the connection shows, and the
session has not expired. A refusal is an `*serverless.Error` of kind
`session` with the reason (`group`, `member`, `signature`, `tls`, `expired`,
`format`); no request follows it. No root certificate is trusted: after the
session, a new connection must show the certificate the member signed.

`GetMany` reads several references in one request, each answer a value or an
error in its place. `GetOptions{Refresh: true}` reads again instead of the
value kept; `Wait: true` waits for an approval on the approver side (a cold
start wants the default, `approval_needed` at once). A `Value` never prints
its value, in any `fmt` verb or as JSON.

A request whose connection is refused, reset or closed before an answer is
tried again until `RetryWindow` (the protocol's `retryWindowMs`) has
passed since its first failure: a
gateway member restarted in a rolling update fails no call (protocol.md
6.31). The waits start at 100 ms and double up to a second; a cancelled
`ctx` ends them at once. An HTTP status is never tried again. The session
and the values kept survive it; a session the restarted gateway forgot is
opened again. `NewGatewayClient` and `GatewayClientFromEnvironment` set
`RetryWindow` to `DefaultRetryWindow` (10 s); `0` never tries again.
`Timeout` (default 30 s) bounds each attempt.

## From a bundle

```go
bundle, err := serverless.OpenBundleFile(ctx, "secrets.tsmb", serverless.OpenOptions{})
if err != nil {
	return err
}
v, err := bundle.Value("team/Db/Main#UserName")
```

The data key is unwrapped by the KMS key the bundle's header names, bound to
`tsm-bundle:<id>`, with the process's cloud identity:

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
(`sealed`), a key the identity may not use is `kms`. `KMSUnwrapper` takes
other endpoints (`AWSEndpoint`, `GCPEndpoint`, `AzureEndpoint`), and
`OpenOptions.Unwrapper` any other unwrapper.

## The Lambda extension

`cmd/tsm-lambda-extension` reads `TSM_LAMBDA_REFERENCES` at INIT, from the
gateway or from `TSM_BUNDLE`, and serves them on
`http://127.0.0.1:2774/v1/value?ref=<ref>` to a request carrying
`X-Tsm-Token` (`TSM_LAMBDA_TOKEN`, default `AWS_SESSION_TOKEN`). While a
gateway member restarts, it keeps serving the values it holds; a read at
INIT or a `refresh=1` waits out the restart within the gateway client's
retry window. Build it static into a layer's `extensions/` folder:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags=-s \
  -o layer/extensions/tsm-lambda-extension ./cmd/tsm-lambda-extension
```

Packaging, the function's side and the measured cold start are in the
serverless guide:
[serverless.md](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/serverless.md).

## Tests

```bash
go test -race ./...
TSM_LAMBDA_RIE=1 go test -run TestLambdaEmulator -v ./internal/extension/
```

The first checks the shared vectors (`protocol/vectors/serverless.json`,
written from the Dart implementation: the composite signature, the
approvers' statement, ten gateway sessions accepted or refused, an `aws-sts`
proof byte for byte, a bundle of each KMS), a fake gateway and fake KMS
servers. The second, with Docker, runs the extension in the AWS Lambda
Runtime Interface Emulator and measures its cold start.

## Limits

- No sealing: bundles are written by `tsm bundle`.
- The proofs are the platforms' own; a function outside AWS, Google Cloud,
  Azure and Kubernetes has none and needs a bundle.

## Licence

BSD-3-Clause; circl and `golang.org/x/sys` (BSD-3) are the modules it links.
