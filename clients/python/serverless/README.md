# Tom Secrets Manager for serverless functions (Python)

`tom-secrets-serverless` (import `tsm_serverless`) reads Tom Secrets Manager
secrets where no secrets service runs: an AWS Lambda function, a Google
Cloud Run service or Cloud Function, an Azure Function, a container that
only starts. It is the Python side of protocol.md 6.30:

- **`GatewayClient`** (L-B): a session at the group's network gateway,
  opened with the function's platform identity and checked before anything
  is read, then `get` and `get_many` over HTTPS, each value kept with its
  version.
- **`Bundle.open()`** (L-C): a deploy bundle (`.tsmb`) that `tsm bundle`
  sealed, opened with one call to the cloud KMS.

The base client, `tom-secrets-client` (`../`), talks to a secrets service on
the same machine and uses the standard library alone. This package is
separate because the gateway session is signed with ML-DSA-65 and Ed25519,
and a bundle is sealed with AES-GCM, none of which Python's standard library
has: it takes pyca `cryptography` 48 or later (Apache-2.0 or BSD-3-Clause),
which carries all three, and `urllib`, `http.client` and `ssl` for the rest.
Python 3.11 or later. Its closure is in [THIRD_PARTY.md](THIRD_PARTY.md).

## Install

```bash
pip install tom-secrets-serverless
```

## Through the gateway

```python
import tsm_serverless

gateway = tsm_serverless.GatewayClient.from_environment()
value = gateway.get("team/Api/Token")
token = value.text  # value.version is the entry's version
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

A refusal is a `ServerlessError` with `kind` `session` and the `reason`
(`group`, `member`, `signature`, `tls`, `expired`, `format`); no request
follows it. No root certificate is trusted: a new connection's certificate is
checked against the one the member signed before anything is sent on it.

`get_many` reads several references (strings, or `(ref, field)` pairs) in
one request, each answer a value or a `ServerlessError` in its place.
`refresh=True` reads again instead of the value kept; `wait=True` waits for
an approval on the approver side (a cold start wants the default,
`approval_needed` at once). A reference is sent as written; the gateway's
service parses it. A `Value` never shows its value in `str`, `repr` or a
format string. The client is thread-safe.

A request whose connection is refused, reset or closed before an answer (a
gateway member restarting in a rolling update; never an HTTP status) is
tried again for `retry_window` seconds (`GatewayClient(...,
retry_window=...)` or the attribute of the same name; default `10.0`,
`tsm_serverless.DEFAULT_RETRY_WINDOW`; `0` never; protocol.md 6.31
`retryWindowMs`), waiting 100 ms, then twice as long each time up to a
second; then it is a `ServerlessError` with `kind` `transport`. The values
kept and the session survive it; a session the restarted gateway forgot is
opened again. `timeout` (default `30.0` seconds) bounds one request.

## From a bundle

```python
import tsm_serverless

bundle = tsm_serverless.Bundle.open_file("secrets.tsmb")
user = bundle.value("team/Db/Main#UserName").text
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
(`sealed`), a key the identity may not use is `kms`. `KmsUnwrapper(...)`
takes other endpoints (`aws_endpoint`, `gcp_endpoint`, `azure_endpoint`),
and the `unwrapper` argument any other callable.

## On Google Cloud Run

Open the client once, at import, so every request reuses its session and
the values it keeps:

```python
import tsm_serverless
from flask import Flask

gateway = tsm_serverless.GatewayClient.from_environment()  # TSM_GATEWAY_PROOF=gcp
app = Flask(__name__)


@app.get("/")
def index():
    token = gateway.get("team/Api/Token").text
    ...
```

On AWS Lambda the same goes at the module's top, outside the handler. A
function that links no client can take the Lambda extension instead
(`tsm-lambda-extension`, in the Go module). The serverless guide compares
the ways:
[serverless.md](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/serverless.md).

## Tests

```bash
python -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
```

They check the shared vectors (`protocol/vectors/serverless.json`, written
from the Dart implementation: the composite signature, the approvers'
statement, ten gateway sessions accepted or refused, an `aws-sts` proof byte
for byte, a bundle of each KMS against fake KMS servers) and run the client
against a fake gateway on loopback with real keys. `requirements.lock` pins
the closure with PyPI's hashes.

## Limits

- No sealing: bundles are written by `tsm bundle`.
- HTTP/1.1 to the gateway (`http.client`); the gateway speaks both.
- The proofs are the platforms' own; a function outside AWS, Google Cloud,
  Azure and Kubernetes has none and needs a bundle.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).
