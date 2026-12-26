# tom-secrets-serverless (Java)

`net.kyaw.tom:tom-secrets-serverless` reads Tom Secrets Manager secrets
where no secrets service runs: an AWS Lambda function on Java, a Google Cloud
Run service, an Azure Function, a container that only starts. It is the Java
side of protocol.md 6.30:

- **`GatewayClient`** (L-B): a session at the group's network gateway,
  opened with the function's platform identity and checked before anything
  is read, then `get` and `getMany` over HTTPS, each value kept with its
  version.
- **`TomSecretsBundle.open()`** (L-C): a deploy bundle (`.tsmb`) that `tsm
  bundle` sealed, opened with one call to the cloud KMS.

The package is `net.kyaw.tom.secrets.serverless` (automatic module name the
same), for Java 17 or later (the Lambda runtimes are Java 17, 21 and 25).

The base client, `net.kyaw.tom:tom-secrets-client` (`../`), talks to a
secrets service on the same machine and has no dependencies. This module is
separate because the gateway session is signed with ML-DSA-65. It links one
library, Bouncy Castle's `bcprov-jdk18on` 1.87 (MIT), for ML-DSA-65.

Every signature it checks carries a context string: the composite's label
and the approver object's label. The JDK's own ML-DSA (Java 24 and later)
takes no context, so it cannot check them. The JDK provides everything else
(Ed25519, AES-GCM, SHA-2, HMAC, `java.net.http`), and the module carries its
own strict JSON. `dependencies.lock` pins the jar's SHA-256.

## Installation

```xml
<dependency>
  <groupId>net.kyaw.tom</groupId>
  <artifactId>tom-secrets-serverless</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Through the gateway

```java
import net.kyaw.tom.secrets.serverless.GatewayClient;
import net.kyaw.tom.secrets.serverless.Value;

GatewayClient gateway = GatewayClient.fromEnvironment();
Value value = gateway.get("team/Api/Token");
String token = value.text(); // value.version() is the entry's version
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

Before the client sends a request, it checks:

- one of the approver keys signed the member statement
  (`tsm-groupmembers-v1`, Ed25519 and ML-DSA-65);
- the statement names the answering identity as an active member of the
  group;
- that identity signed the session (composite ML-DSA-65 + Ed25519) for this
  client's nonce and for the TLS certificate the connection shows;
- the session has not expired.

A refusal is a `ServerlessException` of kind `session` with the reason
(`group`, `member`, `signature`, `tls`, `expired`, `format`). No request
follows it.

No root certificate is trusted. Once a session is open, a new connection
must show the certificate the member signed. The client checks this in the
TLS handshake, before anything is sent on that connection.

`getMany` reads several references (each `{ref, field}`) in one request.
Each answer is a value or a `ServerlessException` in its place. The other
options:

- `refresh` reads again instead of returning the value kept;
- `wait` waits for an approval on the approver side; a cold start wants
  `false`, which answers `approval_needed` at once.

A reference is sent as written; the gateway's service parses it. A `Value`
never shows its value in `toString()`. The client is thread-safe.

A request whose connection is refused, reset or closed before an answer is
sent again for the retry window (protocol.md 6.31 `retryWindowMs`), so a
gateway member that restarts fails no call. The waits are 100 ms, doubled
up to 1 s, counted from the request's first failure; then it fails as
`transport`. An HTTP status, a timeout and a refused certificate are never
tried again. The values kept and the session survive it; a session the
restarted gateway forgot is opened again. The window is the constructor's
`retryWindow` (`new GatewayClient(url, group, approvers, proof, timeout,
retryWindow, clock)`): default 10 s (`GatewayClient.DEFAULT_RETRY_WINDOW`),
`Duration.ZERO` never tries again.

## From a bundle

```java
import net.kyaw.tom.secrets.serverless.TomSecretsBundle;

TomSecretsBundle bundle = TomSecretsBundle.openFile("secrets.tsmb");
String user = bundle.value("team/Db/Main#UserName").text();
```

The data key is unwrapped by the KMS key named in the bundle's header,
bound to `tsm-bundle:<id>`. The module uses the process's cloud identity:

- **AWS KMS:** `Decrypt`, signed with SigV4.
  - Credentials come from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
    `AWS_SESSION_TOKEN`, which is how Lambda gives them.
  - Failing those, a web identity (`AWS_ROLE_ARN`,
    `AWS_WEB_IDENTITY_TOKEN_FILE`), then the container credentials
    endpoint, then the instance metadata service.
  - `AWS_ENDPOINT_URL_KMS` names another endpoint.
- **Google Cloud KMS:** the metadata server's token (`GCE_METADATA_HOST`).
- **Azure Key Vault:** workload identity (`AZURE_FEDERATED_TOKEN_FILE`,
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`). Failing that, the managed identity
  (`IDENTITY_ENDPOINT` / `IDENTITY_HEADER`, else the instance metadata
  endpoint).

The refusals:

- an expired bundle is refused (`expired`);
- a changed one does not open (`sealed`);
- a key the identity may not use is `kms`.

`new KmsUnwrapper()` takes other endpoints (`awsEndpoint`, `gcpEndpoint`,
`azureEndpoint`). `TomSecretsBundle.open(data, unwrapper, now,
allowExpired)` takes any other unwrapper.

## On AWS Lambda (Java 21)

Open the client or the bundle in a static field, so a warm container reuses
it:

```java
import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import net.kyaw.tom.secrets.serverless.GatewayClient;

public final class Handler implements RequestHandler<Object, String> {
    private static final GatewayClient GATEWAY = open();

    private static GatewayClient open() {
        try {
            return GatewayClient.fromEnvironment();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String handleRequest(Object event, Context context) {
        try {
            String token = GATEWAY.get("team/Api/Token").text(); // kept after the first call
            // ...
            return "ok";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
```

A function that links no client can take the Lambda extension instead
(`tsm-lambda-extension`, in the Go module). The serverless guide compares the
ways:
[serverless.md](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/serverless.md).

## Developing

From this folder, the tests compile against the Bouncy Castle jar, with
Maven or by hand:

```sh
mvn -q -B -C dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=build/ci/deps
javac --release 17 -Xlint:all -Werror -cp 'build/ci/deps/*' -d build/test-classes $(find src -name '*.java')
java -cp "build/test-classes:build/ci/deps/*" net.kyaw.tom.secrets.serverless.AllTests
```

`AllTests` is a plain main class (no test framework) and exits 1 when a test
fails. It checks:

- the shared vectors (`protocol/vectors/serverless.json`, written from the
  Dart implementation): the composite signature, the approvers' statement,
  ten gateway sessions accepted or refused, an `aws-sts` proof byte for
  byte;
- a bundle of each KMS against fake KMS servers;
- the client against a fake HTTPS gateway with real keys.

The product's CI runs them as above and checks the jars against
`dependencies.lock`.

The release profile:

```sh
mvn -Prelease -Dgpg.skip verify   # the jars, unsigned, in target/
mvn -Prelease deploy              # signed and uploaded (server id central)
```

## Limits

- No sealing: bundles are written by `tsm bundle`.
- The proofs are the platforms' own. A function outside AWS, Google Cloud,
  Azure and Kubernetes has none and needs a bundle.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE). It links Bouncy Castle's
`bcprov-jdk18on` (MIT, its `META-INF/LICENSE.md`).
