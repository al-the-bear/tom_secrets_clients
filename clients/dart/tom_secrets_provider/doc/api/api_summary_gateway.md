# Tom Secrets Provider API Reference: gateway

A function's client of the network gateway (protocol.md 6.30, L-B). One
library, `package:tom_secrets_provider/gateway.dart`.

The session's format and check are `tom_secrets_age`'s
(`tomSecretsGatewayBinding`, `tomSecretsCheckGatewaySession`); the README's
[The network gateway](../../README.md#the-network-gateway) shows the
configuration.

## Table of Contents

- [Overview](#overview)
- [Classes](#classes)
  - [TomSecretsGatewayClient](#tomsecretsgatewayclient)
  - [TomSecretsGatewayProofs](#tomsecretsgatewayproofs)
  - [TomSecretsGatewayValue](#tomsecretsgatewayvalue)
  - [TomSecretsGatewayException](#tomsecretsgatewayexception)
- [Typedefs](#typedefs)

## Overview

Source: `lib/src/gateway_client.dart`.

```text
TomSecretsGatewayClient(url, group, approvers, proof)
    openSession()  ->  POST /v1/session (gateway.auth) -> checked gateway.session
    get / getMany  ->  POST /v1/client (Authorization: Tsm <token>)
```

## Classes

### TomSecretsGatewayClient

#### Constructors

```dart
TomSecretsGatewayClient({
  required Uri url,
  required String group,
  required List<TomSecretsApproverPublicKey> approvers,
  required TomSecretsGatewayProof proof,
  Duration timeout = const Duration(seconds: 30),
  Duration retryWindow = const Duration(seconds: 10),
  DateTime Function()? clock,
})
factory TomSecretsGatewayClient.fromEnvironment({
  Map<String, String>? environment,
  TomSecretsGatewayProof? proof,
})
```

#### Properties and methods

| Member | Type | Description |
| --- | --- | --- |
| `url` | `Uri` | The gateway. |
| `group` | `String` | Its group. |
| `approvers` | `List<TomSecretsApproverPublicKey>` | The approver keys trusted. |
| `proof` | `TomSecretsGatewayProof` | Makes the platform proof. |
| `timeout` | `Duration` | How long one call may take. |
| `retryWindow` | `Duration` | How long a request whose connection is refused or dropped is tried again (protocol.md 6.31 `retryWindowMs`, default 10 seconds): a gateway member restarted in a rolling update fails no call; the values read keep through it. |
| `subject` | `String?` | The session's subject, once open. |
| `sessionLeft` | `Duration` | The session's remaining time. |
| `openSession()` | `Future<TomSecretsGatewaySession>` | Opens a session and checks it. |
| `get(String ref, {String? field, bool refresh = false, bool wait = false})` | `Future<TomSecretsGatewayValue>` | One value, kept with its version. |
| `getMany(List<(String, String?)> refs, {bool refresh = false, bool wait = false})` | `Future<List<Object>>` | Values or exceptions in place. |
| `clear()` | `void` | Forgets the values kept. |
| `close()` | `void` | Closes the connections. |
| `approverKeysOf(Object? json)` | `List<TomSecretsApproverPublicKey>` | Static: the keys of `TSM_GROUP_APPROVERS`. |
| `sessionLifetime` | `Duration` | Static: 15 minutes. |

### TomSecretsGatewayProofs

| Member | Description |
| --- | --- |
| `fromEnvironment({String? kind, Map<String, String>? environment, http.Client? httpClient})` | The proof maker of `aws-sts`, `gcp`, `azure` or `kubernetes`. |
| `gcpAudience(String binding)` | A GCP token's audience. |
| `azureAudience` | An Azure token's resource. |

### TomSecretsGatewayValue

| Member | Type | Description |
| --- | --- | --- |
| `isText` | `bool` | Whether it is text. |
| `text` | `String` | The text. |
| `bytes` | `Uint8List` | The bytes. |
| `version` | `String` | `<modified> <revision>`. |

### TomSecretsGatewayException

| Member | Type | Description |
| --- | --- | --- |
| `kind` | `String` | The protocol's error kind, `session` or `transport`. |
| `message` | `String` | What happened. |
| `reason` | `String?` | The reason. |

## Typedefs

| Typedef | Definition |
| --- | --- |
| `TomSecretsGatewayProof` | `Future<Map<String, Object?>> Function(String binding)` |
