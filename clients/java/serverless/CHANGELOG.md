# Changelog

## 0.1.0

- `GatewayClient` (protocol.md 6.30, L-B): a session at a group's network
  gateway with the function's platform proof (`aws-sts` signed with SigV4
  and a fresh `x-tom-nonce`, `gcp`, `azure`, `kubernetes`), checked against
  the group's approver keys (the member statement), the member's composite
  ML-DSA-65 + Ed25519 signature and the TLS certificate; `get`, `getMany`,
  values kept with their versions; a forgotten session opened again.
- `GatewayClient` sends a request again whose connection is refused, reset
  or closed before an answer, for its retry window (protocol.md 6.31
  `retryWindowMs`, default 10 seconds, `Duration.ZERO` off; a constructor
  with `retryWindow`), waiting 100 ms, doubled up to 1 second; the values
  kept and the session survive it.
- `TomSecretsBundle.open()` (L-C): `.tsmb` bundles opened with AWS KMS,
  Google Cloud KMS or Azure Key Vault, the data key bound to
  `tsm-bundle:<id>`.
- Bouncy Castle `bcprov-jdk18on` 1.87 (MIT) for ML-DSA-65 with a context.
- The KMS and identity requests speak HTTP/1.1: over plain HTTP the JDK's
  default asks to upgrade to h2c, and a server that honours it reads no body.
- Tested against `protocol/vectors/serverless.json`, a fake gateway and fake
  KMS servers, on Java 21 and 26 (compiled for 17).
