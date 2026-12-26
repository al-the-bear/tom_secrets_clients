# Changelog

## 0.1.0

- `GatewayClient` (protocol.md 6.30, L-B): a session at a group's network
  gateway with the function's platform proof (`aws-sts` signed with SigV4
  and a fresh `x-tom-nonce`, `gcp`, `azure`, `kubernetes`), checked against
  the group's approver keys (the member statement), the member's composite
  ML-DSA-65 + Ed25519 signature and the TLS certificate; `get`, `getMany`,
  values kept with their versions; a forgotten session opened again.
- A gateway restarting fails no call (protocol.md 6.31): a request whose
  connection is refused, reset or closed before an answer is tried again
  until the option `retryWindowMs` (default 10000 ms, `0` never) has passed
  since its first failure, waiting 100 ms, then twice as long up to 1 s;
  the values kept and the session survive it. `defaultRetryWindowMs`.
- `TomSecretsBundle.open()` (L-C): `.tsmb` bundles opened with AWS KMS,
  Google Cloud KMS or Azure Key Vault, the data key bound to
  `tsm-bundle:<id>`.
- Tested against `protocol/vectors/serverless.json`, a fake gateway and fake
  KMS servers, on Node.js 20.19 and 22.
