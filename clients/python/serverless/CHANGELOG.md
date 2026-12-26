# Changelog

## 0.1.0

- `GatewayClient` (protocol.md 6.30, L-B): a session at a group's network
  gateway with the function's platform proof (`aws-sts` signed with SigV4
  and a fresh `x-tom-nonce`, `gcp`, `azure`, `kubernetes`), checked against
  the group's approver keys (the member statement), the member's composite
  ML-DSA-65 + Ed25519 signature and the TLS certificate; `get`, `get_many`,
  values kept with their versions; a forgotten session opened again.
- `GatewayClient` tries a request whose connection is refused, reset or
  closed before an answer again for `retry_window` seconds (protocol.md
  6.31 `retryWindowMs`; default 10, `0` never), waiting 100 ms, then twice
  as long up to a second; the values kept and the session survive it.
  `tsm_serverless.DEFAULT_RETRY_WINDOW`.
- `Bundle.open()` (L-C): `.tsmb` bundles opened with AWS KMS, Google Cloud
  KMS or Azure Key Vault, the data key bound to `tsm-bundle:<id>`.
- Tested against `protocol/vectors/serverless.json`, a fake gateway and fake
  KMS servers.
