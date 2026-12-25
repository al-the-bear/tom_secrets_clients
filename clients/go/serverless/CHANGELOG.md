# Changelog

## Unreleased

- `tsm-lambda-extension` joins `TSM_BUNDLE` to the task root as a POSIX
  path wherever it is built or tested.

## 0.1.0

- `GatewayClient` (protocol.md 6.30, L-B): a session at a group's network
  gateway with the function's platform proof (`aws-sts` signed with SigV4
  and a fresh `x-tom-nonce`, `gcp`, `azure`, `kubernetes`), checked against
  the group's approver keys (the member statement), the member's composite
  ML-DSA-65 + Ed25519 signature and the TLS certificate; `Get`, `GetMany`,
  values kept with their versions; a forgotten session opened again.
- `OpenBundle` (L-C): `.tsmb` bundles opened with AWS KMS, Google Cloud KMS
  or Azure Key Vault, the data key bound to `tsm-bundle:<id>`.
- `tsm-lambda-extension`: an AWS Lambda external extension serving
  `TSM_LAMBDA_REFERENCES` from the gateway or a bundle on 127.0.0.1.
- Tested against `protocol/vectors/serverless.json`, a fake gateway, fake
  KMS servers, and in the AWS Lambda Runtime Interface Emulator.
