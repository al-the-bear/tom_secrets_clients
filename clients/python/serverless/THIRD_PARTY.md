# Third-party software

`tom-secrets-serverless` requires one distribution, `cryptography`; with it
come `cffi` and `pycparser`. `requirements.lock` pins the versions tested,
with PyPI's hashes, and `tom_secrets_build`'s `:licences` checks the licence
files of each as installed.

| Distribution | Version tested | Licence | What for |
| --- | --- | --- | --- |
| [cryptography](https://github.com/pyca/cryptography) | 51.0.1 | Apache-2.0 OR BSD-3-Clause | ML-DSA-65 (the gateway member's composite signature and the approvers' statement), Ed25519, AES-256-GCM (bundles); its wheels carry OpenSSL (Apache-2.0) |
| [cffi](https://github.com/python-cffi/cffi) | 2.1.1 | MIT-0 | `cryptography`'s binding layer |
| [pycparser](https://github.com/eliben/pycparser) | 3.12 | BSD-3-Clause | `cffi`'s C parser |

Why `cryptography` and not a pure-Python ML-DSA: its ML-DSA-65 is OpenSSL's,
maintained and fast, and the package needs `cryptography` for Ed25519 and
AES-GCM anyway. The tests check it against the signatures of
`protocol/vectors/serverless.json`, made by `tom_pqc` (itself tested with
the NIST ACVP vectors). The floor is
48.0, the first release whose wheels run ML-DSA-65 (47.0 has the API, but
its wheels' OpenSSL refuses the algorithm); the suite passes on 48.0.1 and
51.0.1.
