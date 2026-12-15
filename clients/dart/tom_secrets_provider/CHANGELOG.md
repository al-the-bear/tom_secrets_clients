# Changelog

## 0.2.0

- On the secrets port: depends on `tom_core_secrets` ^1.0.0 (the provider
  contract alone, over `tom_core_kernel_base`) in place of `tom_core_server`,
  so the provider brings none of a server's packages.
- **Breaking:** `TomLocalSecretsProvider.fromConfiguration` takes
  `TomSecretsConfiguration? config` (was `TomServerConfigResourceProvider`),
  falling back to `TomSecretsConfiguration.current`, which a Tom server sets
  to its configuration; tests build one with `TomSecretsConfiguration.from`.

## 0.1.0

- `TomLocalSecretsProvider`, the Tom Secrets Manager as a `TomSecretsProvider`
  for Tom servers (`secret:local:<reference>#<field>`), moved here from
  `tom_core_secrets` 0.3.1's `local.dart` unchanged: tom_core depends on no
  Tom Secrets Manager package; a server that wants the provider adds this
  package. The import is `package:tom_secrets_provider/tom_secrets_provider.dart`.
