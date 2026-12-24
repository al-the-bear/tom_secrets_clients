// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm sync --to aws-secrets-manager | aws-ssm | gcp-secret-manager
/// | azure-key-vault` (L-D, protocol.md 6.30): one pass of the sync into a
/// cloud's secret store. The service decides what is synced (`sync.plan`:
/// the entries asking for it, a production secret only under the approvers'
/// `cloud-sync` exception); this writes it through tom_core's writable
/// secrets provider of that store, each secret labelled (tagged) with the
/// writer `tom-writer: tom-secrets-manager`, its version (`tsm-version`,
/// milliseconds since the epoch) and, where the store's labels take it, its
/// reference (`tsm-reference`); it deletes the secrets it wrote that no
/// entry asks for any more. A secret of the same name another writer put
/// there is never touched.
library;

import 'package:tom_core_secrets/tom_core_secrets.dart'
    show TomSecretsException, TomWritableSecretsProvider;

import 'kubernetes_sync.dart' show TsmSyncPass, tsmSyncManagedBy;

/// The label naming the version a synced secret holds (milliseconds since
/// the epoch, which every store's label alphabet takes).
const String tsmSyncVersionLabel = 'tsm-version';

/// The label naming the entry a synced secret holds, where the store takes
/// it (not Google Secret Manager, whose labels are lower-case words).
const String tsmSyncReferenceLabel = 'tsm-reference';

/// The writer of a sync into a cloud store through [provider] (written as
/// [tsmSyncManagedBy]), [destination] the store's `tsm sync --to` id.
final class TsmCloudSync {
  /// A writer.
  TsmCloudSync({required this.provider, required this.destination});

  /// The store, through tom_core's provider.
  final TomWritableSecretsProvider provider;

  /// `aws-secrets-manager`, `aws-ssm`, `gcp-secret-manager` or
  /// `azure-key-vault`.
  final String destination;

  // The name as the plan names it: Parameter Store's from the root.
  String _name(String path) =>
      destination == 'aws-ssm' && !path.startsWith('/') ? '/$path' : path;

  /// The secrets this writer put there: name to the version they hold
  /// (ISO 8601, as the plan names it; empty when unreadable).
  Future<Map<String, String>> managed() async {
    final out = <String, String>{};
    for (final s in await provider.listSecrets(
      labels: {TomWritableSecretsProvider.writerLabel: provider.writer},
    )) {
      final ms = int.tryParse(s.labels[tsmSyncVersionLabel] ?? '');
      out[_name(s.path)] = ms == null
          ? ''
          : DateTime.fromMillisecondsSinceEpoch(
              ms,
              isUtc: true,
            ).toIso8601String();
    }
    return out;
  }

  /// One pass: the store's own secrets read, the plan asked for with them
  /// ([plan]: `have` → the service's `syncPlan` answer), the changed ones
  /// written, the ones no entry asks for deleted.
  Future<TsmSyncPass> pass(
    Future<Map<String, Object?>> Function(Map<String, String> have) plan,
  ) async {
    final result = TsmSyncPass();
    final have = await managed();
    final answer = await plan(have);
    result.refused.addAll([
      for (final r in (answer['refused'] as List? ?? const []))
        (r as Map).cast<String, Object?>(),
    ]);
    final planned = <String>{};
    for (final s in (answer['secrets'] as List? ?? const [])) {
      final secret = (s as Map).cast<String, Object?>();
      final name = _name(secret['name']! as String);
      planned.add(name);
      if (secret['unchanged'] == true) {
        result.unchanged.add(name);
        continue;
      }
      try {
        await _write(
          secret['name']! as String,
          reference: secret['reference']! as String,
          version: secret['version']! as String,
          single: secret['single'] == true,
          data: (secret['data']! as Map).cast<String, Object?>(),
          ours: have.containsKey(name),
        );
        result.written.add(name);
      } on _NotWritten catch (e) {
        result.failed.add('$name: ${e.why}');
      } on TomSecretsException catch (e) {
        result.failed.add('$name: ${e.defaultUserMessage}');
      }
    }
    for (final name in have.keys) {
      if (planned.contains(name)) continue;
      try {
        await provider.deleteSecret(name);
        result.removed.add(name);
      } on TomSecretsException catch (e) {
        if (e.key != 'secrets.write.not_found') {
          result.failed.add('$name: ${e.defaultUserMessage}');
        }
      }
    }
    return result;
  }

  Map<String, String> _labels(String reference, String version) {
    final ms = DateTime.tryParse(version)?.millisecondsSinceEpoch;
    final referenceFits = switch (destination) {
      'gcp-secret-manager' => false,
      'azure-key-vault' => reference.length <= 256,
      _ => RegExp(r'^[\w .:/=+\-@]{1,256}$').hasMatch(reference),
    };
    return {
      tsmSyncVersionLabel: ?ms?.toString(),
      if (referenceFits) tsmSyncReferenceLabel: reference,
    };
  }

  Future<void> _write(
    String name, {
    required String reference,
    required String version,
    required bool single,
    required Map<String, Object?> data,
    required bool ours,
  }) async {
    final texts = <String, String>{
      for (final e in data.entries)
        e.key: switch (e.value) {
          {'value': String _, 'encoding': 'base64'} => throw const _NotWritten(
            'a binary value is not synced into a cloud store',
          ),
          {'value': final String v} => v,
          _ => throw _NotWritten('the value of ${e.key} is no text'),
        },
    };
    final path = _name(name);
    if (!ours) {
      // Not listed as ours: never overwrite another writer's secret.
      for (final s in await provider.listSecrets(prefix: path)) {
        if (_name(s.path) == _name(path) && s.writer != provider.writer) {
          throw const _NotWritten('a secret not written by tsm has that name');
        }
      }
    }
    await provider.putSecret(
      path,
      single ? texts.values.single : texts,
      labels: _labels(reference, version),
    );
  }
}

final class _NotWritten implements Exception {
  const _NotWritten(this.why);

  final String why;
}
