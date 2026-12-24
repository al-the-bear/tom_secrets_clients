// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm sync --to kubernetes` (K-D, protocol.md 6.29): one pass of
/// the sync controller. The service decides what is synced (`sync.plan`:
/// the entries asking for it, a production secret only under the
/// approvers' exception); this writes it into the cluster's `Secret`
/// objects through tom_core's Kubernetes secrets provider, each labelled
/// `app.kubernetes.io/managed-by: tom-secrets-manager` with the reference
/// and version as annotations, and removes the labelled Secrets no entry
/// asks for any more. A Secret of the same name that is not labelled is
/// never touched.
library;

import 'dart:convert';

import 'package:tom_core_secrets/tom_core_secrets.dart'
    show TomSecretsException;
import 'package:tom_core_secrets_providers/kubernetes.dart';

/// The label every synced Secret carries.
const String tsmSyncManagedByLabel = 'app.kubernetes.io/managed-by';

/// Its value.
const String tsmSyncManagedBy = 'tom-secrets-manager';

/// The annotation naming the entry a Secret holds.
const String tsmSyncReferenceAnnotation = 'tom-secrets-manager/reference';

/// The annotation naming the entry's version it holds.
const String tsmSyncVersionAnnotation = 'tom-secrets-manager/version';

/// What one pass did: the Secrets written (`<namespace>/<name>`), left
/// as they were, removed and not written (with why), and the entries the
/// service refused (its `refused`).
final class TsmSyncPass {
  /// A pass.
  TsmSyncPass();

  /// The Secrets written.
  final List<String> written = [];

  /// The Secrets left at their version.
  final List<String> unchanged = [];

  /// The labelled Secrets removed (no entry asks for them).
  final List<String> removed = [];

  /// The Secrets not written: `<namespace>/<name>: <why>`.
  final List<String> failed = [];

  /// The entries the service refused (`reference`, `reason`, `target`).
  final List<Map<String, Object?>> refused = [];

  /// One line.
  String get summary =>
      'wrote ${written.length}, unchanged ${unchanged.length}, removed '
      '${removed.length}, failed ${failed.length}, refused '
      '${refused.length}';
}

/// The writer of a sync into [namespaces] through [provider] (the
/// controller's own service account, which may get, list, create, update
/// and delete the namespaces' Secrets).
final class TsmKubernetesSync {
  /// A writer.
  TsmKubernetesSync({required this.provider, required this.namespaces});

  /// The cluster's API, through tom_core's provider.
  final TomKubernetesSecretsProvider provider;

  /// The namespaces synced.
  final List<String> namespaces;

  String _secrets(String ns, [String? name]) =>
      'api/v1/namespaces/$ns/secrets${name == null ? '' : '/$name'}';

  /// The labelled Secrets of the namespaces: `<namespace>/<name>` to the
  /// version annotation they hold.
  Future<Map<String, String>> managed() async {
    final out = <String, String>{};
    for (final ns in namespaces) {
      String? next;
      do {
        final page = await provider.call(
          'GET',
          _secrets(ns),
          query: {
            'labelSelector': '$tsmSyncManagedByLabel=$tsmSyncManagedBy',
            'limit': '250',
            'continue': ?next,
          },
          write: true,
        );
        for (final item in (page['items'] as List? ?? const [])) {
          final meta = (item as Map)['metadata'] as Map? ?? const {};
          final annotations = meta['annotations'] as Map? ?? const {};
          out['$ns/${meta['name']}'] =
              '${annotations[tsmSyncVersionAnnotation] ?? ''}';
        }
        final meta = page['metadata'];
        final token = meta is Map ? meta['continue'] : null;
        next = token is String && token.isNotEmpty ? token : null;
      } while (next != null);
    }
    return out;
  }

  /// One pass: the labelled Secrets read, the plan asked for with them
  /// ([plan]: `have` → the service's `syncPlan` answer), the changed ones
  /// written, the ones no entry asks for removed.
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
      final ns = secret['namespace']! as String;
      final name = secret['name']! as String;
      final path = '$ns/$name';
      planned.add(path);
      if (secret['unchanged'] == true) {
        result.unchanged.add(path);
        continue;
      }
      try {
        await _write(
          ns,
          name,
          reference: secret['reference']! as String,
          version: secret['version']! as String,
          data: (secret['data']! as Map).cast<String, Object?>(),
        );
        result.written.add(path);
      } on _Foreign {
        result.failed.add('$path: a Secret not written by tsm has that name');
      } on TomSecretsException catch (e) {
        result.failed.add('$path: ${e.defaultUserMessage}');
      }
    }
    for (final path in have.keys) {
      if (planned.contains(path)) continue;
      final slash = path.indexOf('/');
      try {
        await provider.call(
          'DELETE',
          _secrets(path.substring(0, slash), path.substring(slash + 1)),
          path: path,
          write: true,
        );
        result.removed.add(path);
      } on TomSecretsException catch (e) {
        if (e.key != 'secrets.write.not_found') {
          result.failed.add('$path: ${e.defaultUserMessage}');
        }
      }
    }
    return result;
  }

  Future<void> _write(
    String ns,
    String name, {
    required String reference,
    required String version,
    required Map<String, Object?> data,
  }) async {
    final encoded = <String, String>{
      for (final e in data.entries)
        e.key: switch (e.value) {
          {'value': final String v, 'encoding': 'base64'} => v,
          {'value': final String v} => base64.encode(utf8.encode(v)),
          _ => throw FormatException('the value of ${e.key} is no text'),
        },
    };
    final path = '$ns/$name';
    Map<String, Object?>? existing;
    try {
      existing = await provider.call(
        'GET',
        _secrets(ns, name),
        path: path,
        write: true,
      );
    } on TomSecretsException catch (e) {
      if (e.key != 'secrets.write.not_found') rethrow;
    }
    final meta = (existing?['metadata'] as Map? ?? const {})
        .cast<String, Object?>();
    final labels = (meta['labels'] as Map? ?? const {}).cast<String, Object?>();
    if (existing != null && labels[tsmSyncManagedByLabel] != tsmSyncManagedBy) {
      throw const _Foreign();
    }
    final annotations = (meta['annotations'] as Map? ?? const {})
        .cast<String, Object?>();
    final metadata = <String, Object?>{
      ...meta,
      'name': name,
      'namespace': ns,
      'labels': {
        ...labels,
        tsmSyncManagedByLabel: tsmSyncManagedBy,
        'tom-writer': provider.writer,
      },
      'annotations': {
        ...annotations,
        tsmSyncReferenceAnnotation: reference,
        tsmSyncVersionAnnotation: version,
      },
    };
    if (existing == null) {
      await provider.call(
        'POST',
        _secrets(ns),
        body: {
          'apiVersion': 'v1',
          'kind': 'Secret',
          'type': 'Opaque',
          'metadata': metadata,
          'data': encoded,
        },
        path: path,
        write: true,
      );
    } else {
      await provider.call(
        'PUT',
        _secrets(ns, name),
        body: {...existing, 'metadata': metadata, 'data': encoded}
          ..remove('stringData'),
        path: path,
        write: true,
      );
    }
  }
}

final class _Foreign implements Exception {
  const _Foreign();
}
