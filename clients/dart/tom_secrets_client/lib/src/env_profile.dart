// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Environment profiles as a client sees them (protocol.md 5.9): the
/// plan `profile.resolve` answers (never a value) and a profile loaded with
/// its values.
library;

import 'value.dart';

/// How a variable of a profile reaches the command.
enum TomSecretsEnvDelivery {
  /// In the command's environment.
  env('env'),

  /// As the path of a temporary file only the user reads.
  file('file'),

  /// As the path of a named pipe served once (Linux, macOS).
  pipe('pipe');

  const TomSecretsEnvDelivery(this.wireName);

  /// The name on the wire.
  final String wireName;

  /// The delivery named [name], or null.
  static TomSecretsEnvDelivery? of(Object? name) =>
      values.where((d) => d.wireName == name).firstOrNull;
}

/// One variable of a plan: its name, its reference, its delivery, the
/// profile it comes from and the overlay bindings that won.
final class TomSecretsEnvVariable {
  /// A variable.
  const TomSecretsEnvVariable({
    required this.name,
    required this.reference,
    required this.delivery,
    required this.profile,
    this.bound = const {},
  });

  /// From a plan's `variables` member.
  factory TomSecretsEnvVariable.fromJson(Map<String, Object?> json) =>
      TomSecretsEnvVariable(
        name: '${json['name']}',
        reference: '${json['reference']}',
        delivery:
            TomSecretsEnvDelivery.of(json['delivery']) ??
            TomSecretsEnvDelivery.env,
        profile: '${json['profile'] ?? ''}',
        bound: {
          for (final e in ((json['bound'] as Map?) ?? const {}).entries)
            '${e.key}': '${e.value}',
        },
      );

  /// The environment variable's name.
  final String name;

  /// The reference its value is read from.
  final String reference;

  /// How it reaches the command.
  final TomSecretsEnvDelivery delivery;

  /// The profile that names it (the profile itself or an include).
  final String profile;

  /// The dimension values of the overlay its reference resolved to (empty:
  /// the entry itself).
  final Map<String, String> bound;
}

/// The plan of a profile under its dimensions (`profile.plan`): its
/// variables, never a value, and the digest a grant names.
final class TomSecretsEnvPlan {
  /// A plan.
  const TomSecretsEnvPlan({
    required this.profile,
    required this.dimensions,
    required this.description,
    required this.variables,
    required this.digest,
  });

  /// From a `profile.plan` answer.
  factory TomSecretsEnvPlan.fromJson(Map<String, Object?> json) =>
      TomSecretsEnvPlan(
        profile: '${json['profile']}',
        dimensions: {
          for (final e in ((json['dimensions'] as Map?) ?? const {}).entries)
            '${e.key}': '${e.value}',
        },
        description: '${json['description'] ?? ''}',
        variables: [
          for (final v in (json['variables'] as List?) ?? const [])
            TomSecretsEnvVariable.fromJson((v as Map).cast()),
        ],
        digest: '${json['digest']}',
      );

  /// The profile's reference as resolved.
  final String profile;

  /// The dimensions every variable is read under (given and defaults).
  final Map<String, String> dimensions;

  /// The profile's description.
  final String description;

  /// The variables, the includes' first.
  final List<TomSecretsEnvVariable> variables;

  /// SHA-256 of the plan (protocol.md 5.9).
  final String digest;

  /// The `profile` member of a `getMany` reading this plan's values.
  Map<String, Object?> get request => {
    'ref': profile,
    'dims': dimensions,
    'digest': digest,
  };
}

/// A profile loaded with its values: one [results] entry per variable of
/// [plan], in its order. [dispose] overwrites the values.
final class TomSecretsLoadedProfile {
  /// A loaded profile.
  TomSecretsLoadedProfile(this.plan, this.results);

  /// The plan the values were read for.
  final TomSecretsEnvPlan plan;

  /// The values (or errors), one per variable.
  final List<TomSecretResult> results;

  /// The first error, or null when every variable has its value.
  TomSecretResult? get firstError =>
      results.where((r) => r.error != null).firstOrNull;

  /// The text values of the variables delivered by `env`, by name: the
  /// environment to add to a child process. Throws [StateError] when a
  /// variable failed or a value is binary.
  Map<String, String> get environment => {
    for (var i = 0; i < results.length; i++)
      if (plan.variables[i].delivery == TomSecretsEnvDelivery.env)
        plan.variables[i].name: _text(i),
  };

  String _text(int i) {
    final value = results[i].value;
    if (value == null) {
      throw StateError('${plan.variables[i].name} has no value');
    }
    if (value.encoding == TomSecretEncoding.base64) {
      throw StateError('${plan.variables[i].name} is binary');
    }
    return value.text;
  }

  /// Overwrites every value.
  void dispose() {
    for (final r in results) {
      r.value?.dispose();
    }
  }
}
