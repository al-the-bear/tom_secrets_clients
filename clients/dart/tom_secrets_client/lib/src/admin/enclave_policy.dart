// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A Nitro enclave's measurements as the release statements and the
/// key files name them, and the AWS KMS key policy that releases a server's
/// key only to the enclave images an approver expects (security.md,
/// Measured key release; protocol.md 6.11, 6.31).
///
/// - A **PCR state** writes measurements as one string, the index ascending:
///   `pcr0:<96 hex> pcr1:<96 hex> pcr2:<96 hex> pcr8:<96 hex>`; an enclave
///   release statement (platform `nitro`) carries it as its `hash`.
/// - The **key policy** gets one statement per image it releases to
///   (`TomSecretsEnclaveRelease` for the current one,
///   `TomSecretsEnclaveReleaseNext` during an update): `kms:Decrypt` for the
///   parent instance's role, with every PCR as a
///   `kms:RecipientAttestation:PCR<n>` condition (PCR0 also as
///   `ImageSha384`). Every other statement is kept as it is; one that lets
///   the role decrypt without an attestation is named in the warnings.
library;

import 'dart:convert';
import 'dart:typed_data';

/// The platform of an enclave release statement.
const String tomSecretsEnclavePlatform = 'nitro';

/// The program an enclave release statement names by default.
const String tomSecretsEnclaveProgram = 'tom-secrets-enclave';

/// The `Sid` of the key policy's statement for the current image.
const String tomSecretsEnclavePolicySid = 'TomSecretsEnclaveRelease';

/// The `Sid` of the key policy's statement for the next image.
const String tomSecretsEnclavePolicyNextSid = 'TomSecretsEnclaveReleaseNext';

/// A PCR state: `pcr<n>:<96 hex>`, one or more, separated by single
/// spaces.
final RegExp tomSecretsNitroPcrStatePattern = RegExp(
  r'^pcr\d{1,2}:[0-9a-f]{96}( pcr\d{1,2}:[0-9a-f]{96})*$',
);

/// [pcrs] (index → 48 bytes) as a PCR state, the index ascending.
String tomSecretsNitroPcrState(Map<int, List<int>> pcrs) {
  final indexes = pcrs.keys.toList()..sort();
  return [for (final i in indexes) 'pcr$i:${_hex(pcrs[i]!)}'].join(' ');
}

/// The measurements of the PCR state [state]. Throws [FormatException]
/// for one that is none (a malformed or repeated index, a value that is
/// not 48 bytes).
Map<int, Uint8List> tomSecretsNitroPcrsOfState(String state) {
  if (!tomSecretsNitroPcrStatePattern.hasMatch(state)) {
    throw FormatException('a PCR state: pcr<n>:<96 hex> ...', state);
  }
  final out = <int, Uint8List>{};
  for (final part in state.split(' ')) {
    final colon = part.indexOf(':');
    final index = int.parse(part.substring(3, colon));
    if (index > 31 || out.containsKey(index)) {
      throw FormatException('PCR$index named again or out of range', state);
    }
    final hex = part.substring(colon + 1);
    out[index] = Uint8List.fromList([
      for (var i = 0; i < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ]);
  }
  return out;
}

/// The measurements `nitro-cli build-enclave` and `describe-eif` answer
/// (a `Measurements` object of `PCR0`, `PCR1`, ... in hex), or a file this
/// product writes beside a release (`enclave.pcrs.json`, a `pcrs` object
/// of `"0"`, `"1"`, ... in hex). Throws [FormatException].
Map<int, Uint8List> tomSecretsNitroPcrsOfJson(Map<String, Object?> json) {
  final Map<Object?, Object?> raw;
  if (json['pcrs'] case final Map pcrs) {
    raw = pcrs;
  } else if (json['Measurements'] case final Map m) {
    raw = {
      for (final MapEntry(:key, :value) in m.entries)
        if ('$key'.startsWith('PCR')) '$key'.substring(3): value,
    };
  } else {
    throw const FormatException('no PCRs: pcrs or Measurements');
  }
  if (raw.isEmpty) throw const FormatException('no PCRs');
  return tomSecretsNitroPcrsOfState(
    tomSecretsNitroPcrState({
      for (final MapEntry(:key, :value) in raw.entries)
        int.parse('$key'): _bytes('$value'),
    }),
  );
}

/// The condition of a KMS key policy statement that allows `kms:Decrypt`
/// only for an enclave with [expectedPcrs] (index → value): the
/// `StringEqualsIgnoreCase` block of `kms:RecipientAttestation:PCR<n>`
/// keys (PCR0 as `ImageSha384` too).
Map<String, Object?> tomSecretsNitroKeyPolicyCondition(
  Map<int, List<int>> expectedPcrs,
) => {
  'StringEqualsIgnoreCase': {
    for (final MapEntry(:key, :value)
        in (expectedPcrs.entries.toList()
          ..sort((a, b) => a.key.compareTo(b.key))))
      'kms:RecipientAttestation:PCR$key': _hex(value),
    if (expectedPcrs[0] case final pcr0?)
      'kms:RecipientAttestation:ImageSha384': _hex(pcr0),
  },
};

/// [policy] (a KMS key policy, as `GetKeyPolicy` answers it, decoded) with
/// its enclave statements written for [principal] (the parent instance's
/// role ARN): one for [current], one for [next] when given; the enclave
/// statements it had are replaced, every other statement kept. The
/// [warnings] name statements that let [principal] decrypt without an
/// attestation (an `Allow` of `kms:Decrypt`, `kms:*` or `*` for it, for
/// `*`, or for its account's root, which hands the decision to IAM
/// policies), and an empty [current].
({Map<String, Object?> policy, List<String> warnings})
tomSecretsEnclaveKeyPolicy(
  Map<String, Object?> policy, {
  required String principal,
  required Map<int, List<int>> current,
  Map<int, List<int>>? next,
}) {
  Map<String, Object?> statement(String sid, Map<int, List<int>> pcrs) => {
    'Sid': sid,
    'Effect': 'Allow',
    'Principal': {'AWS': principal},
    'Action': 'kms:Decrypt',
    'Resource': '*',
    'Condition': tomSecretsNitroKeyPolicyCondition(pcrs),
  };
  final kept = <Map<String, Object?>>[];
  final warnings = <String>[];
  if (current.isEmpty) warnings.add('no measurements for the current image');
  final account = RegExp(
    r'^arn:aws[^:]*:iam::(\d{12}):',
  ).firstMatch(principal)?.group(1);
  for (final s in _statements(policy['Statement'])) {
    final sid = '${s['Sid'] ?? ''}';
    if (sid == tomSecretsEnclavePolicySid ||
        sid == tomSecretsEnclavePolicyNextSid) {
      continue;
    }
    kept.add(s);
    if (s['Effect'] != 'Allow' || !_decrypts(s['Action'])) continue;
    final whom = _principals(s['Principal']);
    final names = whom.contains('*') || whom.contains(principal)
        ? 'the role'
        : account != null &&
              (whom.contains(account) ||
                  whom.contains('arn:aws:iam::$account:root'))
        ? 'the account\'s IAM policies'
        : null;
    if (names == null) continue;
    final condition = s['Condition'];
    final attested =
        condition is Map &&
        condition.values.any(
          (block) =>
              block is Map &&
              block.keys.any(
                (k) => '$k'.startsWith('kms:RecipientAttestation:'),
              ),
        );
    if (!attested) {
      warnings.add(
        'statement ${sid.isEmpty ? '(no Sid)' : sid} lets $names decrypt '
        'without an attestation: a release to the enclave alone needs that '
        'removed or limited',
      );
    }
  }
  return (
    policy: {
      ...policy,
      'Version': policy['Version'] ?? '2012-10-17',
      'Statement': [
        ...kept,
        statement(tomSecretsEnclavePolicySid, current),
        if (next != null && next.isNotEmpty)
          statement(tomSecretsEnclavePolicyNextSid, next),
      ],
    },
    warnings: warnings,
  );
}

/// The measurements [policy]'s enclave statements release to: `current`
/// and `next` (null where it has none).
({Map<int, Uint8List>? current, Map<int, Uint8List>? next})
tomSecretsEnclavePolicyPcrs(Map<String, Object?> policy) {
  Map<int, Uint8List>? of(String sid) {
    for (final s in _statements(policy['Statement'])) {
      if (s['Sid'] != sid) continue;
      final block = (s['Condition'] as Map?)?['StringEqualsIgnoreCase'];
      if (block is! Map) return null;
      return {
        for (final MapEntry(:key, :value) in block.entries)
          if (RegExp(r'^kms:RecipientAttestation:PCR(\d+)$').firstMatch('$key')
              case final m?)
            int.parse(m.group(1)!): _bytes('$value'.toLowerCase()),
      };
    }
    return null;
  }

  return (
    current: of(tomSecretsEnclavePolicySid),
    next: of(tomSecretsEnclavePolicyNextSid),
  );
}

List<Map<String, Object?>> _statements(Object? s) => switch (s) {
  final List list => [
    for (final x in list)
      if (x is Map) x.cast<String, Object?>(),
  ],
  final Map m => [m.cast<String, Object?>()],
  _ => const [],
};

bool _decrypts(Object? action) {
  final actions = action is List ? [for (final a in action) '$a'] : ['$action'];
  return actions.any(
    (a) =>
        a == '*' ||
        a.toLowerCase() == 'kms:*' ||
        a.toLowerCase() == 'kms:decrypt',
  );
}

Set<String> _principals(Object? principal) {
  if (principal == '*') return {'*'};
  if (principal is! Map) return const {};
  final aws = principal['AWS'];
  return {
    if (aws is List)
      for (final a in aws) '$a'
    else if (aws != null)
      '$aws',
  };
}

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _bytes(String hex) {
  if (!RegExp(r'^([0-9a-fA-F]{2})+$').hasMatch(hex)) {
    throw FormatException('a hex value', hex);
  }
  return Uint8List.fromList([
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// The key policy [policy] as the JSON text `PutKeyPolicy` takes.
String tomSecretsEnclavePolicyText(Map<String, Object?> policy) =>
    const JsonEncoder.withIndent('  ').convert(policy);

/// Calls a KMS action ([action], e.g. `GetKeyPolicy`) with [request] and
/// answers the decoded body; the caller signs it with its AWS identity.
typedef TomSecretsKmsCall =
    Future<Map<String, Object?>> Function(
      String action,
      Map<String, Object?> request,
    );

/// A key policy change, read but not written: the policy as it is
/// ([before]), as it would be ([after]), whether that differs ([changed]),
/// and what the writer warns of; [apply] writes it with `PutKeyPolicy`.
final class TomSecretsEnclavePolicyPlan {
  TomSecretsEnclavePolicyPlan._(
    this._kms,
    this.kmsKey,
    this.before,
    this.after,
    this.warnings,
  );

  final TomSecretsKmsCall _kms;

  /// The KMS key.
  final String kmsKey;

  /// The key policy as `GetKeyPolicy` answered it.
  final Map<String, Object?> before;

  /// The key policy with the enclave statements written.
  final Map<String, Object?> after;

  /// What [tomSecretsEnclaveKeyPolicy] warned of.
  final List<String> warnings;

  /// Whether [after] differs from [before].
  bool get changed => jsonEncode(before) != jsonEncode(after);

  /// Writes [after] as the key's policy (`PutKeyPolicy`, policy name
  /// `default`).
  Future<void> apply() => _kms('PutKeyPolicy', {
    'KeyId': kmsKey,
    'PolicyName': 'default',
    'Policy': tomSecretsEnclavePolicyText(after),
  });
}

/// Reads the key policy of [kmsKey] through [kms] and plans its enclave
/// statements for [principal]: [current] and, during an update, [next].
Future<TomSecretsEnclavePolicyPlan> tomSecretsPlanEnclavePolicy({
  required TomSecretsKmsCall kms,
  required String kmsKey,
  required String principal,
  required Map<int, List<int>> current,
  Map<int, List<int>>? next,
}) async {
  final answer = await kms('GetKeyPolicy', {
    'KeyId': kmsKey,
    'PolicyName': 'default',
  });
  final text = answer['Policy'];
  final before = text is String && text.isNotEmpty
      ? (jsonDecode(text) as Map).cast<String, Object?>()
      : <String, Object?>{};
  final written = tomSecretsEnclaveKeyPolicy(
    before,
    principal: principal,
    current: current,
    next: next,
  );
  return TomSecretsEnclavePolicyPlan._(
    kms,
    kmsKey,
    before,
    written.policy,
    written.warnings,
  );
}
