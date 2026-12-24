// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Section 6.30 of protocol.md for clients other than Dart: what a
/// function's library checks and opens, with every input derived from a
/// label (no randomness).
///
/// - `composite`: a composite ML-DSA-65 + Ed25519 signature (RFC 10073, the
///   service identity's algorithm) over a message with an application
///   context, and the cases that must not verify.
/// - `approver` and `groupMembers`: the approver key of a group and the
///   member statement `tsm-groupmembers-v1` it signs (9.4's signature
///   list, Ed25519 and ML-DSA-65 both required).
/// - `gateway`: `gateway.session` answers as a member signs them for a
///   nonce, group and TLS certificate, with the outcome a function's check
///   reaches for each (`ok`, or the refusal reason).
/// - `bundles`: `.tsmb` files of each KMS provider with the fake KMS's
///   answer for their wrapped key (the data key, or for Azure the framed
///   value the vault answers), the values they hold, and the changed and
///   expired cases.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
// ignore: implementation_imports
import 'package:tom_pqc/src/pqc_backend.dart' show pqcBackend;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomAwsCredentials, TomAwsIdentityProof, TomAwsV4Signer;
import 'package:tom_pqc/tom_pqc.dart';

import 'generate.dart' show derive, hex;
import 'signed_objects.dart' show ApproverKey, lps;

/// The member statement's label and its members in signing order.
const String groupMembersLabel = 'tsm-groupmembers-v1';
const List<String> groupMembersFields = [
  'group',
  'version',
  'members',
  'approvers',
  'written',
  'writer',
];

/// The gateway's signing context.
const String gatewayContext = 'tsm-gateway-v1';

/// Canonical JSON: members sorted at every depth, no whitespace.
String canonicalJson(Object? value) => jsonEncode(_sorted(value));

Object? _sorted(Object? value) => switch (value) {
  final Map m => {
    for (final k in (m.keys.map((k) => '$k').toList()..sort()))
      k: _sorted(m[k]),
  },
  final List l => [for (final e in l) _sorted(e)],
  _ => value,
};

/// The text a member of a signed workload document is signed as.
String memberText(Object? value) => switch (value) {
  null => '',
  final Map m => canonicalJson(m),
  final List l => canonicalJson(l),
  _ => '$value',
};

/// The signed bytes of a member statement.
Uint8List groupMembersSignedBytes(Map<String, Object?> statement) {
  final out = BytesBuilder()..add(lps(groupMembersLabel));
  for (final name in groupMembersFields) {
    out.add(lps(memberText(statement[name])));
  }
  return out.toBytes();
}

/// A composite ML-DSA-65 + Ed25519 key from two derived seeds, signing
/// deterministically (ML-DSA-65's rnd all zero).
final class CompositeKey {
  CompositeKey._(this._ml, this._ed, this.publicKey);

  final MlDsa65KeyPair _ml;
  final SimpleKeyPair _ed;

  /// ML-DSA-65's public key, then Ed25519's (1984 bytes).
  final Uint8List publicKey;

  static Future<CompositeKey> derived(String name) async {
    final mlSeed = derive('$name composite ml-dsa-65 seed');
    final edSeed = derive('$name composite ed25519 seed');
    final ml = MlDsa65.keyPairFromSeed(SecretBytes.fromBytes(mlSeed));
    final ed = await Ed25519().newKeyPairFromSeed(edSeed);
    final edPublic = (await ed.extractPublicKey()).bytes;
    final key = CompositeKey._(
      ml,
      ed,
      Uint8List.fromList([...ml.publicKey, ...edPublic]),
    );
    // The same key as tom_pqc makes from its 64-byte secret.
    final viaPqc = await MlDsa65Ed25519.publicKey(
      SecretBytes.fromBytes(Uint8List.fromList([...mlSeed, ...edSeed])),
    );
    if (hex(viaPqc) != hex(key.publicKey)) {
      throw StateError('the composite key differs from tom_pqc\'s');
    }
    return key;
  }

  Future<Uint8List> sign(Uint8List message, Uint8List context) async {
    final mPrime = MlDsa65Ed25519.representative(message, context: context);
    final label = MlDsa65Ed25519.label;
    final ml = pqcBackend.mlDsa65SignInternal(
      mPrime,
      _ml.secretKey,
      prefix: Uint8List.fromList([0, label.length, ...label]),
      rnd: Uint8List(32),
    );
    final ed = await Ed25519().sign(mPrime, keyPair: _ed);
    final signature = Uint8List.fromList([...ml, ...ed.bytes]);
    if (!await MlDsa65Ed25519.verify(
      message,
      signature,
      publicKey,
      context: context,
    )) {
      throw StateError('the composite signature does not verify');
    }
    return signature;
  }
}

Future<ApproverKey> _approver(String name) => ApproverKey.fromSeeds(
  derive('$name ed25519 seed'),
  derive('$name ml-dsa-65 seed'),
);

Map<String, String> _approverJson(ApproverKey k) => {
  'ed25519': base64.encode(k.ed25519Public),
  'mlDsa65': base64.encode(k.mlDsaPublic),
};

Future<Map<String, Object?>> _signedStatement(
  ApproverKey by,
  Map<String, Object?> statement,
) async => {
  ...statement,
  'signatures': await by.signDeterministic(
    groupMembersLabel,
    groupMembersSignedBytes(statement),
  ),
};

String _sha256Hex(List<int> bytes) => crypto.sha256.convert(bytes).toString();

Uint8List _sessionBytes(
  List<int> nonce,
  String subject,
  String token,
  String tls,
) =>
    Uint8List.fromList([...nonce, ...lps(subject), ...lps(token), ...lps(tls)]);

String _binding(String group, List<int> nonce) =>
    _sha256Hex([...lps(gatewayContext), ...lps(group), ...nonce]);

/// The `serverless.json` vectors.
Future<Map<String, Object?>> serverlessVectors() async {
  // --- composite ---------------------------------------------------------
  final demo = await CompositeKey.derived('serverless demo');
  final message = Uint8List.fromList(utf8.encode('a message the key signs'));
  final context = Uint8List.fromList(utf8.encode(gatewayContext));
  final compositeSig = await demo.sign(message, context);
  final changed = Uint8List.fromList(compositeSig)..[100] ^= 1;
  final changedEd = Uint8List.fromList(compositeSig)
    ..[compositeSig.length - 1] ^= 1;

  // --- approver and member statement --------------------------------------
  final approver = await _approver('serverless approver');
  final stranger = await _approver('serverless stranger');
  final member = await CompositeKey.derived('serverless gateway member');
  final memberId = _sha256Hex(member.publicKey);
  Map<String, Object?> statementOf(String state) => {
    'group': 'web-api',
    'version': 3,
    'members': [
      {'device': 'web-api-gw1', 'identity': memberId, 'state': state},
      {
        'device': 'web-api-gw2',
        'identity': _sha256Hex(derive('serverless other member', 1984)),
        'state': 'active',
      },
    ],
    'approvers': [approver.keyId],
    'written': '2026-12-24T09:00:00Z',
    'writer': 'mbp',
  };
  final statement = await _signedStatement(approver, statementOf('active'));
  final removed = await _signedStatement(approver, statementOf('removed'));
  final strangerSigned = await _signedStatement(
    stranger,
    statementOf('active'),
  );

  // --- gateway sessions ---------------------------------------------------
  const group = 'web-api';
  final nonce = derive('serverless gateway nonce');
  final tls = _sha256Hex(derive('serverless gateway certificate', 600));
  const subject = 'aws:111122223333:fn-web-api';
  final token = base64Url
      .encode(derive('serverless gateway token'))
      .replaceAll('=', '');
  Future<Map<String, Object?>> session({
    Map<String, Object?>? group0,
    String? signedTls,
    String expires = '2026-12-24T10:15:00Z',
    CompositeKey? signer,
    List<int>? signedNonce,
  }) async {
    final t = signedTls ?? tls;
    final by = signer ?? member;
    return {
      'op': 'gateway.session',
      'token': token,
      'expires': expires,
      'subject': subject,
      'identity': base64.encode(member.publicKey),
      'group': group0 ?? statement,
      'tls': t,
      'signature': base64.encode(
        await by.sign(
          _sessionBytes(signedNonce ?? nonce, subject, token, t),
          context,
        ),
      ),
    };
  }

  final otherTls = _sha256Hex(derive('serverless other certificate', 600));
  final impostor = await CompositeKey.derived('serverless impostor');
  final sessions = <Map<String, Object?>>[
    {'name': 'accepted', 'answer': await session(), 'outcome': 'ok'},
    {
      'name': 'a statement no trusted approver signed',
      'answer': await session(group0: strangerSigned),
      'outcome': 'group',
    },
    {
      'name': 'a statement of another group',
      'answer': await session(
        group0: await _signedStatement(approver, {
          ...statementOf('active'),
          'group': 'other-api',
        }),
      ),
      'outcome': 'group',
    },
    {
      'name': 'a changed statement',
      'answer': await session(group0: {...statement, 'version': 4}),
      'outcome': 'group',
    },
    {
      'name': 'a removed member',
      'answer': await session(group0: removed),
      'outcome': 'member',
    },
    {
      'name': 'signed by a key that is not the member\'s',
      'answer': await session(signer: impostor),
      'outcome': 'signature',
    },
    {
      'name': 'signed for another nonce',
      'answer': await session(signedNonce: derive('serverless other nonce')),
      'outcome': 'signature',
    },
    {
      'name': 'signed for another certificate',
      'answer': await session(signedTls: otherTls),
      'outcome': 'tls',
    },
    {
      'name': 'expired',
      'answer': await session(expires: '2026-12-24T10:00:00Z'),
      'outcome': 'expired',
    },
    {
      'name': 'not a gateway.session',
      'answer': {...await session(), 'token': 7},
      'outcome': 'format',
    },
  ];

  // --- bundles ------------------------------------------------------------
  final bundles = <Map<String, Object?>>[];
  for (final provider in ['aws', 'gcp', 'azure']) {
    bundles.add(await _bundle(provider));
  }

  return {
    'note':
        'Section 6.30 for function libraries: the composite signature, the '
        'member statement, gateway sessions and KMS-sealed bundles. Keys '
        'from seeds derived from labels, ML-DSA-65 in its deterministic '
        'mode; demo data only. Written by tool/vectors_dart.',
    'composite': {
      'publicKey': base64.encode(demo.publicKey),
      'context': gatewayContext,
      'messageHex': hex(message),
      'signature': base64.encode(compositeSig),
      'refused': [
        {
          'name': 'the ML-DSA-65 half changed',
          'signature': base64.encode(changed),
        },
        {
          'name': 'the Ed25519 half changed',
          'signature': base64.encode(changedEd),
        },
        {
          'name': 'another context',
          'signature': base64.encode(
            await demo.sign(
              message,
              Uint8List.fromList(utf8.encode('tsm-other-v1')),
            ),
          ),
        },
      ],
    },
    'approver': {..._approverJson(approver), 'keyId': approver.keyId},
    'stranger': {..._approverJson(stranger), 'keyId': stranger.keyId},
    'groupMembers': {
      'label': groupMembersLabel,
      'statement': statement,
      'signedBytesHex': hex(groupMembersSignedBytes(statementOf('active'))),
    },
    'gateway': {
      'group': group,
      'nonce': base64.encode(nonce),
      'binding': _binding(group, nonce),
      'tls': tls,
      'now': '2026-12-24T10:05:00Z',
      'memberIdentity': memberId,
      'sessions': sessions,
    },
    'bundles': bundles,
    'awsProof': _awsProof(_binding(group, nonce)),
  };
}

Future<Map<String, Object?>> _bundle(String provider) async {
  final kms = switch (provider) {
    'aws' => {
      'key': 'arn:aws:kms:eu-central-1:111122223333:key/demo-bundle',
      'provider': 'aws',
    },
    'gcp' => {
      'key':
          'projects/acme-demo/locations/europe-west3/keyRings/tsm/'
          'cryptoKeys/bundle',
      'provider': 'gcp',
    },
    _ => {
      'key': 'https://demo-vault.vault.azure.net/keys/tsm-bundle',
      'provider': 'azure',
    },
  };
  final id = base64Url
      .encode(derive('bundle id $provider', 16))
      .replaceAll('=', '');
  final binding = 'tsm-bundle:$id';
  final dataKey = derive('bundle data key $provider');
  final nonce = derive('bundle nonce $provider', 12);
  // What the KMS keeps and answers: AWS's ciphertext blob and Google's
  // ciphertext are opaque; Azure's wrapped key is the version's length,
  // the version and the vault's bytes, and the vault answers the frame
  // (the binding's length, the binding, the data key, padded to 8).
  final List<int> wrapped;
  Map<String, Object?> fake;
  switch (provider) {
    case 'azure':
      const version = 'v1';
      final vault = derive('bundle vault bytes', 256);
      wrapped = [version.length, ...utf8.encode(version), ...vault];
      final id0 = utf8.encode(binding);
      final length = 1 + id0.length + dataKey.length;
      final frame = Uint8List((length + 7) ~/ 8 * 8)
        ..[0] = id0.length
        ..setRange(1, 1 + id0.length, id0)
        ..setRange(1 + id0.length, length, dataKey);
      fake = {
        'version': version,
        'vaultValue': base64Url.encode(vault).replaceAll('=', ''),
        'frame': base64Url.encode(frame).replaceAll('=', ''),
      };
    default:
      wrapped = derive('bundle wrapped key $provider', 184);
      fake = {'dataKey': base64.encode(dataKey)};
  }
  const created = '2026-12-24T09:00:00Z';
  final header = {
    'created': created,
    'expires': '2027-01-23T09:00:00Z',
    'format': 'tsm-bundle',
    'id': id,
    'kms': kms,
    'nonce': base64.encode(nonce),
    'version': 1,
    'wrappedKey': base64.encode(wrapped),
  };
  final line = utf8.encode('${canonicalJson(header)}\n');
  final values = [
    {
      'ref': 'team/Api/Token',
      'value': 'demo-api-token-$provider',
      'version': '2026-12-20T08:00:00Z r1',
    },
    {
      'ref': 'team/Db/Main#UserName',
      'value': 'demo-user',
      'version': '2026-12-21T08:00:00Z r2',
    },
    {
      'ref': 'team/Tls/Cert#cert.der',
      'value': base64.encode(derive('bundle binary value', 40)),
      'version': '2026-12-22T08:00:00Z r3',
      'encoding': 'base64',
    },
  ];
  final plain = utf8.encode(
    canonicalJson({
      'created': created,
      'subject': 'fn-web-api',
      'values': values,
    }),
  );
  final box = await AesGcm.with256bits().encrypt(
    plain,
    secretKey: SecretKey(dataKey),
    nonce: nonce,
    aad: line,
  );
  final file = [...line, ...box.cipherText, ...box.mac.bytes];
  final changed = Uint8List.fromList(file)..[line.length + 3] ^= 1;
  return {
    'provider': provider,
    'binding': binding,
    'bundle': base64.encode(file),
    'changed': base64.encode(changed),
    'fake': fake,
    'now': '2026-12-24T10:00:00Z',
    'afterExpiry': '2027-01-23T09:00:00Z',
    'subject': 'fn-web-api',
    'values': values,
  };
}

/// An aws-sts proof as tom_core's TomAwsIdentityProof writes it (its
/// headers signed by its TomAwsV4Signer), for fixed demo credentials, time
/// and nonce: a library's SigV4 must write the same. (create() takes a
/// fresh random nonce, so the vector signs the same request with a fixed
/// one.)
Map<String, Object?> _awsProof(String binding) {
  const credentials = TomAwsCredentials(
    accessKeyId: 'AKIADEMOFUNCTION0001',
    secretAccessKey: 'demo-secret-access-key-of-the-function',
    sessionToken: 'demo-session-token',
  );
  const now = '2026-12-24T10:00:00Z';
  const region = 'eu-central-1';
  final nonce = base64Url
      .encode(derive('aws proof nonce', 16))
      .replaceAll('=', '');
  final url = TomAwsIdentityProof.endpointOf(region);
  final headers =
      TomAwsV4Signer(
        credentials: credentials,
        region: region,
        service: 'sts',
      ).signedHeaders(
        method: 'POST',
        uri: url,
        headers: {
          'content-type': TomAwsIdentityProof.contentType,
          TomAwsIdentityProof.serverIdHeader: binding,
          TomAwsIdentityProof.nonceHeader: nonce,
        },
        payloadHash: TomAwsV4Signer.hashPayload(
          utf8.encode(TomAwsIdentityProof.body),
        ),
        now: DateTime.parse(now),
      );
  return {
    'accessKeyId': credentials.accessKeyId,
    'secretAccessKey': credentials.secretAccessKey,
    'sessionToken': credentials.sessionToken,
    'serverId': binding,
    'nonce': nonce,
    'region': region,
    'now': now,
    'url': url.toString(),
    'headers': headers,
    'body': TomAwsIdentityProof.body,
  };
}
