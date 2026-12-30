// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-B, the function's client of the network gateway (protocol.md
/// 6.30) against a fake gateway on loopback: HTTPS with a throwaway
/// self-signed demo certificate (`test/fixtures/gateway_demo_*.pem`), a real
/// composite identity key and a real approver signature on the member
/// statement. A session is opened with the function's proof and taken; a
/// value is read and kept with its version, read again only on refresh; a
/// `getMany` answers values and errors in place; a statement no trusted
/// approver signed, a session signed for another certificate and a removed
/// member are refused by the client; a session the gateway forgot is
/// opened again. Demo keys only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_core_kernel/tom_core_kernel.dart'
    show TomServerIdentitySigningKey;
import 'package:tom_core_pqc/tom_core_pqc.dart'
    show TomPqcServerIdentity, TomPqcServerIdentityCrypto;
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_client/admin.dart'
    show tomSecretsIdentityFingerprint;
import 'package:tom_secrets_provider/gateway.dart';

/// A fake gateway: it takes any proof of kind `kubernetes`, answers sessions
/// as [mode] says, and serves `team/Api/Token` and `team/Db/Main#UserName`.
final class _FakeGateway {
  _FakeGateway._(
    this.server,
    this.identity,
    this.statementBy,
    this.tls,
    this._context,
  );

  static Future<_FakeGateway> start({
    required TomServerIdentitySigningKey identity,
    required TomSecretsApproverKey statementBy,
  }) async {
    final cert = File('test/fixtures/gateway_demo_cert.pem').readAsStringSync();
    final key = File('test/fixtures/gateway_demo_key.pem').readAsStringSync();
    final context = SecurityContext()
      ..useCertificateChainBytes(utf8.encode(cert))
      ..usePrivateKeyBytes(utf8.encode(key));
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    final der = base64.decode(
      RegExp(
        r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----',
      ).firstMatch(cert)!.group(1)!.replaceAll(RegExp(r'\s'), ''),
    );
    final gateway = _FakeGateway._(
      server,
      identity,
      statementBy,
      crypto.sha256.convert(der).toString(),
      context,
    );
    server.listen(gateway._handle);
    return gateway;
  }

  HttpServer server;
  final SecurityContext _context;
  final TomServerIdentitySigningKey identity;
  final TomSecretsApproverKey statementBy;
  final String tls;
  String memberState = 'active';
  bool signOtherTls = false;
  final Set<String> tokens = {};
  int sessions = 0;
  int clientCalls = 0;
  final List<Map<String, Object?>> proofs = [];

  Uri get url => Uri.parse('https://127.0.0.1:${server.port}');

  /// A restart: nothing listens on its port for [down], its sessions are
  /// forgotten, then it listens again on the same port.
  Future<void> restart(Duration down) async {
    final port = server.port;
    await server.close(force: true);
    tokens.clear();
    await Future<void>.delayed(down);
    server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      port,
      _context,
    );
    server.listen(_handle);
  }

  Future<void> _handle(HttpRequest request) async {
    final body =
        jsonDecode(await utf8.decodeStream(request)) as Map<String, Object?>;
    Object answer;
    if (request.uri.path == '/v1/session') {
      sessions++;
      proofs.add((body['proof']! as Map).cast());
      final nonce = base64.decode(body['nonce']! as String);
      final token = 'token-$sessions';
      tokens.add(token);
      const subject = 'k8s:demo/fn/web-api';
      final signedTls = signOtherTls
          ? crypto.sha256.convert([1, 2, 3]).toString()
          : tls;
      answer = {
        'op': 'gateway.session',
        'token': token,
        'expires': DateTime.now()
            .toUtc()
            .add(const Duration(minutes: 15))
            .toIso8601String(),
        'subject': subject,
        'identity': base64.encode(identity.publicKey),
        'group': await tomSecretsSignWorkload(
          statementBy,
          TomSecretsWorkloadLabels.groupMembers,
          {
            'group': 'web-api',
            'version': 2,
            'members': [
              {
                'device': 'gw-1',
                'identity': tomSecretsIdentityFingerprint(identity.publicKey),
                'state': memberState,
              },
            ],
            'approvers': [statementBy.keyId],
            'written': '2026-12-24T10:00:00Z',
            'writer': 'mbp',
          },
        ),
        'tls': signedTls,
        'signature': base64.encode(
          await identity.sign(
            tomSecretsGatewaySessionBytes(
              nonce: nonce,
              subject: subject,
              token: token,
              tls: signedTls,
            ),
            Uint8List.fromList(utf8.encode(tomSecretsGatewayContext)),
          ),
        ),
      };
    } else {
      clientCalls++;
      final auth = request.headers.value('authorization');
      if (auth == null || !tokens.contains(auth.substring(4))) {
        answer = {
          'op': 'error',
          'kind': 'denied',
          'message': 'no session',
          'details': {'reason': 'session'},
        };
        request.response.statusCode = 401;
      } else if (body['op'] == 'get') {
        answer = _value(body['ref']! as String, body['field'] as String?);
      } else {
        answer = {
          'op': 'values',
          'id': 1,
          'results': [
            for (final r in body['refs']! as List)
              _value((r as Map)['ref']! as String, r['field'] as String?),
          ],
        };
      }
    }
    request.response
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(answer));
    await request.response.close();
  }

  static Map<String, Object?> _value(String ref, String? field) =>
      switch ((ref, field)) {
        ('team/Api/Token', null) => {
          'op': 'value',
          'id': 1,
          'value': 'demo-api-token',
          'encoding': 'utf8',
          'version': {'modified': '2026-12-24T10:00:00Z', 'revision': 'r1'},
        },
        ('team/Db/Main', 'UserName') => {
          'op': 'value',
          'id': 1,
          'value': 'demo-user',
          'encoding': 'utf8',
          'version': {'modified': '2026-12-20T08:00:00Z', 'revision': 'r2'},
        },
        _ => {
          'op': 'error',
          'kind': 'denied',
          'message': 'no grant',
          'details': {'reason': 'approval_needed'},
        },
      };

  Future<void> close() => server.close(force: true);
}

void main() {
  late TomServerIdentitySigningKey identity;
  late TomSecretsApproverKey approver;
  late TomSecretsApproverKey stranger;

  setUpAll(() async {
    identity = await const TomPqcServerIdentity().generate();
    approver = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 1),
      List.filled(32, 2),
    );
    stranger = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 3),
      List.filled(32, 4),
    );
  });

  Future<(TomSecretsGatewayClient, _FakeGateway)> start({
    TomSecretsApproverKey? signedBy,
  }) async {
    final gateway = await _FakeGateway.start(
      identity: identity,
      statementBy: signedBy ?? approver,
    );
    addTearDown(gateway.close);
    final client = TomSecretsGatewayClient(
      url: gateway.url,
      group: 'web-api',
      approvers: [approver.publicKey],
      proof: (binding) async => {'kind': 'kubernetes', 'jwt': 'demo.$binding'},
    );
    addTearDown(client.close);
    return (client, gateway);
  }

  test('a session with the function\'s proof; a value kept with its '
      'version, read again only on refresh', () async {
    final (client, gateway) = await start();
    final v = await client.get('team/Api/Token');
    expect(v.text, 'demo-api-token');
    expect(v.version, '2026-12-24T10:00:00Z r1');
    expect('$v', isNot(contains('demo-api-token')));
    expect(client.subject, 'k8s:demo/fn/web-api');
    // The proof carries the session's binding.
    expect(
      (gateway.proofs.single['jwt']! as String).substring(5),
      hasLength(64),
    );
    expect((await client.get('team/Api/Token')).text, 'demo-api-token');
    expect(gateway.clientCalls, 1, reason: 'kept');
    await client.get('team/Api/Token', refresh: true);
    expect(gateway.clientCalls, 2);
    expect(gateway.sessions, 1);
  });

  test('getMany: values and errors in place', () async {
    final (client, _) = await start();
    final results = await client.getMany([
      ('team/Db/Main', 'UserName'),
      ('team/Other', null),
    ]);
    expect((results[0] as TomSecretsGatewayValue).text, 'demo-user');
    final error = results[1] as TomSecretsGatewayException;
    expect(error.kind, 'denied');
    expect(error.reason, 'approval_needed');
  });

  test('a single refused value throws with its kind and reason', () async {
    final (client, _) = await start();
    await expectLater(
      client.get('team/Other'),
      throwsA(
        isA<TomSecretsGatewayException>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.reason, 'reason', 'approval_needed'),
      ),
    );
  });

  for (final (why, reason, setUp)
      in <(String, String, Future<void> Function(_FakeGateway))>[
        ('a statement no trusted approver signed', 'group', (_) async {}),
        (
          'a session signed for another certificate',
          'tls',
          (g) async {
            g.signOtherTls = true;
          },
        ),
        (
          'a removed member',
          'member',
          (g) async {
            g.memberState = 'removed';
          },
        ),
      ]) {
    test('refused by the client: $why', () async {
      final (client, gateway) = await start(
        signedBy: reason == 'group' ? stranger : null,
      );
      await setUp(gateway);
      await expectLater(
        client.get('team/Api/Token'),
        throwsA(
          isA<TomSecretsGatewayException>()
              .having((e) => e.kind, 'kind', 'session')
              .having((e) => e.reason, 'reason', reason),
        ),
      );
      expect(gateway.clientCalls, 0, reason: 'no request after a refusal');
    });
  }

  test('a session the gateway forgot is opened again', () async {
    final (client, gateway) = await start();
    await client.get('team/Api/Token');
    gateway.tokens.clear();
    final v = await client.get('team/Api/Token', refresh: true);
    expect(v.text, 'demo-api-token');
    expect(gateway.sessions, 2);
  });

  test('a restarted gateway: its refused port tried again within the retry '
      'window, the values read kept, the session opened again', () async {
    final (client, gateway) = await start();
    expect(client.retryWindow, const Duration(seconds: 10));
    await client.get('team/Api/Token');
    final restarted = gateway.restart(const Duration(milliseconds: 800));
    // Kept: no request while it is down.
    expect((await client.get('team/Api/Token')).text, 'demo-api-token');
    final v = await client.get('team/Api/Token', refresh: true);
    await restarted;
    expect(v.text, 'demo-api-token');
    expect(gateway.sessions, 2);
  });

  test('the azure proof under AKS workload identity is the pod\'s own '
      'identity\'s token', () async {
    final dir = await Directory.systemTemp.createTemp('tsm_gateway_wi_');
    addTearDown(() => dir.delete(recursive: true));
    final file = File('${dir.path}/azure-identity-token')
      ..writeAsStringSync('projected-service-account-token');
    final requests = <Map<String, String>>[];
    final proof = TomSecretsGatewayProofs.fromEnvironment(
      kind: 'azure',
      environment: {
        'AZURE_FEDERATED_TOKEN_FILE': file.path,
        'AZURE_CLIENT_ID': 'pod-identity-client-id',
        'AZURE_TENANT_ID': 'demo-tenant',
        'AZURE_AUTHORITY_HOST': 'https://login.example.test/',
        // The node pool's managed identity is there too; not asked.
        'IDENTITY_ENDPOINT': 'http://169.254.169.254/metadata/identity',
      },
      httpClient: MockClient((r) async {
        expect(
          r.url.toString(),
          'https://login.example.test/demo-tenant/oauth2/v2.0/token',
        );
        requests.add(Uri.splitQueryString(r.body));
        return http.Response(
          jsonEncode({'access_token': 'pod-token', 'expires_in': 3600}),
          200,
        );
      }),
    );
    final made = await proof('demo-binding');
    expect(made, {'kind': 'azure', 'jwt': 'pod-token'});
    expect(requests.single['client_id'], 'pod-identity-client-id');
    expect(
      requests.single['client_assertion'],
      'projected-service-account-token',
    );
    expect(requests.single['scope'], 'api://tsm-enroll/.default');
  });

  test('from the environment: the approvers as keys or as the bundle\'s '
      'entries', () {
    final keys = approver.publicKey.toJson();
    for (final json in [
      [keys],
      [
        {'device': 'mbp', 'approverKey': keys},
      ],
    ]) {
      final client = TomSecretsGatewayClient.fromEnvironment(
        environment: {
          'TSM_GATEWAY': 'https://gateway.internal:8443',
          'TSM_GATEWAY_GROUP': 'web-api',
          'TSM_GROUP_APPROVERS': jsonEncode(json),
          'TSM_GATEWAY_PROOF': 'kubernetes',
        },
      );
      expect(client.approvers.single.keyId, approver.keyId);
      expect(client.group, 'web-api');
    }
    expect(
      () => TomSecretsGatewayClient.fromEnvironment(
        environment: {'TSM_GATEWAY': 'http://gateway.internal'},
      ),
      throwsA(isA<TomSecretsGatewayException>()),
    );
  });

  // The function libraries' vectors (serverless.json, tool/vectors_dart):
  // every session there is accepted or refused by the check here with the
  // outcome the vector names, as the Go, TypeScript, Python and Java
  // libraries must.
  final serverless =
      jsonDecode(
            File(
              '../../../protocol/vectors/serverless.json',
            ).readAsStringSync(),
          )
          as Map<String, Object?>;
  final gatewayVectors = serverless['gateway']! as Map<String, Object?>;
  for (final c
      in (gatewayVectors['sessions']! as List).cast<Map<String, Object?>>()) {
    test('the serverless vector "${c['name']}": ${c['outcome']}', () async {
      final approverKey = TomSecretsApproverPublicKey.fromJson(
        (serverless['approver']! as Map).cast<String, Object?>(),
      );
      Future<TomSecretsGatewaySession> check() => tomSecretsCheckGatewaySession(
        (c['answer']! as Map).cast<String, Object?>(),
        nonce: base64.decode(gatewayVectors['nonce']! as String),
        group: gatewayVectors['group']! as String,
        approvers: [approverKey],
        tls: gatewayVectors['tls']! as String,
        fingerprint: tomSecretsIdentityFingerprint,
        verifyIdentity: (key, message, signature, context) =>
            const TomPqcServerIdentityCrypto().verify(
              publicKey: key,
              message: message,
              signature: signature,
              context: context,
            ),
        now: DateTime.parse(gatewayVectors['now']! as String),
      );
      if (c['outcome'] == 'ok') {
        expect((await check()).member, 'web-api-gw1');
      } else {
        await expectLater(
          check(),
          throwsA(
            isA<TomSecretsGatewaySessionException>().having(
              (e) => e.reason,
              'reason',
              c['outcome'],
            ),
          ),
        );
      }
    });
  }
}
