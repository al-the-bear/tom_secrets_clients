// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Derived credentials (protocol.md 5.2) through tsm, against fake STS and
/// GitHub endpoints: `tsm aws-credentials` of an AWS source prints the
/// temporary keys the service derived, never the long-lived ones, and
/// fails closed when STS cannot be reached; `git-credential-tsm get` of a
/// login whose password is derived from a GitHub App source answers the
/// installation token with the user name `x-access-token`. Demo data and
/// the published RFC 7515 demo key only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

import 'support/demo.dart';

/// The RSA key of RFC 7515 Appendix A.2 (published), PKCS#1.
const _appPem = '''
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd/wWJcyQoTbji9k0
l8W26mPddxHmfHQp+Vaw+4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL+yRT+SFd2lZS+pC
gNMsD1W/YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb/7OMg0LOL+bSf63kpaSHSX
ndS5z5rexMdbBYUsLA9e+KXBdQOS+UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uD
Zlxvb3qCo5ZwKh9kG4LT6/I5IhlJH7aGhyxXFvUK+DWNmoudF8NAco9/h9iaGNj8
q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQIDAQABAoIBABKucaRpzQorw35S
bEUAVx8dYXUdZOlJcHtiWQ+dC6V8ljxAHj/PLyzTveyI5QO/xkObCyjIL303l2cf
UhPu2MFaJdjVzqACXuOrLot/eSFvxjvqVidTtAZExqFRJ9mylUVAoLvhowVWmC1O
n95fZCXxTUtxNEG1Xcc7m0rtzJKs45J+N/V9DP1edYH6USyPSWGp6wuA+KgHRnKK
Vf9GRx80JQY7nVNkL17eHoTWEwga+lwi0FEoW9Y7lDtWXYmKBWhUE+U8PGxlJf8f
40493HDw1WRQ/aSLoS4QTp3rn7gYgeHEvfJdkkf0UMhlknlo53M09EFPdadQ4TlU
bjqKc50CgYEA4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH/5IB3jw3bcxGn6QLvnE
tfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw/Py5PJdTJNPY8cQn7ouZ2KKDcmnPG
BY5t7yLc1QlQ5xHdwW1VhvKn+nXqhJTBgIPgtldC+KDV5z+y2XDwGUcCgYEAuQPE
fgmVtjL0Uyyx88GZFF1fOunH3+7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYs
p1ZSe7zFYHj7C6ul7TjeLQeZD/YwD66t62wDmpe/HlB+TnBA+njbglfIsRLtXlnD
zQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdcCgYAHAp9XcCSrn8wVkMVkKdb7
DOX4IKjzdahm+ctDAJN4O/y7OW5FKebvUjdAIt2GuoTZ71iTG+7F0F+lP88jtjP4
U4qe7VHoewl4MKOfXZKTe+YCS1XbNvfgwJ3Ltyl1OH9hWvu2yza7q+d5PCsDzqtm
27kxuvULVeya+TEdAB1ijQKBgQCH/3r6YrVH/uCWGy6bzV1nGNOdjKc9tmkfOJmN
54dxdixdpozCQ6U4OxZrsj3FcOhHBsqAHvX2uuYjagqvo3cOj1TRqNocX40omfCC
Mx3bD1yPPf/6TI2XECva/ggqEY2mYzmIiA5LVVmc5nrybr+lssFKneeyxN2Wq93S
0iJMdQKBgCGHewxzoa1r8ZMD0LETNrToK423K377UCYqXfg5XMclbrjPbEC3YI1Z
NqMtuhdBJqUnBi6tjKMF+34Xf0CUN8ncuXGO2CAYvO8PdyCixHX52ybaDjy1FtCE
6yUXjoKNXKvUm7MWGsAYH6f4IegOetN5NvmUMFStCSkh7ixZLkN1
-----END RSA PRIVATE KEY-----
''';

void main() {
  late Demo demo;
  var down = false;
  final expires = DateTime.now().toUtc().add(const Duration(hours: 1));
  final client = MockClient((r) async {
    if (down) throw const SocketException('down');
    if (r.url.host == 'sts.test') {
      return http.Response('''
<AssumeRoleResponse><AssumeRoleResult><Credentials>
<AccessKeyId>ASIADEMODERIVED</AccessKeyId>
<SecretAccessKey>demo-temp-secret</SecretAccessKey>
<SessionToken>demo-temp-session</SessionToken>
<Expiration>${expires.toIso8601String()}</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>''', 200);
    }
    if (r.url.path.endsWith('/app/installations/7890/access_tokens')) {
      return http.Response(
        jsonEncode({
          'token': 'ghs_demo_derived',
          'expires_at': expires.toIso8601String(),
        }),
        201,
      );
    }
    return http.Response('not found', 404);
  });

  setUp(() async {
    down = false;
    demo = await Demo.create();
    final file = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    KdbxEntry add(String title, Map<String, String> fields) {
      final group = file.body.rootGroup.groups.firstWhere(
        (g) => g.name.get() == 'Cloud',
      );
      final entry = KdbxEntry.create(file, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue(title));
      for (final MapEntry(:key, :value) in fields.entries) {
        entry.setString(
          KdbxKey(key),
          key == 'Password'
              ? ProtectedValue.fromString(value)
              : PlainValue(value),
        );
      }
      group.addEntry(entry);
      return entry;
    }

    add('AWS source', {
      'tsm.type': 'api-token',
      'UserName': 'AKIADEMOLONGLIVED',
      'Password': 'demo-long-lived-secret',
      'tsm.derive.aws.roleArn': 'arn:aws:iam::123456789012:role/demo',
    });
    add('GitHub App', {
      'tsm.derive.github.appId': '123456',
      'tsm.derive.github.installationId': '7890',
    }).createBinary(
      isProtected: true,
      name: TomSecretsDeriveFields.githubPem,
      bytes: Uint8List.fromList(utf8.encode(_appPem)),
    );
    add('GitHub login', {
      'URL': 'https://github.com',
      'UserName': 'demo-github-user',
      'Password': 'unused',
      'tsm.derive.source': 'team/Cloud/GitHub App',
    });
    await File(demo.teamPath).writeAsBytes(await file.save());
  });

  Future<TomSecretsAdminClient> start({bool approvals = false}) async {
    final adminKey = tomSecretsRandomBytes();
    await demo.startInProcess(
      adminKey: adminKey,
      policy: approvals ? null : const AllowAll(),
      helperExecutables: {
        tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!).exe,
      },
      deriveClient: client,
      stsEndpoint: Uri.parse('https://sts.test/'),
    );
    final admin = await TomSecretsAdminClient.connect(demo.runtime, adminKey);
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    return admin;
  }

  test('tsm aws-credentials of an AWS source: the temporary keys STS gave '
      'the service, never the long-lived ones', () async {
    await start();
    final r = await demo.tsm(['aws-credentials', 'team/Cloud/AWS source']);
    expect(r.code, 0, reason: '$r');
    final json = jsonDecode(r.text) as Map<String, Object?>;
    expect(json['Version'], 1);
    expect(json['AccessKeyId'], 'ASIADEMODERIVED');
    expect(json['SecretAccessKey'], 'demo-temp-secret');
    expect(json['SessionToken'], 'demo-temp-session');
    expect(DateTime.parse(json['Expiration']! as String), expires);
    expect(r.text, isNot(contains('LONGLIVED')));
    expect(r.text, isNot(contains('demo-long-lived-secret')));
  });

  test('tsm aws-credentials fails closed when STS cannot be reached: '
      'nothing printed, never the long-lived key', () async {
    down = true;
    await start();
    final r = await demo.tsm(['aws-credentials', 'team/Cloud/AWS source']);
    expect(r.code, TsmExit.of('unavailable'));
    expect(r.text, isEmpty);
    expect(r.err, contains('derive'));
  });

  test('git-credential-tsm: a login derived from a GitHub App answers the '
      'installation token as x-access-token', () async {
    final admin = await start(approvals: true);
    await admin.request('subscribe');
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final answer = demo.gitCredential(
      ['get'],
      ['protocol=https', 'host=github.com', ''],
    );
    final event = await needed;
    final pick = (event['pick']! as List).cast<Map>().single;
    expect(pick['title'], 'GitHub login');
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
      'pick': pick['entryId'],
    });
    final r = await answer;
    expect(r.code, 0);
    expect(r.text, 'username=x-access-token\npassword=ghs_demo_derived\n');
  });
}
