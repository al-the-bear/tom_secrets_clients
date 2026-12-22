// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Enrollment's client side (protocol.md 6.27): the enrollment
/// mode's handover, the service started without an enrollment token in
/// its environment, and the image check finding what must never be in an
/// image. Demo values only.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

const _token =
    'tsmenroll1.web-api.y77tjflv753tzhze.'
    '0iZfiiDtbH8RfWxVojChKxJU9fbyMKoRgS6t55l6lvo';

void main() {
  test('the handover reads back as written', () {
    const handover = TomSecretsEnrollHandover(
      dataDirectory: '/srv/tsm',
      bundle: {'format': 'tsm-enrollment-bundle', 'group': 'web-api'},
      device: 'web-api-1',
      platform: 'linux',
      send: true,
    );
    final back = TomSecretsEnrollHandover.fromJson(
      Map<String, Object?>.from(const {
        'mode': 'enroll',
        'dataDirectory': '/srv/tsm',
        'bundle': {'format': 'tsm-enrollment-bundle', 'group': 'web-api'},
        'device': 'web-api-1',
        'platform': 'linux',
        'send': true,
      }),
    )!;
    expect(back.toLine(), handover.toLine());
    expect(handover.toLine(), isNot(contains('tsmenroll1')));
    expect(TomSecretsEnrollHandover.fromJson({'mode': 'invite'}), isNull);
  });

  test('the service is started without the token or its file', () {
    final env = tomSecretsServiceEnvironment({
      'TSM_ENROLL_TOKEN': _token,
      'TSM_ENROLL_TOKEN_FILE': '/run/secrets/token',
      'TSM_DEMO_KEEP': 'kept',
    });
    expect(env, isNot(contains('TSM_ENROLL_TOKEN')));
    expect(env, isNot(contains('TSM_ENROLL_TOKEN_FILE')));
    expect(env['TSM_DEMO_KEEP'], 'kept');
    expect(env['PATH'], Platform.environment['PATH']);
  });

  group('the image check', () {
    late Directory root;
    setUp(() => root = Directory.systemTemp.createTempSync('tsm_image'));
    tearDown(() => root.deleteSync(recursive: true));

    void write(String path, String text) => File('${root.path}/$path')
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(text);

    test('a clean folder: nothing, also beside a program that names the '
        'prefixes', () async {
      write('app/bin/server', 'tsmenroll1. AGE-SECRET-KEY- github_pat_');
      write('etc/tsm/bootstrap.yaml', '# no primary, no key file here\n');
      write('app/config/relay.yaml', 'store:\n  enabled: true\n');
      expect(await tomSecretsCheckImageFolder(root.path), isEmpty);
    });

    test('planted keys, key files and tokens are found', () async {
      write('home/app/.local/share/tsm/device-settings.kdbx', 'x');
      write('home/app/.local/share/tsm/service-identity.json', '{}');
      write('home/app/.local/share/tsm/bootstrap.yaml', 'host_keys: x\n');
      write('srv/ctl/hosts/groups/web-api.tsmx', 'x');
      write('srv/env', 'TSM_ENROLL_TOKEN=$_token\n');
      write(
        'srv/bundle.json',
        '{"format": "tsm-enrollment-bundle", "group": "web-api"}',
      );
      write('data/store/keys/owner-key.json', '{}');
      final found = await tomSecretsCheckImageFolder(
        root.path,
        display: 'img:',
      );
      expect(
        {for (final f in found) f.path},
        {
          'img:/data/store/keys/owner-key.json',
          'img:/home/app/.local/share/tsm/bootstrap.yaml',
          'img:/home/app/.local/share/tsm/device-settings.kdbx',
          'img:/home/app/.local/share/tsm/service-identity.json',
          'img:/srv/bundle.json',
          'img:/srv/ctl/hosts/groups/web-api.tsmx',
          'img:/srv/env',
        },
      );
      expect(
        found.firstWhere((f) => f.path.endsWith('/srv/env')).kind,
        'an enrollment token',
      );
      for (final f in found) {
        expect(f.fix, isNotEmpty);
      }
    });
  });
}
