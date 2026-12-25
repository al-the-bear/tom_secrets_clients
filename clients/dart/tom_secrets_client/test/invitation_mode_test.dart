// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service's invitation mode lines (`tsm invite`, protocol.md 6.19):
/// the handover reads back, another mode's handover is none; the lines of a
/// redemption with a wrong code first, against a stand-in service (a Dart
/// script answering the lines); the server pin file beside the services'.
/// Demo data only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

const _link =
    'tsm-invite:https://tsm.example.org/dwmqhhq3itna7ck4?k='
    '620e19d76c9463fa3d369d6574f6ff483fd202eb6ee5f73fe5796c1cfedf038c'
    '#lTtj7kzkiAT6HYA4pY-_fg';

/// A stand-in for the service's invitation mode.
const _standIn = r'''
import 'dart:convert';
import 'dart:io';

void main() async {
  final lines = stdin.transform(utf8.decoder).transform(const LineSplitter());
  var n = 0;
  await for (final line in lines) {
    final m = jsonDecode(line) as Map;
    n++;
    if (n == 1) {
      stdout.writeln(jsonEncode({'status': 'server', 'fingerprint': 'f' * 64,
          'words': 'flute-hazel-apron-lentil-walrus-planet-curtain-lemon',
          'identity': base64.encode([1, 2, 3])}));
    } else if (m['code'] == '1111-1111') {
      stdout.writeln(jsonEncode({'status': 'error', 'code': 'wrong_code',
          'message': 'the link or the code is wrong', 'left': 4}));
    } else if (m['code'] != null) {
      stdout.writeln(jsonEncode({'status': 'enrolled', 'client': 'acme',
          'clientName': 'Acme', 'realm': 'main', 'storage': 'local'}));
    } else if (m['password'] != null) {
      stdout.writeln(jsonEncode({'status': 'created',
          'locator': 'tsm:https://tsm.example.org/acme/main/primary.kdbx',
          'record': '/demo/invited-realms.json'}));
      exit(0);
    }
  }
}
''';

void main() {
  test('the handover reads back; another mode\'s is none', () {
    const h = TomSecretsInvitationHandover(
      dataDirectory: '/demo/data',
      link: _link,
      device: 'mbp',
      platform: 'macos',
      address: 'http://127.0.0.1:9000',
      create: {'storage': 'local', 'realm': 'main'},
    );
    final line = h.toLine();
    final back = TomSecretsInvitationHandover.fromJson(jsonDecode(line))!;
    expect(back.toLine(), line);
    expect(back.create, {'storage': 'local', 'realm': 'main'});
    expect(
      TomSecretsInvitationHandover.fromJson({'mode': 'pair', 'code': 'x'}),
      isNull,
    );
    expect(TomSecretsPairingHandover.fromJson(jsonDecode(line)), isNull);
    const offline = TomSecretsInvitationHandover(
      dataDirectory: '/demo/data',
      link: '',
      device: 'mbp',
      platform: 'macos',
      offline: '/demo/dwmqhhq3itna7ck4.tsm-invite',
      outDirectory: '/demo/out',
    );
    final again = TomSecretsInvitationHandover.fromJson(
      jsonDecode(offline.toLine()),
    )!;
    expect(again.offline, '/demo/dwmqhhq3itna7ck4.tsm-invite');
    expect(again.outDirectory, '/demo/out');
    const answer = TomSecretsInvitationHandover(
      dataDirectory: '/demo/data',
      link: '',
      device: 'mbp',
      platform: 'macos',
      answer: '/demo/dwmqhhq3itna7ck4.tsm-admitted',
    );
    expect(
      TomSecretsInvitationHandover.fromJson(
        jsonDecode(answer.toLine()),
      )!.answer,
      '/demo/dwmqhhq3itna7ck4.tsm-admitted',
    );
  });

  test('a redemption\'s lines: the server, a wrong code, the admission, the '
      'realm written', () async {
    final dir = await Directory.systemTemp.createTemp('tsm_invite_mode');
    final script = File('${dir.path}/stand_in.dart')
      ..writeAsStringSync(_standIn);
    final invitation = await TomSecretsServiceInvitation.start(
      executable: Platform.resolvedExecutable,
      arguments: ['run', script.path],
      handover: const TomSecretsInvitationHandover(
        dataDirectory: '/demo/data',
        link: _link,
        device: 'mbp',
        platform: 'macos',
      ),
    );
    try {
      final server = await invitation.server();
      expect(server.words.split('-'), hasLength(8));
      await expectLater(
        invitation.redeem('1111-1111'),
        throwsA(
          isA<TomSecretsInvitationModeException>()
              .having((e) => e.code, 'code', tomSecretsInvitationWrongCode)
              .having((e) => e.left, 'left', 4),
        ),
      );
      final enrolled = await invitation.redeem('4711-0815');
      expect(enrolled.client, 'acme');
      expect(enrolled.realm, 'main');
      expect(
        await invitation.create('demo master password'),
        'tsm:https://tsm.example.org/acme/main/primary.kdbx',
      );
    } finally {
      await invitation.close();
      await dir.delete(recursive: true);
    }
  });

  test('the server pin file is beside the services\'', () {
    expect(
      tomSecretsServerPinFile(
        environment: {'TSM_CONFIG_DIR': '/demo/cfg'},
        operatingSystem: 'linux',
      ),
      '/demo/cfg/servers',
    );
    expect(
      tomSecretsServerPinFile(
        environment: {'HOME': '/home/demo'},
        operatingSystem: 'linux',
      ),
      '/home/demo/.config/tsm/servers',
    );
    expect(
      tomSecretsServerPinFile(
        environment: {'APPDATA': r'C:\Users\demo\AppData\Roaming'},
        operatingSystem: 'windows',
      ),
      r'C:\Users\demo\AppData\Roaming\tsm\servers',
    );
    expect(TomSecretsPinSource.invitation.wireName, 'invitation');
  });
}
