// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The in-app service's admin channel (protocol.md 6.7): the admin client
/// over a byte channel proves the service holds the identity key its status
/// line named and both sides the handover's admin key; another key sends
/// nothing more, a service without the admin key is an impostor. The start
/// runs a stand-in service as a child process: the status line first, then
/// the protocol over its standard input and output; it ends when the app
/// closes its input. Demo keys only.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'support/fake_identity.dart';

/// A stand-in service on the other end of an in-memory channel.
final class _Peer {
  _Peer({required this.key, required this.adminKey, FakeIdentityKey? presented})
    : presented = presented ?? key {
    _fromApp.stream.listen(_take);
    _toApp.add(
      tomSecretsJsonFrame({
        'op': 'challenge',
        'serviceNonce': base64.encode(_nonce),
        'serviceStart': _start,
        'protocol': 1,
        'features': const [tomSecretsIdentityFeature],
      }),
    );
  }

  final FakeIdentityKey key;
  final FakeIdentityKey presented;
  final List<int> adminKey;
  static const _start = 1700000000000;
  final Uint8List _nonce = Uint8List(32);
  final StreamController<List<int>> _toApp = StreamController();
  final StreamController<List<int>> _fromApp = StreamController();
  final TomSecretsFrameReader _reader = TomSecretsFrameReader(
    maxPayload: tomSecretsMaxRequestPayload,
  );
  final List<String> received = [];

  TomSecretsByteChannel get channel =>
      TomSecretsStreamByteChannel(_toApp.stream, IOSink(_fromApp.sink));

  void _take(List<int> bytes) {
    for (final frame in _reader.add(bytes)) {
      final m = tomSecretsDecodePayload(frame.payload);
      received.add('${m['op']}');
      switch (m['op']) {
        case 'identify':
          _toApp.add(
            tomSecretsJsonFrame(
              fakeIdentityAnswer(
                key: presented,
                oneTime: FakeOneTimeKey(),
                identify: m,
                serviceNonce: _nonce,
                serviceStart: _start,
              ),
            ),
          );
        case 'auth':
          _toApp.add(
            tomSecretsJsonFrame({
              'op': 'authed',
              'mac2': base64.encode(
                tomSecretsChallengeMac(
                  adminKey,
                  tomSecretsServiceLabel,
                  _nonce,
                  base64.decode(m['adminNonce']! as String),
                  _start,
                ),
              ),
            }),
          );
        case 'status':
          _toApp.add(
            tomSecretsJsonFrame({
              'op': 'statusReport',
              'id': m['id'],
              'locked': true,
            }),
          );
      }
    }
  }
}

void main() {
  final adminKey = Uint8List.fromList(List.filled(32, 9));

  test('over a byte channel: the identity of the status line and the admin '
      'key proved, then requests answered', () async {
    final peer = _Peer(key: FakeIdentityKey(), adminKey: adminKey);
    final admin = await TomSecretsAdminClient.overChannel(
      peer.channel,
      adminKey,
      identity: peer.key.publicKey,
      crypto: const FakeIdentityCrypto(),
    );
    expect((await admin.request('status'))['locked'], isTrue);
    expect(peer.received, ['identify', 'auth', 'status']);
    await admin.close();
  });

  test('another identity than the status line named: service_key_changed, '
      'and no auth is sent', () async {
    final peer = _Peer(
      key: FakeIdentityKey(),
      presented: FakeIdentityKey(),
      adminKey: adminKey,
    );
    await expectLater(
      TomSecretsAdminClient.overChannel(
        peer.channel,
        adminKey,
        identity: peer.key.publicKey,
        crypto: const FakeIdentityCrypto(),
      ),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          tomSecretsServiceKeyChanged,
        ),
      ),
    );
    await pumpEventQueue();
    expect(peer.received, ['identify']);
  });

  test('a service that does not hold the admin key is an impostor', () async {
    final peer = _Peer(
      key: FakeIdentityKey(),
      adminKey: Uint8List.fromList(List.filled(32, 1)),
    );
    await expectLater(
      TomSecretsAdminClient.overChannel(
        peer.channel,
        adminKey,
        identity: peer.key.publicKey,
        crypto: const FakeIdentityCrypto(),
      ),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'service_impostor',
        ),
      ),
    );
  });

  group('the start of a child process', () {
    Future<TomSecretsInAppStart> start([String mode = 'ok']) =>
        tomSecretsStartInAppService(
          executable: Platform.resolvedExecutable,
          arguments: ['test/support/fake_in_app_service.dart', mode],
          bootstrap: '/demo/bootstrap.yaml',
          crypto: const FakeIdentityCrypto(),
        );

    test('the handover names inApp, the status line names the identity, '
        'the protocol follows on the same pipes; closing ends it', () async {
      final started = await start();
      expect(started, isA<TomSecretsInAppStarted>());
      final service = (started as TomSecretsInAppStarted).service;
      expect(service.identity, hasLength(tomSecretsIdentityKeyLength));
      expect((await service.admin.request('status'))['inApp'], isTrue);
      await service.stop();
      expect(await service.exitCode, 0);
    });

    test('an error status line is a failed start with its code', () async {
      final started = await start('fail');
      expect(
        started,
        isA<TomSecretsInAppFailed>().having(
          (f) => f.code,
          'code',
          'device_key',
        ),
      );
    });

    test('a service presenting another key than its status line named is '
        'refused', () async {
      final started = await start('impostor');
      expect(
        started,
        isA<TomSecretsInAppFailed>().having(
          (f) => f.code,
          'code',
          tomSecretsServiceKeyChanged,
        ),
      );
    });
  });
}
