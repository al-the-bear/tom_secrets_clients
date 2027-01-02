// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The client against a scripted fake service over a real socket.
///
/// The runtime directory is `ztmp/test/client` under the package, named
/// relative to it (`TSM_RUNTIME_DIR=ztmp/test/client`): a Unix socket path
/// may not be longer than about 100 bytes, and the package's absolute path
/// is longer.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'support/fake_service.dart';

const _runtime = 'ztmp/test/client';
final Directory _root = Directory(_runtime);
const _env = {'TSM_RUNTIME_DIR': _runtime};

Matcher _fails(TomSecretsErrorKind kind, {String? reason}) => throwsA(
  isA<TomSecretsClientException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.reason, 'reason', reason ?? anything),
);

void main() {
  setUpAll(() {
    if (_root.existsSync()) _root.deleteSync(recursive: true);
    _root.createSync(recursive: true);
    closeToOthers(_root.path, directory: true);
  });

  tearDownAll(() => _root.deleteSync(recursive: true));

  late FakeService service;
  late TomSecretsClient client;

  /// The fake service answering with [handler]; the client tries a call
  /// again for [retryWindow] (zero by default here: the cases that are
  /// about the retry name theirs).
  Future<void> startWith(
    FakeHandler handler, {
    Duration retryWindow = Duration.zero,
  }) async {
    // Windows has no Unix sockets: there the service is a localhost port.
    service = await FakeService.start(
      _root,
      onRequest: handler,
      windows: Platform.isWindows,
    );
    client = TomSecretsClient(
      clientName: 'deploy.sh',
      environment: _env,
      retryWindow: retryWindow,
    );
  }

  tearDown(() async {
    await client.close();
    await service.stop();
  });

  group('connecting', () {
    test('hello names the client, the library and the features', () async {
      await startWith((_, _) {});
      await client.open();
      expect(service.hellos.single, {
        'op': 'hello',
        'protocol': 1,
        'client': {
          'name': 'deploy.sh',
          'version': tomSecretsClientVersion,
          'language': 'dart',
        },
        // Windows: the text of client.token, re-read at this connect.
        if (Platform.isWindows)
          'token': 'dG9rZW4tb2YtdGhpcy1zZXJ2aWNlLXN0YXJ0LTAwMDA=',
        'features': tomSecretsClientFeatures,
      });
      expect(client.welcome!.host, 'bomber');
      expect(client.welcome!.platform, 'linux');
    });

    test('a client token the caller gives is sent in hello', () async {
      await startWith((_, _) {});
      await client.close();
      client = TomSecretsClient(
        environment: _env,
        clientToken: 'Y2xpZW50LXRva2VuLWRlbW8tMDAwMDAwMDAwMDAwMDA=',
      );
      await client.open();
      expect(
        service.hellos.single['clientToken'],
        'Y2xpZW50LXRva2VuLWRlbW8tMDAwMDAwMDAwMDAwMDA=',
      );
    });

    test('no socket is not_running', () async {
      await startWith((_, _) {});
      await service.stop();
      await expectLater(client.open(), _fails(TomSecretsErrorKind.notRunning));
    });

    test('a service that hangs up before welcome is not_running, never a '
        'socket error', () async {
      await startWith((_, _) {});
      await service.stop();
      final path = '$_runtime/client.sock';
      final server = await ServerSocket.bind(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
      addTearDown(server.close);
      closeToOthers(path);
      server.listen((s) => s.destroy());
      for (var i = 0; i < 20; i++) {
        await expectLater(
          client.open(),
          _fails(TomSecretsErrorKind.notRunning),
        );
      }
    }, testOn: '!windows');

    test('no runtime directory on Windows is not_running', () async {
      await startWith((_, _) {});
      final windows = TomSecretsClient(
        environment: const {},
        operatingSystem: 'windows',
      );
      await expectLater(windows.open(), _fails(TomSecretsErrorKind.notRunning));
    });

    test('an unsupported protocol is unsupported, with the versions', () async {
      await startWith((_, _) {});
      service.onHello = (c, _) => c
        ..send({
          'op': 'error',
          'kind': 'unsupported',
          'message': 'protocol 1 is not spoken',
          'details': {
            'protocols': [2],
          },
        })
        ..close();
      await expectLater(
        client.open(),
        throwsA(
          isA<TomSecretsClientException>()
              .having((e) => e.kind, 'kind', TomSecretsErrorKind.unsupported)
              .having((e) => e.details['protocols'], 'protocols', [2]),
        ),
      );
    });

    test('a welcome of another protocol is unsupported', () async {
      await startWith((_, _) {});
      service.welcome = {...fakeWelcome(), 'protocol': 2};
      await expectLater(client.open(), _fails(TomSecretsErrorKind.unsupported));
    });

    test('after a restart the next call connects again', () async {
      await startWith((c, r) => c.send(fakeValue(r['id']! as int, 'v')));
      expect((await client.get('db.main')).text, 'v');
      service.dropConnections();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect((await client.get('db.main')).text, 'v');
      expect(service.connections, 2);
    });

    test('a request open when the connection drops is not_running', () async {
      await startWith((c, _) => c.close());
      await expectLater(
        client.get('db.main'),
        _fails(TomSecretsErrorKind.notRunning),
      );
    });

    group('the retry window (protocol.md 6.31)', () {
      test('the default is 10 seconds', () {
        expect(
          TomSecretsClient(environment: _env).retryWindow,
          const Duration(seconds: 10),
        );
      });

      test('a connection dropped while the request waits: sent again on a '
          'new connection and answered', () async {
        var calls = 0;
        await startWith((c, r) {
          if (++calls == 1) return c.close();
          c.send(fakeValue(r['id']! as int, 'v'));
        }, retryWindow: const Duration(seconds: 5));
        expect((await client.get('db.main')).text, 'v');
        expect(service.connections, 2);
        expect(service.received.where((m) => m['op'] == 'get'), hasLength(2));
      });

      test('a service down for a while: the call waits it out and is '
          'answered by the new start', () async {
        await startWith(
          (c, r) => c.send(fakeValue(r['id']! as int, 'first')),
          retryWindow: const Duration(seconds: 5),
        );
        await service.stop();
        final answer = client.get('db.main');
        await Future<void>.delayed(const Duration(milliseconds: 800));
        service = await FakeService.start(
          _root,
          onRequest: (c, r) => c.send(fakeValue(r['id']! as int, 'second')),
          windows: Platform.isWindows,
        );
        expect((await answer).text, 'second');
      });

      test(
        'a service down longer than the window: not_running after it',
        () async {
          await startWith(
            (_, _) {},
            retryWindow: const Duration(milliseconds: 600),
          );
          await service.stop();
          final watch = Stopwatch()..start();
          await expectLater(
            client.get('db.main'),
            _fails(TomSecretsErrorKind.notRunning),
          );
          expect(
            watch.elapsed,
            greaterThanOrEqualTo(const Duration(milliseconds: 600)),
          );
          expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
        },
      );

      test('an error the service sent is not tried again', () async {
        await startWith(
          (c, r) => c.send({
            'op': 'error',
            'id': r['id'],
            'kind': 'unavailable',
            'message': 'no copy',
          }),
          retryWindow: const Duration(seconds: 5),
        );
        await expectLater(
          client.get('db.main'),
          _fails(TomSecretsErrorKind.unavailable),
        );
        expect(service.received.where((m) => m['op'] == 'get'), hasLength(1));
      });

      test('a call the program ends by closing its client is not tried '
          'again', () async {
        await startWith((_, _) {}, retryWindow: const Duration(seconds: 30));
        await service.stop();
        final watch = Stopwatch()..start();
        final answer = client.get('db.main');
        await Future<void>.delayed(const Duration(milliseconds: 300));
        await client.close();
        await expectLater(answer, _fails(TomSecretsErrorKind.notRunning));
        expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
      });
    });

    test(
      'Windows: a localhost port, the token re-read at every connect',
      () async {
        final dir = Directory('${_root.absolute.path}/win')..createSync();
        service = await FakeService.start(
          dir,
          windows: true,
          onRequest: (c, r) => c.send(fakeValue(r['id']! as int, 'w')),
        );
        client = TomSecretsClient(
          environment: {'TSM_RUNTIME_DIR': dir.path},
          operatingSystem: 'windows',
          inspector: Platform.isWindows ? null : const WindowsLayoutInspector(),
        );
        expect((await client.get('db.main')).text, 'w');
        expect(
          service.hellos.last['token'],
          'dG9rZW4tb2YtdGhpcy1zZXJ2aWNlLXN0YXJ0LTAwMDA=',
        );
        // A new service start: a new token.
        File(
          '${dir.path}\\client.token',
        ).writeAsStringSync('bmV3LXRva2VuLWFmdGVyLWEtcmVzdGFydC0wMDAwMDA=');
        service.dropConnections();
        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect((await client.get('db.main')).text, 'w');
        expect(
          service.hellos.last['token'],
          'bmV3LXRva2VuLWFmdGVyLWEtcmVzdGFydC0wMDAwMDA=',
        );
      },
    );
  });

  test('a source names github, file or cache; an unknown one is cache', () {
    expect(TomSecretSource.fromWire('github'), TomSecretSource.github);
    expect(TomSecretSource.fromWire('file'), TomSecretSource.file);
    expect(TomSecretSource.fromWire('cache'), TomSecretSource.cache);
    expect(TomSecretSource.fromWire('relay'), TomSecretSource.cache);
    expect(TomSecretSource.fromWire(null), TomSecretSource.cache);
  });

  group('get', () {
    test('a text value, its entry, bindings and version', () async {
      await startWith(
        (c, r) => c.send(
          fakeValue(
            r['id']! as int,
            'demo-password-1',
            extra: {'expires': '2027-01-01T00:00:00Z', 'newMember': true},
          ),
        ),
      );
      final value = await client.get('[env:prod]db.main');
      expect(value.text, 'demo-password-1');
      expect(value.bytes, utf8.encode('demo-password-1'));
      expect(value.encoding, TomSecretEncoding.utf8);
      expect(value.entry.store, 'fleet');
      expect(value.entry.source, TomSecretSource.github);
      expect(value.bound, {'env': 'prod'});
      expect(value.version.revision, 'b1946ac9');
      expect(value.expires, DateTime.utc(2027));
      expect(value.derived, isNull);
      expect(service.received.last, {
        'op': 'get',
        'ref': '[env:prod]db.main',
        'id': 1,
      });
    });

    test('a derived credential names its kind and expiry', () async {
      await startWith(
        (c, r) => c.send(
          fakeValue(
            r['id']! as int,
            'ghs_demo',
            extra: {'expires': '2026-12-05T13:00:00Z', 'derived': 'github'},
          ),
        ),
      );
      final value = await client.get('ci.app');
      expect(value.derived, 'github');
      expect(value.expires, DateTime.utc(2026, 12, 5, 13));
    });

    test('the value never prints, and dispose overwrites it', () async {
      await startWith((c, r) => c.send(fakeValue(r['id']! as int, 'secret')));
      final value = await client.get('db.main');
      final view = value.bytes;
      expect(value.toString(), 'TomSecretValue(db.main: ***)');
      expect(value.toString(), isNot(contains('secret')));
      value.dispose();
      expect(view, everyElement(0));
      expect(() => value.text, throwsStateError);
    });

    test('a binary value is refused as text', () async {
      await startWith(
        (c, r) => c.send(
          fakeValue(r['id']! as int, 'AAFkZW1v/w==', encoding: 'base64'),
        ),
      );
      final value = await client.get('fleet/Keys/blob#attachment%3Akey.bin');
      expect(value.bytes, [0, 1, 0x64, 0x65, 0x6d, 0x6f, 0xff]);
      expect(() => value.text, throwsStateError);
    });

    test('options become members: field, dimensions, wait, timeoutMs, '
        'wantClientToken', () async {
      await startWith(
        (c, r) => c.send(
          fakeValue(r['id']! as int, 'v', extra: {'clientToken': 'dG9r'}),
        ),
      );
      final value = await client.get(
        'db.main',
        field: 'UserName',
        dimensions: {'env': 'prod'},
        wait: false,
        timeout: const Duration(seconds: 30),
        wantClientToken: true,
      );
      expect(value.clientToken, 'dG9r');
      expect(service.received.last, {
        'op': 'get',
        'ref': 'db.main',
        'dimensions': {'env': 'prod'},
        'field': 'UserName',
        'wait': false,
        'timeoutMs': 30000,
        'wantClientToken': true,
        'id': 1,
      });
    });

    test('the field named in the reference is not sent again; two different '
        'fields are field_twice', () async {
      await startWith((c, r) => c.send(fakeValue(r['id']! as int, 'v')));
      await client.get('db.main#UserName', field: 'UserName');
      expect(service.received.last.containsKey('field'), isFalse);
      await expectLater(
        client.get('db.main#UserName', field: 'Password'),
        _fails(TomSecretsErrorKind.malformed, reason: 'field_twice'),
      );
    });

    test('a malformed reference fails locally, without a round trip', () async {
      await startWith((c, r) => c.send(fakeValue(r['id']! as int, 'v')));
      await expectLater(
        client.get('Db.main'),
        _fails(TomSecretsErrorKind.malformed, reason: 'bad_key'),
      );
      expect(service.connections, 0);
    });

    test('a request over 64 KiB is refused locally', () async {
      await startWith((c, r) => c.send(fakeValue(r['id']! as int, 'v')));
      await expectLater(
        client.get('db.main', dimensions: {'env': 'x' * 70000}),
        _fails(TomSecretsErrorKind.malformed, reason: 'frame'),
      );
      expect(service.received.where((m) => m['op'] == 'get'), isEmpty);
    });

    test('overlapping requests, answered out of order', () async {
      final waiting = <Map<String, Object?>>[];
      await startWith((c, r) {
        waiting.add(r);
        if (waiting.length == 2) {
          for (final w in waiting.reversed) {
            c.send(fakeValue(w['id']! as int, w['ref']! as String));
          }
        }
      });
      final a = client.get('a.one');
      final b = client.get('b.two');
      expect((await a).text, 'a.one');
      expect((await b).text, 'b.two');
      expect(waiting.map((w) => w['id']), [1, 2]);
    });

    test(
      'progress notices reach the callback, with the approval code',
      () async {
        await startWith((c, r) {
          final id = r['id']! as int;
          c
            ..send({'op': 'progress', 'id': id, 'pending': 'unlock'})
            ..send({
              'op': 'progress',
              'id': id,
              'pending': 'approval',
              'approvalCode': 'VFGQMBJBCG',
            })
            ..send(fakeValue(id, 'v'));
        });
        final notices = <TomSecretsProgress>[];
        await client.get('db.main', onProgress: notices.add);
        expect(notices.map((n) => n.pending), [
          TomSecretsPending.unlock,
          TomSecretsPending.approval,
        ]);
        expect(notices.last.approvalCode, 'VFGQMBJBCG');
      },
    );

    test('the wait for an unlock ends locked when it times out', () async {
      await startWith((c, r) {
        final id = r['id']! as int;
        c.send({'op': 'progress', 'id': id, 'pending': 'unlock'});
        Timer(
          const Duration(milliseconds: 100),
          () => c.send({
            'op': 'error',
            'id': id,
            'kind': 'locked',
            'message': 'no unlock came in time',
          }),
        );
      });
      await expectLater(
        client.get('db.main', timeout: const Duration(milliseconds: 100)),
        _fails(TomSecretsErrorKind.locked),
      );
      expect(service.received.last['timeoutMs'], 100);
    });

    // The kinds no one sends (protocol.md 3, 3.3) are the library's own.
    for (final kind in TomSecretsErrorKind.values.where(
      (k) =>
          k != TomSecretsErrorKind.notRunning &&
          k != TomSecretsErrorKind.serviceUntrusted,
    )) {
      test('error ${kind.wireName} becomes its kind', () async {
        await startWith(
          (c, r) => c.send({
            'op': 'error',
            'id': r['id'],
            'kind': kind.wireName,
            'message': 'demo',
            'details': {'reason': 'demo_reason'},
          }),
        );
        await expectLater(
          client.get('db.main'),
          _fails(kind, reason: 'demo_reason'),
        );
      });
    }

    test('an unknown error kind is internal', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'error',
          'id': r['id'],
          'kind': 'quota_exceeded',
          'message': 'a kind of a later version',
        }),
      );
      await expectLater(
        client.get('db.main'),
        _fails(TomSecretsErrorKind.internal),
      );
    });

    test('denied, ambiguous and not_found are never retried', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'error',
          'id': r['id'],
          'kind': 'ambiguous',
          'message': 'two candidates',
          'details': {
            'candidates': [
              {'store': 'a', 'path': 'X', 'uuid': '0' * 32},
            ],
          },
        }),
      );
      await expectLater(
        client.get('db.main', waitOnRateLimit: true),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.details['candidates'],
            'candidates',
            hasLength(1),
          ),
        ),
      );
      expect(service.received.where((m) => m['op'] == 'get'), hasLength(1));
    });

    test('rate_limited is waited out only when asked', () async {
      var calls = 0;
      await startWith((c, r) {
        calls++;
        c.send(
          calls == 1 || calls == 2
              ? {
                  'op': 'error',
                  'id': r['id'],
                  'kind': 'rate_limited',
                  'message': 'held back',
                  'details': {'retryAfterMs': 20},
                }
              : fakeValue(r['id']! as int, 'v'),
        );
      });
      await expectLater(
        client.get('db.main'),
        _fails(TomSecretsErrorKind.rateLimited),
      );
      expect((await client.get('db.main', waitOnRateLimit: true)).text, 'v');
      expect(calls, 3);
    });

    test(
      'an error without id closes the connection and fails what is open',
      () async {
        await startWith(
          (c, r) => c.send({
            'op': 'error',
            'kind': 'internal',
            'message': 'the service is shutting down',
          }),
        );
        await expectLater(
          client.get('db.main'),
          _fails(TomSecretsErrorKind.internal),
        );
        expect(client.welcome, isNull);
      },
    );

    test('an answer frame over 1 MiB closes the connection unread', () async {
      await startWith((c, r) => c.sendRaw([0x00, 0x10, 0x00, 0x01, 0x00]));
      await expectLater(
        client.get('db.main'),
        _fails(TomSecretsErrorKind.internal),
      );
      expect(client.welcome, isNull);
    });

    test(
      'a malformed answer (duplicate member) closes the connection',
      () async {
        await startWith(
          (c, r) => c.sendRaw(
            tomSecretsEncodeFrame(
              0,
              utf8.encode('{"op":"value","id":1,"id":1}'),
            ),
          ),
        );
        await expectLater(
          client.get('db.main'),
          _fails(TomSecretsErrorKind.internal),
        );
      },
    );
  });

  group('getMany', () {
    test('results in request order, values and errors', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'values',
          'id': r['id'],
          'results': [
            {...fakeValue(0, 'one')..remove('id')},
            {
              'op': 'error',
              'kind': 'not_found',
              'message': 'no candidate',
              'details': {'dimensions': {}},
            },
          ],
        }),
      );
      final results = await client.getMany([
        const TomSecretRequest('a.one'),
        const TomSecretRequest('b.two', field: 'UserName'),
      ], timeout: const Duration(seconds: 5));
      expect(results[0].value!.text, 'one');
      expect(results[1].error!.kind, TomSecretsErrorKind.notFound);
      expect(service.received.last, {
        'op': 'getMany',
        'refs': [
          {'ref': 'a.one'},
          {'ref': 'b.two', 'field': 'UserName'},
        ],
        'timeoutMs': 5000,
        'id': 1,
      });
    });

    test('the command tsm run starts is sent with the request', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'values',
          'id': r['id'],
          'results': [
            {...fakeValue(0, 'one')..remove('id')},
          ],
        }),
      );
      await client.getMany([
        const TomSecretRequest('a.one'),
      ], command: '/home/demo/work/demo-app/deploy.sh');
      expect(service.received.last, {
        'op': 'getMany',
        'refs': [
          {'ref': 'a.one'},
        ],
        'command': '/home/demo/work/demo-app/deploy.sh',
        'id': 1,
      });
    });

    test('[D] the purpose is sent with the request; a bad one fails '
        'locally', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'values',
          'id': r['id'],
          'results': [
            {...fakeValue(0, 'one')..remove('id')},
          ],
        }),
      );
      await client.getMany([
        const TomSecretRequest('a.one'),
      ], purpose: 'deploy demo-app to integration (release 1.2.0)');
      expect(service.received.last, {
        'op': 'getMany',
        'refs': [
          {'ref': 'a.one'},
        ],
        'purpose': 'deploy demo-app to integration (release 1.2.0)',
        'id': 1,
      });
      for (final bad in ['', 'two\nlines', 'x' * 513]) {
        await expectLater(
          client.get('a.one', purpose: bad),
          _fails(TomSecretsErrorKind.malformed, reason: 'purpose'),
        );
        await expectLater(
          client.getMany([const TomSecretRequest('a.one')], purpose: bad),
          _fails(TomSecretsErrorKind.malformed, reason: 'purpose'),
        );
      }
      expect(
        service.received.where((m) => m['op'] != 'hello'),
        hasLength(1),
        reason: 'nothing more sent',
      );
    });

    test('a malformed reference among them fails locally', () async {
      await startWith((_, _) {});
      await expectLater(
        client.getMany([
          const TomSecretRequest('a.one'),
          const TomSecretRequest('[env:]x'),
        ]),
        _fails(TomSecretsErrorKind.malformed, reason: 'empty_segment'),
      );
      expect(service.connections, 0);
    });

    test('1 to 256 references', () async {
      await startWith((_, _) {});
      expect(() => client.getMany([]), throwsArgumentError);
      expect(
        () => client.getMany(List.filled(257, const TomSecretRequest('a'))),
        throwsArgumentError,
      );
    });
  });

  group('getFile [B]', () {
    final content = Uint8List.fromList(List.generate(3000, (i) => i % 251));

    void serveFile(FakeConnection c, Map<String, Object?> r, {String? sha}) {
      final id = r['id']! as int;
      c.send({'op': 'file', 'id': id, 'name': 'id_ed25519', 'size': 3000});
      for (var at = 0; at < content.length; at += 1024) {
        final chunk = content.sublist(at, (at + 1024).clamp(0, content.length));
        final payload = Uint8List(8 + chunk.length);
        ByteData.sublistView(payload).setUint64(0, id);
        payload.setRange(8, payload.length, chunk);
        c.sendRaw(tomSecretsEncodeFrame(tomSecretsFrameBinary, payload));
      }
      c.send({
        'op': 'end',
        'id': id,
        'sha256': sha ?? crypto.sha256.convert(content).toString(),
      });
    }

    test('the chunks between file and end, checked against sha256', () async {
      await startWith(serveFile);
      service.welcome = fakeWelcome(features: ['binary', 'getFile']);
      final file = await client.getFile('fleet/SSH/bomber#attachment%3Aid');
      expect(file.name, 'id_ed25519');
      expect(file.bytes, content);
      expect(file.toString(), endsWith('id_ed25519: ***)'));
      file.dispose();
      expect(service.received.last['op'], 'getFile');
    });

    test('a wrong sha256 is refused', () async {
      await startWith((c, r) => serveFile(c, r, sha: '0' * 64));
      service.welcome = fakeWelcome(features: ['binary', 'getFile']);
      await expectLater(
        client.getFile('fleet/SSH/bomber#attachment%3Aid'),
        _fails(TomSecretsErrorKind.internal),
      );
    });

    test('a service without the features: unsupported, nothing sent', () async {
      await startWith(serveFile);
      await expectLater(
        client.getFile('fleet/SSH/bomber#attachment%3Aid'),
        _fails(TomSecretsErrorKind.unsupported),
      );
      expect(service.received.where((m) => m['op'] == 'getFile'), isEmpty);
    });
  });

  group('passkeys [C]', () {
    test('passkeys lists by name and credential id; passkeyGet sends the '
        'hash base64url and reads the signature; passkeyCreate the user '
        'handle and algorithms', () async {
      await startWith((c, r) {
        final id = r['id']! as int;
        switch (r['op']) {
          case 'passkeys':
            c.send({
              'op': 'passkeyCandidates',
              'id': id,
              'candidates': [
                {
                  'entryId': 'personal/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8',
                  'title': 'Demo Mail',
                  'userName': 'demo.user',
                  'credentialId': 'ZGVtby1jcmVk',
                },
              ],
            });
          case 'passkeyGet':
            c.send({
              'op': 'passkeyAssertion',
              'id': id,
              'credentialId': 'ZGVtby1jcmVk',
              'authenticatorData': 'ZGF0YQ',
              'signature': 'c2ln',
              'userHandle': 'dXNlcg',
            });
          default:
            c.send({
              'op': 'passkeyCreated',
              'id': id,
              'credentialId': 'bmV3',
              'authenticatorData': 'ZGF0YQ',
              'attestationObject': 'YXR0',
              'publicKey': 'cGs',
              'publicKeyAlgorithm': -7,
            });
        }
      });
      service.welcome = fakeWelcome(features: ['passkey']);
      final found = await client.passkeys(
        'https://mail.example.com/login',
        'mail.example.com',
        allowCredentials: ['ZGVtby1jcmVk'],
      );
      expect(found.single.title, 'Demo Mail');
      expect(found.single.credentialId, 'ZGVtby1jcmVk');
      expect(service.received.last['allowCredentials'], ['ZGVtby1jcmVk']);

      final signed = await client.passkeyGet(
        url: 'https://mail.example.com/login',
        rpId: 'mail.example.com',
        entryId: found.single.entryId,
        clientDataHash: List.filled(32, 0xff),
      );
      expect(signed.signature, 'c2ln');
      expect(signed.userHandle, 'dXNlcg');
      expect(service.received.last['clientDataHash'], '_' * 42 + '8');

      final made = await client.passkeyCreate(
        url: 'https://mail.example.com/signup',
        rpId: 'mail.example.com',
        userId: [1, 2, 3],
        userName: 'demo.user',
        algorithms: [-7, -257],
      );
      expect(made.publicKeyAlgorithm, -7);
      expect(made.attestationObject, 'YXR0');
      expect(service.received.last['userId'], 'AQID');
      expect(service.received.last['algorithms'], [-7, -257]);
      expect(service.received.first['features'], contains('passkey'));
    });

    test(
      'a service that does not offer passkey: unsupported, nothing sent',
      () async {
        await startWith((c, r) => fail('nothing is sent'));
        await expectLater(
          client.passkeys('https://example.com', 'example.com'),
          _fails(TomSecretsErrorKind.unsupported),
        );
        expect(
          service.received.where((m) => '${m['op']}'.startsWith('passkey')),
          isEmpty,
        );
      },
    );
  });

  group('match and propose [B]', () {
    test('match: the candidates, never a value; propose: accepted', () async {
      await startWith((c, r) {
        final id = r['id']! as int;
        if (r['op'] == 'match') {
          c.send({
            'op': 'matches',
            'id': id,
            'candidates': [
              {
                'entryId': 'personal/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8',
                'title': 'Demo Mail',
                'userName': 'demo.user',
                'matchedUrl': 'https://mail.example.com',
                'hasTotp': true,
              },
            ],
          });
        } else {
          c.send({'op': 'accepted', 'id': id});
        }
      });
      service.welcome = fakeWelcome(features: ['match', 'propose']);
      final found = await client.match(
        'https://mail.example.com/inbox',
        frameUrl: 'https://mail.example.com/frame',
      );
      expect(
        found.single.entryId,
        'personal/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8',
      );
      expect(found.single.title, 'Demo Mail');
      expect(found.single.userName, 'demo.user');
      expect(found.single.hasTotp, isTrue);
      final asked = service.received.last;
      expect(asked['url'], 'https://mail.example.com/inbox');
      expect(asked['frameUrl'], 'https://mail.example.com/frame');

      await client.propose(
        url: 'https://new.example.com',
        title: 'New',
        userName: 'demo-new',
        password: 'demo-new-pw',
      );
      expect(service.received.last, {
        'op': 'propose',
        'id': service.received.last['id'],
        'url': 'https://new.example.com',
        'title': 'New',
        'userName': 'demo-new',
        'password': 'demo-new-pw',
      });
    });

    test('a service that does not offer them: unsupported, nothing sent; a '
        'refusal is the service\'s error', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'error',
          'id': r['id'],
          'kind': 'denied',
          'message': 'not for this client',
          'details': {'reason': 'not_allowed_op'},
        }),
      );
      await expectLater(
        client.match('https://example.com'),
        _fails(TomSecretsErrorKind.unsupported),
      );
      await expectLater(
        client.propose(url: 'https://x.example', userName: 'u', password: 'p'),
        _fails(TomSecretsErrorKind.unsupported),
      );
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
      await client.close();
      service.welcome = fakeWelcome(features: ['match']);
      client = TomSecretsClient(clientName: 'deploy.sh', environment: _env);
      await expectLater(
        client.match('https://example.com'),
        _fails(TomSecretsErrorKind.denied),
      );
    });
  });

  group('file keys [D]', () {
    final key = tomSecretsFileKey(utf8.encode('demo office file'));
    final next = tomSecretsFileKey(utf8.encode('demo office file, saved'));

    test(
      'the key of a file: the prefix and the SHA-256 in lower-case hex',
      () async {
        // The group's tearDown closes a client.
        await startWith((c, r) {});
        expect(
          tomSecretsFileKey(const []),
          'tom-file:sha256:'
          'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        );
        expect(tomSecretsIsFileKey(key), isTrue);
        expect(tomSecretsIsFileKey(key.toUpperCase()), isFalse);
        expect(tomSecretsIsFileKey('$key '), isFalse);
        expect(tomSecretsIsFileKey('https://example.com'), isFalse);
        expect(tomSecretsIsFileKey('tom-file:sha256:abc'), isFalse);
      },
    );

    test('matchFile, proposeFile and rekey send the file key', () async {
      await startWith((c, r) {
        final id = r['id']! as int;
        switch (r['op']) {
          case 'match':
            c.send({
              'op': 'matches',
              'id': id,
              'candidates': [
                {
                  'entryId': 'personal/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8',
                  'title': 'budget.ods',
                  'userName': '',
                  'matchedUrl': key,
                  'hasTotp': false,
                },
              ],
            });
          case 'rekeyFile':
            c.send({'op': 'rekeyed', 'id': id, 'entries': 1});
          default:
            c.send({'op': 'accepted', 'id': id});
        }
      });
      service.welcome = fakeWelcome(features: ['match', 'propose', 'fileKeys']);
      final found = await client.matchFile(key, pick: true);
      expect(found.single.title, 'budget.ods');
      expect(found.single.matchedUrl, key);
      expect(service.received.last, {
        'op': 'match',
        'id': service.received.last['id'],
        'fileKey': key,
        'pick': true,
      });
      await client.proposeFile(
        fileKey: key,
        title: 'budget.ods',
        password: 'demo-file-pw',
        toModify: true,
      );
      expect(service.received.last, {
        'op': 'propose',
        'id': service.received.last['id'],
        'fileKey': key,
        'title': 'budget.ods',
        'userName': '',
        'password': 'demo-file-pw',
        'toModify': true,
      });
      expect(await client.rekeyFile(key, next), 1);
      expect(service.received.last, {
        'op': 'rekeyFile',
        'id': service.received.last['id'],
        'fromKey': key,
        'toKey': next,
      });
    });

    test('a service without fileKeys: unsupported, nothing sent; a text that '
        'is no file key is refused locally', () async {
      await startWith((c, r) => c.send({'op': 'accepted', 'id': r['id']}));
      service.welcome = fakeWelcome(features: ['match', 'propose']);
      await expectLater(
        client.matchFile(key),
        _fails(TomSecretsErrorKind.unsupported),
      );
      await expectLater(
        client.rekeyFile(key, next),
        _fails(TomSecretsErrorKind.unsupported),
      );
      await expectLater(
        client.matchFile('https://example.com'),
        _fails(TomSecretsErrorKind.malformed),
      );
      await expectLater(
        client.rekeyFile(key, key.toUpperCase()),
        _fails(TomSecretsErrorKind.malformed),
      );
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
    });
  });

  group('generate (protocol.md 5.10)', () {
    const spki =
        '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAdemo\n-----END PUBLIC KEY-----\n';

    test(
      'sends the request and reads the reference and the public half',
      () async {
        await startWith((c, r) {
          c.send({
            'op': 'generated',
            'id': r['id'],
            'ref': '[env:prod]deploy/Signing/Release key',
            'store': 'deploy',
            'uuid': '00112233445566778899aabbccddeeff',
            'replaced': false,
            'public': {'format': 'spki-pem', 'value': spki},
          });
        });
        service.welcome = fakeWelcome(features: ['generate']);
        final g = await client.generate(
          'deploy/Signing/Release key',
          kind: 'ed25519',
          purpose: 'demo: the release signing key',
          dimensions: {'env': 'prod'},
        );
        expect(g.ref, '[env:prod]deploy/Signing/Release key');
        expect(g.store, 'deploy');
        expect(g.uuid, '00112233445566778899aabbccddeeff');
        expect(g.replaced, isFalse);
        expect(g.publicHalf!.format, 'spki-pem');
        expect(g.publicHalf!.value, spki);
        expect(service.received.last, {
          'op': 'generate',
          'id': service.received.last['id'],
          'ref': 'deploy/Signing/Release key',
          'kind': 'ed25519',
          'dimensions': {'env': 'prod'},
          'purpose': 'demo: the release signing key',
        });
      },
    );

    test('params, replace, wait and a timeout go as written; a password has '
        'no public half', () async {
      await startWith((c, r) {
        c.send({
          'op': 'generated',
          'id': r['id'],
          'ref': 'app/Db/Password',
          'store': 'app',
          'uuid': 'ffeeddccbbaa99887766554433221100',
          'replaced': true,
        });
      });
      service.welcome = fakeWelcome(features: ['generate']);
      final g = await client.generate(
        'app/Db/Password',
        kind: 'password',
        purpose: 'rotation',
        params: {'length': 40},
        replace: true,
        wait: false,
        timeout: const Duration(seconds: 5),
      );
      expect(g.replaced, isTrue);
      expect(g.publicHalf, isNull);
      expect(service.received.last, {
        'op': 'generate',
        'id': service.received.last['id'],
        'ref': 'app/Db/Password',
        'kind': 'password',
        'params': {'length': 40},
        'purpose': 'rotation',
        'replace': true,
        'wait': false,
        'timeoutMs': 5000,
      });
    });

    test('refused locally: a field, a key or uuid reference, an unknown kind, '
        'a purpose that is no line; a service without the feature', () async {
      await startWith((c, r) => c.send({'op': 'accepted', 'id': r['id']}));
      service.welcome = fakeWelcome(features: ['generate']);
      for (final (ref, kind, purpose) in [
        ('app/Db#UserName', 'password', 'p'),
        ('db.main', 'password', 'p'),
        ('app/~00112233445566778899aabbccddeeff', 'password', 'p'),
        ('app/Db', 'dsa', 'p'),
        ('app/Db', 'password', ' '),
        ('app/Db', 'password', 'two\nlines'),
      ]) {
        await expectLater(
          client.generate(ref, kind: kind, purpose: purpose),
          _fails(TomSecretsErrorKind.malformed),
          reason: ref,
        );
      }
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
      await client.close();
      await startWith((c, r) => c.send({'op': 'accepted', 'id': r['id']}));
      service.welcome = fakeWelcome(features: ['fileKeys']);
      await expectLater(
        client.generate('app/Db', kind: 'password', purpose: 'p'),
        _fails(TomSecretsErrorKind.unsupported),
      );
    });
  });

  group('requested entries (protocol.md 5.11)', () {
    test('the tsm-entry link: made and read back, realms included', () async {
      await startWith((c, r) {});
      expect(
        tomSecretsEntryLink('deploy', '00112233445566778899AABBCCDDEEFF'),
        'tsm-entry:deploy/~00112233445566778899aabbccddeeff',
      );
      expect(
        tomSecretsEntryLink(
          'deploy',
          '00112233445566778899aabbccddeeff',
          realm: 'work',
        ),
        'tsm-entry:work:deploy/~00112233445566778899aabbccddeeff',
      );
      expect(
        tomSecretsEntryLinkReference(
          'tsm-entry:work:deploy/~00112233445566778899aabbccddeeff',
        ),
        'work:deploy/~00112233445566778899aabbccddeeff',
      );
      expect(tomSecretsEntryLinkReference('tsm-entry:deploy/Publish'), isNull);
      expect(tomSecretsEntryLinkReference('tsm-invite:x'), isNull);
    });

    test(
      'entry.request sends the fields and purpose; answers the link',
      () async {
        await startWith((c, r) {
          c.send({
            'op': 'entry.requested',
            'id': r['id'],
            'ref': 'deploy/Publish/Play',
            'store': 'deploy',
            'uuid': '00112233445566778899aabbccddeeff',
            'link': 'tsm-entry:deploy/~00112233445566778899aabbccddeeff',
            'existed': false,
          });
        });
        service.welcome = fakeWelcome(features: ['requests']);
        final r = await client.request(
          'deploy/Publish/Play',
          fields: const [
            TomSecretRequestedField(
              'service-account.json',
              kind: TomSecretRequestedFieldKind.file,
              label: 'Play service account',
            ),
            TomSecretRequestedField('Password'),
          ],
          purpose: 'demo: the Play upload',
        );
        expect(r.link, 'tsm-entry:deploy/~00112233445566778899aabbccddeeff');
        expect(r.existed, isFalse);
        expect(service.received.last, {
          'op': 'entry.request',
          'id': service.received.last['id'],
          'ref': 'deploy/Publish/Play',
          'fields': [
            {
              'name': 'service-account.json',
              'kind': 'file',
              'label': 'Play service account',
            },
            {'name': 'Password', 'kind': 'secret'},
          ],
          'purpose': 'demo: the Play upload',
        });
      },
    );

    test('entry.state reads set and empty, and who asked', () async {
      await startWith((c, r) {
        c.send({
          'op': 'entry.fields',
          'id': r['id'],
          'ref': 'deploy/Publish/Play',
          'store': 'deploy',
          'uuid': '00112233445566778899aabbccddeeff',
          'fields': {'service-account.json': 'set', 'Password': 'empty'},
          'requested': {
            'program': '/usr/local/bin/deploykit',
            'client': 'deploykit',
            'purpose': 'demo',
            'at': '2027-01-02T10:00:00.000Z',
          },
        });
      });
      service.welcome = fakeWelcome(features: ['requests']);
      final s = await client.entryState(
        'deploy/Publish/Play',
        fields: ['service-account.json', 'Password'],
      );
      expect(s.fields, {'service-account.json': true, 'Password': false});
      expect(s.allSet, isFalse);
      expect(s.requested!.program, '/usr/local/bin/deploykit');
      expect(s.requested!.at, DateTime.utc(2027, 1, 2, 10));
      expect(service.received.last['fields'], [
        'service-account.json',
        'Password',
      ]);
    });

    test('refused locally: a field in the reference, no fields, a name twice, '
        'a purpose of two lines; a service without the feature', () async {
      await startWith((c, r) => c.send({'op': 'accepted', 'id': r['id']}));
      service.welcome = fakeWelcome(features: ['requests']);
      const f = TomSecretRequestedField('Token');
      for (final (ref, fields, purpose, reason) in [
        ('deploy/Play#Password', [f], 'p', 'ref'),
        ('db.main', [f], 'p', 'ref'),
        ('deploy/Play', <TomSecretRequestedField>[], 'p', 'fields'),
        ('deploy/Play', [f, f], 'p', 'fields'),
        ('deploy/Play', [f], 'a\nb', 'purpose'),
      ]) {
        await expectLater(
          client.request(ref, fields: fields, purpose: purpose),
          _fails(TomSecretsErrorKind.malformed, reason: reason),
          reason: '$ref $reason',
        );
      }
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
      await client.close();
      await startWith((c, r) => c.send({'op': 'accepted', 'id': r['id']}));
      service.welcome = fakeWelcome(features: ['generate']);
      await expectLater(
        client.request('deploy/Play', fields: [f], purpose: 'p'),
        _fails(TomSecretsErrorKind.unsupported),
      );
      await expectLater(
        client.entryState('deploy/Play'),
        _fails(TomSecretsErrorKind.unsupported),
      );
    });
  });

  group('fingerprints [D]', () {
    const fp =
        'tsmfp1:63c63c0ae49a960198003483950184111e8950c69c5e8859f4b34b0cf19452bc';
    Map<String, Object?> result(String ref) => {
      'op': 'fingerprint',
      'ref': ref,
      'fingerprint': fp,
      'entry': {'store': 'shop', 'uuid': '00112233445566778899aabbccddeeff'},
      'version': {'modified': '2027-01-02T10:00:00.000Z', 'revision': 'r1'},
    };

    test('fingerprint: one result per reference, fingerprints and errors, '
        'the context and purpose sent', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'fingerprints',
          'id': r['id'],
          'context': r['context'],
          'results': [
            result('shop/Db/Main'),
            {'op': 'error', 'kind': 'not_found', 'message': 'no such entry'},
          ],
        }),
      );
      service.welcome = fakeWelcome(features: ['fingerprints']);
      final got = await client.fingerprints(
        [
          const TomSecretRequest('shop/Db/Main'),
          const TomSecretRequest('shop/Db/Gone'),
        ],
        context: 'deploy:shop/prod',
        purpose: 'demo: drift',
      );
      expect(got.first.value!.fingerprint, fp);
      expect(got.first.value!.version.revision, 'r1');
      expect(got.first.value!.store, 'shop');
      expect(got.last.error!.kind, TomSecretsErrorKind.notFound);
      expect(service.received.last, {
        'op': 'fingerprint',
        'id': service.received.last['id'],
        'refs': [
          {'ref': 'shop/Db/Main'},
          {'ref': 'shop/Db/Gone'},
        ],
        'context': 'deploy:shop/prod',
        'purpose': 'demo: drift',
      });
    });

    test('fingerprint.compare: text or bytes as the candidate, same or '
        'not', () async {
      await startWith(
        (c, r) => c.send({
          ...result(r['ref']! as String),
          'op': 'fingerprint.compared',
          'id': r['id'],
          'same': r['candidate'] == 'demo-db-pw',
        }),
      );
      service.welcome = fakeWelcome(features: ['fingerprints']);
      final same = await client.compareFingerprint(
        'shop/Db/Main',
        context: 'deploy:shop/prod',
        candidate: 'demo-db-pw',
      );
      expect(same.same, isTrue);
      expect(same.fingerprint.fingerprint, fp);
      expect(service.received.last['encoding'], isNull);
      final other = await client.compareFingerprint(
        'shop/Db/Main',
        context: 'deploy:shop/prod',
        candidate: [1, 2, 3],
      );
      expect(other.same, isFalse);
      expect(service.received.last['candidate'], 'AQID');
      expect(service.received.last['encoding'], 'base64');
    });

    test('refused locally: a context of two lines or too long; a service '
        'without the feature', () async {
      await startWith((_, _) {});
      service.welcome = fakeWelcome(features: ['fingerprints']);
      for (final bad in ['', 'a\nb', 'x' * 257]) {
        await expectLater(
          client.fingerprints([
            const TomSecretRequest('shop/Db/Main'),
          ], context: bad),
          _fails(TomSecretsErrorKind.malformed, reason: 'context'),
        );
        await expectLater(
          client.compareFingerprint(
            'shop/Db/Main',
            context: bad,
            candidate: 'x',
          ),
          _fails(TomSecretsErrorKind.malformed, reason: 'context'),
        );
      }
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
      await client.close();
      await startWith((_, _) {});
      service.welcome = fakeWelcome(features: ['generate']);
      await expectLater(
        client.fingerprints([
          const TomSecretRequest('shop/Db/Main'),
        ], context: 'deploy:shop/prod'),
        _fails(TomSecretsErrorKind.unsupported),
      );
    });
  });

  group('configuration entries [D]', () {
    test(
      'config reads the plain fields and the version; the purpose sent',
      () async {
        await startWith(
          (c, r) => c.send({
            'op': 'config',
            'id': r['id'],
            'ref': 'shop/Publishing/Publisher',
            'store': 'shop',
            'uuid': '00112233445566778899aabbccddeeff',
            'fields': {'name': 'Demo Publisher', 'reverseDns': 'org.example'},
            'version': {
              'modified': '2027-01-02T10:00:00.000Z',
              'revision': 'r1',
            },
          }),
        );
        service.welcome = fakeWelcome(features: ['config']);
        final c = await client.config(
          'shop/Publishing/Publisher',
          purpose: 'demo: the publisher profile',
        );
        expect(c.fields, {
          'name': 'Demo Publisher',
          'reverseDns': 'org.example',
        });
        expect(c.store, 'shop');
        expect(c.version.revision, 'r1');
        expect(service.received.last, {
          'op': 'config.get',
          'id': service.received.last['id'],
          'ref': 'shop/Publishing/Publisher',
          'purpose': 'demo: the publisher profile',
        });
      },
    );

    test('refused locally: a reference with a field; a service without the '
        'feature', () async {
      await startWith((_, _) {});
      service.welcome = fakeWelcome(features: ['config']);
      await expectLater(
        client.config('shop/Publishing/Publisher#name'),
        _fails(TomSecretsErrorKind.malformed, reason: 'ref'),
      );
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
      await client.close();
      await startWith((_, _) {});
      service.welcome = fakeWelcome(features: ['generate']);
      await expectLater(
        client.config('shop/Publishing/Publisher'),
        _fails(TomSecretsErrorKind.unsupported),
      );
    });
  });

  group('the vault listing [D]', () {
    test('vaults reads the stores, kinds, environments and profile', () async {
      await startWith(
        (c, r) => c.send({
          'op': 'vaults',
          'id': r['id'],
          'items': [
            {
              'store': 'shop-dev',
              'kind': 'development',
              'dimensions': <String, Object?>{},
              'securityProfile': 'production',
            },
            {
              'store': 'shop-prod',
              'kind': 'system',
              'dimensions': {
                'env': ['prod'],
              },
              'securityProfile': 'production',
            },
          ],
        }),
      );
      service.welcome = fakeWelcome(features: ['vaults']);
      final v = await client.vaults();
      expect(v.map((e) => e.store), ['shop-dev', 'shop-prod']);
      expect(v.first.isDevelopment, isTrue);
      expect(v.last.dimensions, {
        'env': ['prod'],
      });
      expect(v.last.securityProfile, 'production');
      expect(service.received.last, {
        'op': 'vaults.list',
        'id': service.received.last['id'],
      });
    });

    test('a service without the feature: unsupported, nothing sent', () async {
      await startWith((_, _) {});
      service.welcome = fakeWelcome(features: ['generate']);
      await expectLater(
        client.vaults(),
        _fails(TomSecretsErrorKind.unsupported),
      );
      expect(service.received.where((m) => m['op'] != 'hello'), isEmpty);
    });
  });
}
