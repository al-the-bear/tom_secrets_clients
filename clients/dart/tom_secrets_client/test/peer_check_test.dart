// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Who answers a client (protocol.md 3.3): the runtime directory and
/// `client.sock` are the user's alone, and the process answering runs as
/// the user; else `service_untrusted` and nothing is sent. Demo data only.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_client/src/peer_check.dart';

import 'support/fake_service.dart';

const _own = 501;

/// Recorded facts: [files] by path (a path missing from it does not exist,
/// one mapped to null cannot be read), the peer [peer].
final class _Recorded implements TomSecretsClientInspector {
  _Recorded(this.files, {this.peer = _own});

  final Map<String, TomSecretsFileFacts?> files;
  final Object? peer;

  @override
  bool exists(String path) => files.containsKey(path);

  @override
  TomSecretsFileFacts? lstat(String path) => files[path];

  @override
  Object? ownUser() => _own;

  @override
  Object? peerUser(Socket socket) => peer;
}

const _endpoints = TomSecretsEndpoints(
  directory: '/tmp/tsm-501',
  clientSocket: '/tmp/tsm-501/client.sock',
);

const TomSecretsFileFacts _dir = (owner: _own, mode: 0x1C0, type: 'directory');
const TomSecretsFileFacts _sock = (owner: _own, mode: 0x180, type: 'socket');

Matcher _fails(TomSecretsErrorKind kind, [String? reason]) => throwsA(
  isA<TomSecretsClientException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.reason, 'reason', reason),
);

void main() {
  group('the files (check 1)', () {
    void check(Map<String, TomSecretsFileFacts?> files) =>
        tomSecretsCheckClientFiles(_endpoints, _Recorded(files));

    test('the user\'s own directory (0700) and socket (0600) pass', () {
      check({_endpoints.directory: _dir, _endpoints.clientSocket!: _sock});
    });

    test('a missing directory or socket is not_running', () {
      expect(() => check({}), _fails(TomSecretsErrorKind.notRunning));
      expect(
        () => check({_endpoints.directory: _dir}),
        _fails(TomSecretsErrorKind.notRunning),
      );
    });

    final untrusted = TomSecretsErrorKind.serviceUntrusted;
    for (final (name, dir, sock, reason) in [
      (
        'a directory of another user',
        (owner: 1002, mode: 0x1C0, type: 'directory'),
        _sock,
        'owner',
      ),
      (
        'a link where the directory should be',
        (owner: _own, mode: 0x1FF, type: 'link'),
        _sock,
        'owner',
      ),
      (
        'a directory open to others (0755)',
        (owner: _own, mode: 0x1ED, type: 'directory'),
        _sock,
        'mode',
      ),
      (
        'a directory open to its group (0750)',
        (owner: _own, mode: 0x1E8, type: 'directory'),
        _sock,
        'mode',
      ),
      (
        'a socket of another user',
        _dir,
        (owner: 0, mode: 0x180, type: 'socket'),
        'owner',
      ),
      (
        'a file where the socket should be',
        _dir,
        (owner: _own, mode: 0x180, type: 'file'),
        'owner',
      ),
      (
        'a socket open to others (0666)',
        _dir,
        (owner: _own, mode: 0x1B6, type: 'socket'),
        'mode',
      ),
    ]) {
      test('$name: service_untrusted $reason', () {
        expect(
          () => check({
            _endpoints.directory: dir,
            _endpoints.clientSocket!: sock,
          }),
          _fails(untrusted, reason),
        );
      });
    }

    test('a directory that cannot be read: service_untrusted owner', () {
      expect(
        () => check({_endpoints.directory: null}),
        _fails(untrusted, 'owner'),
      );
    });
  });

  group('the process answering (check 2)', () {
    late ServerSocket server;
    late Socket socket;

    setUp(() async {
      server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((s) {});
      socket = await Socket.connect(InternetAddress.loopbackIPv4, server.port);
    });

    tearDown(() async {
      socket.destroy();
      await server.close();
    });

    test('the user\'s own process passes', () {
      tomSecretsCheckClientPeer(socket, _Recorded({}));
    });

    test('a process of another user: service_untrusted peer_user', () {
      expect(
        () => tomSecretsCheckClientPeer(socket, _Recorded({}, peer: 0)),
        _fails(TomSecretsErrorKind.serviceUntrusted, 'peer_user'),
      );
    });

    test('a peer that cannot be measured: service_untrusted peer_user', () {
      expect(
        () => tomSecretsCheckClientPeer(socket, _Recorded({}, peer: null)),
        _fails(TomSecretsErrorKind.serviceUntrusted, 'peer_user'),
      );
    });
  });

  group('a node service (K-A, TSM_NODE_SERVICE=1)', () {
    const node = TomSecretsEndpoints(
      directory: '/run/tsm',
      clientSocket: '/run/tsm/client.sock',
    );
    const rootDir = (owner: 0, mode: 0x1ED, type: 'directory'); // 0755
    const rootSock = (owner: 0, mode: 0x1B6, type: 'socket'); // 0666
    void check(Map<String, TomSecretsFileFacts?> files) =>
        tomSecretsCheckNodeFiles(node, _Recorded(files));

    test('named by the environment only', () {
      expect(tomSecretsNodeService({'TSM_NODE_SERVICE': '1'}), isTrue);
      expect(tomSecretsNodeService({}), isFalse);
      expect(tomSecretsNodeService({'TSM_NODE_SERVICE': 'yes'}), isFalse);
    });

    test('root\'s folder (0755) and a socket open to all pass', () {
      check({node.directory: rootDir, node.clientSocket!: rootSock});
    });

    test('a missing folder or socket is not_running', () {
      expect(() => check({}), _fails(TomSecretsErrorKind.notRunning));
    });

    final untrusted = TomSecretsErrorKind.serviceUntrusted;
    for (final (name, dir, sock, reason) in [
      (
        'a folder of another user',
        (owner: _own, mode: 0x1ED, type: 'directory'),
        rootSock,
        'owner',
      ),
      (
        'a folder others may write',
        (owner: 0, mode: 0x1FF, type: 'directory'),
        rootSock,
        'mode',
      ),
      (
        'a socket of another user',
        rootDir,
        (owner: _own, mode: 0x1B6, type: 'socket'),
        'owner',
      ),
      (
        'a file where the socket should be',
        rootDir,
        (owner: 0, mode: 0x1B6, type: 'other'),
        'owner',
      ),
    ]) {
      test('$name is service_untrusted ($reason)', () {
        expect(
          () => check({node.directory: dir, node.clientSocket!: sock}),
          _fails(untrusted, reason),
        );
      });
    }

    test('the process answering must run as root', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((s) => s.destroy());
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        server.port,
      );
      addTearDown(socket.destroy);
      tomSecretsCheckNodePeer(socket, _Recorded({}, peer: 0));
      expect(
        () => tomSecretsCheckNodePeer(socket, _Recorded({})),
        _fails(untrusted, 'peer_user'),
      );
      expect(
        () => tomSecretsCheckNodePeer(socket, _Recorded({}, peer: null)),
        _fails(untrusted, 'peer_user'),
      );
    });
  });

  group('this OS', () {
    test('lstat reads a directory, a link and a socket themselves', () async {
      final root = Directory('ztmp/test/peer_check');
      if (root.existsSync()) root.deleteSync(recursive: true);
      root.createSync(recursive: true);
      addTearDown(() => root.deleteSync(recursive: true));
      closeToOthers(root.path, directory: true);
      final dir = tomSecretsLstat(root.path)!;
      expect(dir.type, 'directory');
      // The permission bits (a setgid directory above may add 02000).
      expect(dir.mode & 0x1FF, 0x1C0);
      expect(dir.owner, tomSecretsOwnUser());
      Link('${root.path}/link').createSync('.');
      expect(tomSecretsLstat('${root.path}/link')!.type, 'link');
      final server = await ServerSocket.bind(
        InternetAddress('${root.path}/s.sock', type: InternetAddressType.unix),
        0,
      );
      addTearDown(server.close);
      expect(tomSecretsLstat('${root.path}/s.sock')!.type, 'socket');
      expect(tomSecretsLstat('${root.path}/missing'), isNull);
    }, testOn: '!windows');

    test('the peer of a connection to this process is this user', () async {
      final root = Directory('ztmp/test/peer_check_peer');
      if (root.existsSync()) root.deleteSync(recursive: true);
      root.createSync(recursive: true);
      addTearDown(() => root.deleteSync(recursive: true));
      final Socket socket;
      final ServerSocket server;
      if (Platform.isWindows) {
        server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        server.listen((s) {});
        socket = await Socket.connect(
          InternetAddress.loopbackIPv4,
          server.port,
        );
      } else {
        final address = InternetAddress(
          '${root.path}/s.sock',
          type: InternetAddressType.unix,
        );
        server = await ServerSocket.bind(address, 0);
        server.listen((s) {});
        socket = await Socket.connect(address, 0);
      }
      addTearDown(() async {
        socket.destroy();
        await server.close();
      });
      expect(tomSecretsPeerUser(socket), isNotNull);
      expect(tomSecretsPeerUser(socket), tomSecretsOwnUser());
    });

    test('a client refuses a runtime directory open to others before it '
        'connects: nothing is sent', () async {
      final root = Directory('ztmp/test/peer_check_client')
        ..createSync(recursive: true);
      addTearDown(() => root.deleteSync(recursive: true));
      final service = await FakeService.start(
        root,
        onRequest: (c, r) => c.send(fakeValue(r['id']! as int, 'v')),
      );
      addTearDown(service.stop);
      Process.runSync('chmod', ['755', root.path]);
      final client = TomSecretsClient(
        environment: {'TSM_RUNTIME_DIR': root.path},
      );
      addTearDown(client.close);
      await expectLater(
        client.get('db.main'),
        throwsA(
          isA<TomSecretsClientException>()
              .having(
                (e) => e.kind,
                'kind',
                TomSecretsErrorKind.serviceUntrusted,
              )
              .having((e) => e.reason, 'reason', 'mode')
              .having(
                (e) => e.message,
                'message',
                contains('nothing was sent'),
              ),
        ),
      );
      expect(service.connections, 0);
      // Closed again, it is used.
      Process.runSync('chmod', ['700', root.path]);
      expect((await client.get('db.main')).text, 'v');
    }, testOn: '!windows');
  });
}
