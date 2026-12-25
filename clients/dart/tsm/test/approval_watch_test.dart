// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `tsm approvals --watch --host <host>` (protocol.md 7.5) over a fake
/// admin endpoint: the requests the host published listed as they come,
/// grouped by program, each once; answers typed in the watch sent as
/// `approvals.watch.answer`, pinned by default, folder and store only when
/// typed; the interval and the answer syntax. Demo data only.
library;

import 'dart:async';
import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

Map<String, Object?> _request(String id, String exe, List<String> refs) => {
  'approvalId': id,
  'approvalCode': 'K7QX2MBR4D',
  'since': '2026-12-04T10:00:00.000Z',
  'expires': '2026-12-04T10:15:00.000Z',
  'identity': {
    'kind': 'exe',
    'exe': exe,
    if (exe.endsWith('api')) 'exeHash': '3f2a9c1be04d7a55e1c0',
    'parent': {'exe': '/usr/lib/systemd/systemd'},
    // The systemd unit it runs in (protocol.md 7.1, tsm_vuln28).
    if (exe.endsWith('api')) 'unit': 'api.service',
  },
  'refs': refs,
};

/// A fake endpoint whose published list the test changes, recording the
/// answers sent.
final class _Endpoint {
  List<Map<String, Object?>> published = [];
  final answers = <Map<String, Object?>>[];
  int polls = 0;
  final polled = StreamController<int>.broadcast();

  Future<Map<String, Object?>> request(
    String op,
    Map<String, Object?> arguments,
  ) async {
    switch (op) {
      case 'approvals.watch':
        polled.add(++polls);
        return {'op': 'watchedApprovals', 'requests': published};
      case 'approvals.watch.answer':
        if (!published.any((r) => r['approvalId'] == arguments['approvalId'])) {
          throw TomSecretsAdminException('not_found', 'no such request');
        }
        answers.add(arguments);
        published = [
          for (final r in published)
            if (r['approvalId'] != arguments['approvalId']) r,
        ];
        return {'op': 'ok'};
    }
    throw StateError(op);
  }
}

/// Typed lines handed to the watch one by one.
final class _Keyboard {
  final _lines = StreamController<String?>();
  late final _queue = StreamIterator(_lines.stream);

  void type(String? line) => _lines.add(line);

  Future<String?> readLine() async =>
      await _queue.moveNext() ? _queue.current : null;
}

void main() {
  test('a request from a pod names the pod, its account and its image', () {
    final line = tsmWatchProgram({
      'identity': {
        'exe': '/app/api',
        'pod': {
          'cluster': 'demo',
          'namespace': 'web',
          'serviceAccount': 'web-api',
          'pod': 'web-api-7f3k',
          'podUid': '6f2a1c1e-4b0a-4f3e-9f0e-0e7d1d2b3c4d',
          'container': 'api',
          'imageDigest': 'sha256:${'a1' * 32}',
        },
      },
    });
    expect(
      line,
      startsWith(
        'pod web/web-api-7f3k (service account web-api, container api, '
        'image sha256:',
      ),
    );
    expect(line, endsWith('/app/api'));
  });

  test('new requests are listed once, grouped by program; answers are '
      'sent pinned, folder and store only when typed; q ends', () async {
    final endpoint = _Endpoint()
      ..published = [
        _request('a-1', '/opt/demo/bin/api', ['team/Api/Token']),
        _request('a-2', '/opt/demo/bin/worker', ['team/Db/Main']),
        _request('a-3', '/opt/demo/bin/api', ['team/Db/Main']),
      ];
    final keyboard = _Keyboard();
    final out = <String>[];
    final err = <String>[];
    final done = tsmWatchLoop(
      request: endpoint.request,
      out: out.add,
      err: err.add,
      readLine: keyboard.readLine,
      host: 'server1',
      interval: const Duration(milliseconds: 50),
    );
    // Two polls: the second lists nothing again.
    await endpoint.polled.stream.firstWhere((n) => n >= 2);
    expect(out.skip(1).toList(), [
      '/opt/demo/bin/api (sha256 3f2a9c1be04d), started by '
          '/usr/lib/systemd/systemd, in api.service',
      startsWith('  [1] team/Api/Token  (code K7QX2MBR4D'),
      startsWith('  [2] team/Db/Main  (code K7QX2MBR4D'),
      '/opt/demo/bin/worker, started by /usr/lib/systemd/systemd',
      startsWith('  [3] team/Db/Main  (code K7QX2MBR4D'),
    ]);
    keyboard.type('1 always');
    keyboard.type('3 folder /opt/demo/bin store');
    keyboard.type('2 once');
    keyboard.type('2 never');
    keyboard.type('9 once');
    keyboard.type('1 sometimes');
    // A request published later is listed with the next number.
    endpoint.published = [
      ...endpoint.published,
      _request('a-4', '/opt/demo/bin/cron', ['team/Mail/Smtp']),
    ];
    final polls = endpoint.polls;
    await endpoint.polled.stream.firstWhere((n) => n >= polls + 3);
    keyboard.type('q');
    expect(await done, 0);
    expect(endpoint.answers, [
      {
        'host': 'server1',
        'approvalId': 'a-1',
        'decision': 'always',
        'secret': 'ref',
        'pin': 'hash',
        'unit': true,
      },
      {
        'host': 'server1',
        'approvalId': 'a-2',
        'decision': 'folder',
        'secret': 'store',
        'folder': '/opt/demo/bin',
        'pin': 'hash',
        'unit': true,
      },
      {
        'host': 'server1',
        'approvalId': 'a-3',
        'decision': 'once',
        'secret': 'ref',
      },
    ]);
    expect(out, contains('[1] always'));
    expect(out, contains(startsWith('  [4] team/Mail/Smtp')));
    expect(err, [
      'tsm: no request [2] waits',
      'tsm: no request [9] waits',
      startsWith('tsm: N once|always'),
    ]);
  });

  test('--once lists and ends; --json prints one object a line', () async {
    final endpoint = _Endpoint()
      ..published = [
        _request('a-1', '/opt/demo/bin/api', ['team/Api/Token']),
      ];
    final out = <String>[];
    expect(
      await tsmWatchLoop(
        request: endpoint.request,
        out: out.add,
        err: (_) {},
        readLine: () async => null,
        host: 'server1',
        json: true,
        once: true,
      ),
      0,
    );
    final line = jsonDecode(out.single) as Map;
    expect(line['number'], 1);
    expect(line['host'], 'server1');
    expect(line['approvalId'], 'a-1');
    endpoint.published = [];
    out.clear();
    await tsmWatchLoop(
      request: endpoint.request,
      out: out.add,
      err: (_) {},
      readLine: () async => null,
      host: 'server1',
      once: true,
    );
    expect(out, ['no request waits on server1']);
  });

  test('the end of the input ends the watch', () async {
    final endpoint = _Endpoint();
    expect(
      await tsmWatchLoop(
        request: endpoint.request,
        out: (_) {},
        err: (_) {},
        readLine: () async => null,
        host: 'server1',
      ),
      0,
    );
  });

  test('the answer syntax', () {
    expect(tsmParseWatchAnswer('2 confirm all nopin')?.answer, {
      'decision': 'confirm',
      'secret': 'all',
      'pin': 'off',
      'unit': true,
    });
    // Pinned to the program's systemd unit unless nounit says otherwise
    // (tsm_vuln28).
    expect(tsmParseWatchAnswer('1 always nounit')?.answer, {
      'decision': 'always',
      'secret': 'ref',
      'pin': 'hash',
    });
    // For every member of the host's server group (protocol.md 6.28); a
    // one-time answer writes no grant.
    expect(tsmParseWatchAnswer('3 always group')?.answer, {
      'decision': 'always',
      'secret': 'ref',
      'pin': 'hash',
      'unit': true,
      'forGroup': true,
    });
    expect(tsmParseWatchAnswer('3 once group')?.answer, {
      'decision': 'once',
      'secret': 'ref',
    });
    expect(tsmParseWatchAnswer('4 never')?.answer, {
      'decision': 'never',
      'secret': 'ref',
    });
    for (final bad in ['', '1', 'x once', '1 folder', '1 once maybe']) {
      expect(tsmParseWatchAnswer(bad), isNull, reason: bad);
    }
  });

  test('the interval: 15s by default, 5s to 5m', () {
    expect(tsmWatchIntervalOf(null), const Duration(seconds: 15));
    expect(tsmWatchIntervalOf('30'), const Duration(seconds: 30));
    expect(tsmWatchIntervalOf('1m'), const Duration(minutes: 1));
    for (final bad in ['4s', '6m', 'soon']) {
      expect(() => tsmWatchIntervalOf(bad), throwsA(isA<TsmFailure>()));
    }
  });
}
