// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The grant filter model (protocol.md 6.5): every criterion on its own and
/// together, the kinds and programs read from subjects, the stores from
/// secrets, address ranges, and the filter's JSON both ways. Demo grants
/// only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

final _now = DateTime.utc(2026, 12, 5);

TomSecretsGrantInfo _grant(
  String id, {
  String host = 'mbp',
  required String subject,
  String secret = 'primary/Db/Main',
  String decision = 'allow',
  String? approver = 'mbp',
  DateTime? created,
  DateTime? expires,
  DateTime? lastUsed,
  Object? pin,
  bool? pinHolds,
}) => TomSecretsGrantInfo({
  'id': id,
  'host': host,
  'subject': subject,
  'secret': secret,
  'decision': decision,
  'approver': ?approver,
  'created': (created ?? DateTime.utc(2026, 1, 1)).toIso8601String(),
  if (expires != null) 'expires': expires.toIso8601String(),
  if (lastUsed != null) 'lastUsed': lastUsed.toIso8601String(),
  'pin': ?pin,
  'pinHolds': ?pinHolds,
});

final _grants = [
  _grant(
    'run',
    subject:
        'tsm-run /opt/tsm/bin/tsm => /home/demo/app => /home/demo/app/deploy.sh '
        '=> run --map X=team/Api/Token -- deploy',
    secret: 'team/Api/Token',
    lastUsed: DateTime.utc(2026, 11, 30),
    pin: 'hash',
    pinHolds: true,
  ),
  _grant(
    'get',
    host: 'bigbeast',
    subject: 'tsm-get /bin/zsh => /home/demo/bin/backup.sh => /opt/tsm/bin/tsm',
    secret: 'store team',
    approver: 'legion',
    created: DateTime.utc(2025, 3, 1),
    expires: DateTime.utc(2026, 12, 20),
  ),
  _grant(
    'git',
    subject:
        'exe-from-chain /bin/zsh => /usr/bin/git => /opt/tsm/bin/git-credential-tsm',
    secret: 'primary/Git/github.com',
    decision: 'confirm',
    lastUsed: DateTime.utc(2026, 4, 1),
  ),
  _grant(
    'browser',
    subject:
        'exe-from-extension chromium:abcdef /usr/bin/chromium => /opt/tsm/bin/tsm-browser-host',
    secret: 'all',
  ),
  _grant(
    'py',
    host: 'bigbeast',
    subject: 'script /usr/bin/python3 /srv/app/manage.py',
    secret: 'primary/Db/Main',
    pin: 'hash',
    pinHolds: false,
  ),
  _grant(
    'ssh',
    subject: 'exe /usr/bin/ssh',
    secret: 'ssh-key host SHA256:abc forward primary/Ssh/Deploy',
    decision: 'never',
  ),
  _grant('folder', subject: 'folder /home/demo/work /usr/bin/node'),
  _grant('token', subject: 'exe-token /usr/bin/code 0123abcd'),
];

final _devices = {
  'mbp': const TomSecretsGrantDevice(
    'mbp',
    addresses: ['192.168.1.10', '10.8.0.2'],
    labels: ['laptop'],
  ),
  'bigbeast': const TomSecretsGrantDevice(
    'bigbeast',
    addresses: ['10.8.0.6', 'fd00:8::6'],
    labels: ['prod', 'server'],
  ),
};

List<String> _ids(TomSecretsGrantFilter f) => [
  for (final g in f.select(_grants, devices: _devices, now: _now)) g.id,
];

void main() {
  test('the kinds read from subjects and secrets', () {
    expect(
      {for (final g in _grants) g.id: g.kind.id},
      {
        'run': 'tsm-run',
        'get': 'tsm-get',
        'git': 'helper',
        'browser': 'browser',
        'py': 'script',
        'ssh': 'ssh-agent',
        'folder': 'folder',
        'token': 'client-token',
      },
    );
    expect(
      tomSecretsGrantKindOf('exe-from /usr/bin/git => /usr/bin/ssh', 'all'),
      TomSecretsGrantKind.program,
    );
  });

  test('the programs a subject names, the stores a secret names', () {
    expect(_grants[0].programs, [
      '/opt/tsm/bin/tsm',
      '/home/demo/app',
      '/home/demo/app/deploy.sh',
    ]);
    expect(_grants[1].programs, [
      '/bin/zsh',
      '/home/demo/bin/backup.sh',
      '/opt/tsm/bin/tsm',
    ]);
    expect(_grants[3].programs, [
      '/usr/bin/chromium',
      '/opt/tsm/bin/tsm-browser-host',
    ]);
    expect(_grants[4].programs, ['/usr/bin/python3', '/srv/app/manage.py']);
    expect(_grants[6].programs, ['/home/demo/work', '/usr/bin/node']);
    expect(_grants[7].programs, ['/usr/bin/code']);
    expect(
      [for (final g in _grants) g.store],
      [
        'team',
        'team',
        'primary',
        null,
        'primary',
        'primary',
        'primary',
        'primary',
      ],
    );
  });

  test('each criterion', () {
    expect(_ids(const TomSecretsGrantFilter()), hasLength(_grants.length));
    expect(_ids(const TomSecretsGrantFilter(hosts: {'bigbeast'})), [
      'get',
      'py',
    ]);
    expect(_ids(const TomSecretsGrantFilter(hostsIn: ['10.8.0.0/24'])), [
      for (final g in _grants) g.id,
    ]);
    expect(_ids(const TomSecretsGrantFilter(hostsIn: ['192.168.1.0/24'])), [
      'run',
      'git',
      'browser',
      'ssh',
      'folder',
      'token',
    ]);
    expect(_ids(const TomSecretsGrantFilter(hostsIn: ['fd00::/16'])), [
      'get',
      'py',
    ]);
    expect(_ids(const TomSecretsGrantFilter(labels: {'prod'})), ['get', 'py']);
    expect(
      _ids(
        const TomSecretsGrantFilter(
          kinds: {TomSecretsGrantKind.tsmRun, TomSecretsGrantKind.tsmGet},
        ),
      ),
      ['run', 'get'],
    );
    expect(_ids(const TomSecretsGrantFilter(program: '/home/demo/')), [
      'run',
      'get',
      'folder',
    ]);
    expect(_ids(const TomSecretsGrantFilter(program: '/usr/bin/git')), ['git']);
    expect(_ids(const TomSecretsGrantFilter(secret: 'all')), ['browser']);
    expect(_ids(const TomSecretsGrantFilter(store: 'team')), ['run', 'get']);
    expect(_ids(const TomSecretsGrantFilter(decisions: {'confirm', 'never'})), [
      'git',
      'ssh',
    ]);
    expect(_ids(const TomSecretsGrantFilter(approver: 'legion')), ['get']);
    expect(
      _ids(TomSecretsGrantFilter(createdBefore: DateTime.utc(2025, 12, 1))),
      ['get'],
    );
    expect(_ids(TomSecretsGrantFilter(unusedSince: DateTime.utc(2026, 6, 1))), [
      'get',
      'git',
      'browser',
      'py',
      'ssh',
      'folder',
      'token',
    ]);
    expect(_ids(const TomSecretsGrantFilter(neverUsed: true)), [
      'get',
      'browser',
      'py',
      'ssh',
      'folder',
      'token',
    ]);
    expect(
      _ids(const TomSecretsGrantFilter(expiringWithin: Duration(days: 30))),
      ['get'],
    );
    expect(_ids(const TomSecretsGrantFilter(pinned: true)), ['run', 'py']);
    expect(_ids(const TomSecretsGrantFilter(pinBroken: true)), ['py']);
    expect(_ids(const TomSecretsGrantFilter(text: 'MANAGE')), ['py']);
  });

  test('criteria together all hold; a device without addresses is in no '
      'range', () {
    expect(
      _ids(
        const TomSecretsGrantFilter(
          labels: {'server'},
          kinds: {TomSecretsGrantKind.script},
        ),
      ),
      ['py'],
    );
    expect(
      TomSecretsGrantFilter(
        hostsIn: const ['10.0.0.0/8'],
      ).select(_grants, now: _now),
      isEmpty,
    );
  });

  test('address ranges: IPv4, IPv6, a bare address, a zone; refused when '
      'they do not read', () {
    expect(tomSecretsAddressInRange('10.8.0.6', '10.8.0.0/24'), isTrue);
    expect(tomSecretsAddressInRange('10.8.1.6', '10.8.0.0/24'), isFalse);
    expect(tomSecretsAddressInRange('10.8.0.6', '10.8.0.6'), isTrue);
    expect(tomSecretsAddressInRange('10.8.0.6', '0.0.0.0/0'), isTrue);
    expect(tomSecretsAddressInRange('fe80::1%en0', 'fe80::/10'), isTrue);
    expect(tomSecretsAddressInRange('10.8.0.6', 'fd00::/8'), isFalse);
    expect(tomSecretsIsAddressRange('10.8.0.0/33'), isFalse);
    expect(tomSecretsIsAddressRange('nas'), isFalse);
    expect(tomSecretsIsAddressRange('fd00::/8'), isTrue);
    expect(
      () => tomSecretsAddressInRange('10.0.0.1', 'x/8'),
      throwsFormatException,
    );
  });

  test('the filter as JSON both ways; a criterion that does not read is '
      'refused', () {
    final f = TomSecretsGrantFilter(
      hosts: const {'mbp', 'bigbeast'},
      hostsIn: const ['10.8.0.0/24'],
      labels: const {'prod'},
      kinds: const {TomSecretsGrantKind.tsmGet},
      program: '/opt/',
      secret: 'all',
      store: 'team',
      decisions: const {'allow'},
      approver: 'mbp',
      createdBefore: DateTime.utc(2026),
      unusedSince: DateTime.utc(2026, 6),
      neverUsed: true,
      expiringWithin: const Duration(days: 30),
      pinned: false,
      pinBroken: true,
      text: 'deploy',
    );
    final back = TomSecretsGrantFilter.fromJson(f.toJson());
    expect(back.toJson(), f.toJson());
    expect(const TomSecretsGrantFilter().isEmpty, isTrue);
    expect(f.needsDevices, isTrue);
    for (final bad in [
      {
        'kinds': ['nonsense'],
      },
      {
        'hostsIn': ['10.0.0.0/99'],
      },
      {
        'decisions': ['maybe'],
      },
      {'createdBefore': 'yesterday'},
      {'expiringWithinDays': -1},
      {'hosts': 'mbp'},
    ]) {
      expect(
        () => TomSecretsGrantFilter.fromJson(bad),
        throwsFormatException,
        reason: '$bad',
      );
    }
  });
}
