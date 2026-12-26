// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Who answers a client (protocol.md 3.3): the judgement of recorded facts,
// the parsers of the OS tools' recorded output (lsof on macOS, ss and
// /proc on Linux, netstat, tasklist and whoami on an English and a German
// Windows), and a real endpoint on this OS: a runtime directory open to
// others is refused with nothing sent, the user's own one is used. Demo
// data only.

import * as assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import * as net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

import { errorKindFromWire } from '../src/errors';
import { decodePayload, FrameReader, jsonFrame, maxRequestPayload, type Message } from '../src/frames';
import { SecretsClient, SecretsError, systemClientInspector, type ClientInspector } from '../src/index';
import {
  checkClientFiles,
  checkClientPeer,
  checkNodeFiles,
  checkNodePeer,
  csvFields,
  linuxPeerFromSs,
  macosPeerFromLsof,
  peerNotHeld,
  peerOutOfSight,
  judgeFile,
  lsofHolders,
  lsofPeerAddress,
  netstatOwner,
  nodeService,
  nodeUser,
  parseSs,
  peerIsOwn,
  procStatusUid,
  tasklistUser,
  whoamiSid,
  windowsOwnSid,
  windowsOwnUser,
  windowsPeerUser,
  windowsServiceName,
  type FileFacts,
  type PeerReading,
} from '../src/peer_check';

const dirs: string[] = [];
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), 'tsmpc'));
  dirs.push(d);
  return d;
}

function untrusted(reason: string) {
  return (e: unknown) =>
    e instanceof SecretsError &&
    e.kind === 'service_untrusted' &&
    e.reason === reason &&
    e.message.endsWith('nothing was sent');
}

// ── The judgement ──────────────────────────────────────────────────────────

test('judgeFile: type, owner and mode', () => {
  const dir = (owner: number, mode: number, type: FileFacts['type'] = 'directory'): FileFacts => ({ owner, mode, type });
  assert.equal(judgeFile('runtime directory', dir(501, 0o700), 'directory', 501), undefined);
  assert.equal(judgeFile('client socket', dir(501, 0o600, 'socket'), 'socket', 501), undefined);
  assert.equal(judgeFile('runtime directory', dir(501, 0o755), 'directory', 501)?.reason, 'mode');
  assert.equal(judgeFile('runtime directory', dir(501, 0o710), 'directory', 501)?.reason, 'mode');
  assert.equal(judgeFile('runtime directory', dir(501, 0o701), 'directory', 501)?.reason, 'mode');
  assert.equal(judgeFile('runtime directory', dir(0, 0o700), 'directory', 501)?.reason, 'owner');
  assert.equal(judgeFile('runtime directory', dir(501, 0o700, 'link'), 'directory', 501)?.reason, 'owner');
  assert.equal(judgeFile('client socket', dir(501, 0o600, 'file'), 'socket', 501)?.reason, 'owner');
  assert.equal(judgeFile('client socket', undefined, 'socket', 501)?.reason, 'owner');
  assert.equal(judgeFile('client socket', dir(501, 0o600, 'socket'), 'socket', undefined)?.reason, 'owner');
  // Another owner is named before an open mode.
  assert.equal(judgeFile('runtime directory', dir(0, 0o777), 'directory', 501)?.reason, 'owner');
});

function factsInspector(
  files: Record<string, FileFacts | 'unreadable'>,
  peer: number | string | undefined = 501,
): ClientInspector {
  return {
    exists: (p) => p in files,
    lstat: (p) => {
      const f = files[p];
      return f === undefined || f === 'unreadable' ? undefined : f;
    },
    ownUser: () => 501,
    peerUser: () => peer,
  };
}

test('checkClientFiles: missing is not_running, the rest service_untrusted', () => {
  const ok: FileFacts = { owner: 501, mode: 0o700, type: 'directory' };
  const sock: FileFacts = { owner: 501, mode: 0o600, type: 'socket' };
  checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': ok, '/r/client.sock': sock }));
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({})),
    (e: unknown) => e instanceof SecretsError && e.kind === 'not_running',
  );
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': ok })),
    (e: unknown) => e instanceof SecretsError && e.kind === 'not_running',
  );
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': { ...ok, mode: 0o755 }, '/r/client.sock': sock })),
    untrusted('mode'),
  );
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': ok, '/r/client.sock': { ...sock, mode: 0o666 } })),
    untrusted('mode'),
  );
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': ok, '/r/client.sock': { ...sock, owner: 0 } })),
    untrusted('owner'),
  );
  assert.throws(
    () => checkClientFiles('/r', '/r/client.sock', factsInspector({ '/r': 'unreadable', '/r/client.sock': sock })),
    untrusted('owner'),
  );
});

test('checkClientPeer: only the own user passes; unmeasured fails', async () => {
  const socket = new net.Socket();
  await checkClientPeer(socket, factsInspector({}, 501));
  await assert.rejects(checkClientPeer(socket, factsInspector({}, 0)), untrusted('peer_user'));
  await assert.rejects(checkClientPeer(socket, { ...factsInspector({}), peerUser: () => undefined }), untrusted('peer_user'));
  const throwing: ClientInspector = { ...factsInspector({}), peerUser: () => { throw new Error('demo'); } };
  await assert.rejects(checkClientPeer(socket, throwing), untrusted('peer_user'));
  // Windows users compare without case.
  await checkClientPeer(socket, { ...factsInspector({}), ownUser: () => 'demo-pc\\alex', peerUser: () => 'DEMO-PC\\Alex' });
  socket.destroy();
});

/**
 * A clock that a sleep moves on, and an inspector reading [readings] one
 * after the other (the last one again once they run out).
 */
function readingsOf(readings: readonly (() => PeerReading)[], own: number) {
  let clock = 0;
  const slept: number[] = [];
  let taken = 0;
  const inspector: ClientInspector = {
    ...factsInspector({}),
    ownUser: () => own,
    peerUser: () => readings[Math.min(taken++, readings.length - 1)]!(),
  };
  const wait = {
    now: () => clock,
    sleep: async (ms: number) => {
      slept.push(ms);
      clock += ms;
    },
  };
  return { inspector, wait, slept, taken: () => taken };
}

test('checkClientPeer: a peer not yet accepted is read again (macOS lsof)', async () => {
  // The first reading: the service has not accepted yet, no process of the
  // user holds the peer address 0xa1b086237fe2866c.
  const before = lsofUser.replace('p92246\nu501\nf0\nd0x8cb75bc47cff2daf\nf12\nd0xd02e00b5aa82878b\nf13\nd0xa1b086237fe2866c\n', '');
  assert.equal(macosPeerFromLsof(lsofOwn, before, 13, 501), peerNotHeld);
  const r = readingsOf([
    () => macosPeerFromLsof(lsofOwn, before, 13, 501),
    () => macosPeerFromLsof(lsofOwn, lsofUser, 13, 501),
  ], 501);
  await checkClientPeer(new net.Socket(), r.inspector, r.wait);
  assert.equal(r.taken(), 2);
  assert.deepEqual(r.slept, [20]);
});

test('checkClientPeer: a peer not yet accepted is read again (Linux ss)', async () => {
  const before = [
    'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'u_str ESTAB 0      0      /run/user/1000/tsm/client.sock 48213 * 48212',
    'u_str ESTAB 0      0      * 48212 * 48213 users:(("node",pid=2290,fd=21))',
  ].join('\n');
  const status = (uid: number) => (path: string) =>
    path === '/proc/2107/status' ? `Name:\ttsm\nUid:\t${uid}\t${uid}\t${uid}\t${uid}\n` : undefined;
  assert.equal(linuxPeerFromSs(before, '48212', status(1000)), peerNotHeld);
  assert.equal(linuxPeerFromSs(ssOutput, '48212', status(1000)), 1000);
  assert.equal(linuxPeerFromSs(ssOutput, '48212', () => undefined), undefined);
  assert.equal(linuxPeerFromSs(ssOutput, '99999', status(1000)), undefined);
  // The other end in no row: another network namespace's.
  const unseen = before.split('\n').filter((l) => !l.includes('client.sock')).join('\n');
  assert.equal(linuxPeerFromSs(unseen, '48212', status(1000)), peerOutOfSight);
  const hidden = readingsOf([() => peerOutOfSight], 1000);
  await assert.rejects(checkClientPeer(new net.Socket(), hidden.inspector, hidden.wait), untrusted('peer_user'));
  const r = readingsOf([
    () => linuxPeerFromSs(before, '48212', status(1000)),
    () => linuxPeerFromSs(before, '48212', status(1000)),
    () => linuxPeerFromSs(ssOutput, '48212', status(1000)),
  ], 1000);
  await checkClientPeer(new net.Socket(), r.inspector, r.wait);
  assert.equal(r.taken(), 3);
  assert.deepEqual(r.slept, [20, 40]);

  // A holder of another user is refused at once, without reading again.
  const other = readingsOf([() => linuxPeerFromSs(ssOutput, '48212', status(0))], 1000);
  await assert.rejects(checkClientPeer(new net.Socket(), other.inspector, other.wait), untrusted('peer_user'));
  assert.equal(other.taken(), 1);
  assert.deepEqual(other.slept, []);
});

test('checkClientPeer: a holder that never appears is refused after the bound', async () => {
  const r = readingsOf([() => peerNotHeld], 501);
  await assert.rejects(
    checkClientPeer(new net.Socket(), r.inspector, r.wait),
    (e: unknown) => untrusted('peer_user')(e) && (e as Error).message.includes('no process of this user'),
  );
  // 20 + 40 + 80 + 160 + 320 = 620 ms; the next 640 would pass 1000 ms.
  assert.deepEqual(r.slept, [20, 40, 80, 160, 320]);
  assert.equal(r.taken(), 6);
  // A smaller bound, and the real timers (the event loop stays free).
  let ticks = 0;
  const timer = setInterval(() => ticks++, 5);
  const started = Date.now();
  await assert.rejects(
    checkClientPeer(new net.Socket(), { ...factsInspector({}), peerUser: () => peerNotHeld }, { budgetMs: 200 }),
    untrusted('peer_user'),
  );
  clearInterval(timer);
  const took = Date.now() - started;
  // At least the first sleep, and within the budget: the readings' own time
  // counts towards it, so under load fewer sleeps fit (20 + 40 + 80 = 140
  // ms when the readings take none).
  assert.ok(took >= 20 && took < 400, `took ${took} ms`);
  assert.ok(ticks > 5, `the event loop ran ${ticks} ticks`);
});

// ── A node service (K-A) ───────────────────────────────────────────────────

test('a node service is root\'s: a folder only root writes, a socket of root\'s', () => {
  const node: Record<string, FileFacts | 'unreadable'> = {
    '/r': { owner: 0, mode: 0o755, type: 'directory' },
    '/r/client.sock': { owner: 0, mode: 0o666, type: 'socket' },
  };
  checkNodeFiles('/r', '/r/client.sock', factsInspector(node));
  // The user's own folder is not a node service's.
  assert.throws(
    () => checkNodeFiles('/r', '/r/client.sock', factsInspector({
      '/r': { owner: 501, mode: 0o700, type: 'directory' },
      '/r/client.sock': { owner: 501, mode: 0o600, type: 'socket' },
    })),
    untrusted('owner'),
  );
  const cases: [string, FileFacts | 'unreadable', string][] = [
    ['/r', { owner: 1000, mode: 0o700, type: 'directory' }, 'owner'],
    ['/r', { owner: 0, mode: 0o775, type: 'directory' }, 'mode'],
    ['/r', { owner: 0, mode: 0o757, type: 'directory' }, 'mode'],
    ['/r', { owner: 0, mode: 0o777, type: 'link' }, 'owner'],
    ['/r', 'unreadable', 'owner'],
    ['/r/client.sock', { owner: 1000, mode: 0o666, type: 'socket' }, 'owner'],
    ['/r/client.sock', { owner: 0, mode: 0o666, type: 'file' }, 'owner'],
  ];
  for (const [path, facts, reason] of cases) {
    assert.throws(
      () => checkNodeFiles('/r', '/r/client.sock', factsInspector({ ...node, [path]: facts })),
      untrusted(reason),
      `${path} ${JSON.stringify(facts)}`,
    );
  }
  assert.throws(
    () => checkNodeFiles('/r', '/r/client.sock', factsInspector({ '/r': node['/r']! })),
    (e: unknown) => e instanceof SecretsError && e.kind === 'not_running',
  );
  assert.ok(nodeService({ TSM_NODE_SERVICE: '1' }));
  assert.ok(!nodeService({ TSM_NODE_SERVICE: 'yes' }));
  assert.ok(!nodeService({ TSM_NODE_SERVICE: '' }));
  assert.ok(!nodeService({}));
});

test('a node service answers as root; a peer out of sight passes (Node.js only)', async () => {
  const socket = new net.Socket();
  const fast = { now: () => 0, sleep: async () => undefined, budgetMs: 0 };
  await checkNodePeer(socket, factsInspector({}, 0), fast);
  await assert.rejects(
    checkNodePeer(socket, factsInspector({}, 1000), fast),
    (e: unknown) => untrusted('peer_user')(e) && (e as Error).message.includes('not as root'),
  );
  // A node service in the node's namespaces: the tools in the pod do not
  // see its end, and check 1 stands for it.
  await checkNodePeer(socket, { ...factsInspector({}), peerUser: () => peerOutOfSight }, fast);
  await checkNodePeer(socket, { ...factsInspector({}), peerUser: () => undefined }, fast);
  await checkNodePeer(socket, { ...factsInspector({}), peerUser: () => { throw new Error('demo'); } }, fast);
  // nodePeerUser, when the inspector has it, is read instead of peerUser.
  await checkNodePeer(socket, { ...factsInspector({}, 1000), nodePeerUser: () => 0 }, fast);
  await assert.rejects(
    checkNodePeer(socket, { ...factsInspector({}, 0), nodePeerUser: () => 1000 }, fast),
    untrusted('peer_user'),
  );
  // Right after connect the service has not accepted yet: no holder, then
  // the holder, of another user, is read again and refused.
  const late = readingsOf([() => peerNotHeld, () => 65534], 0);
  await assert.rejects(checkNodePeer(socket, late.inspector, late.wait), untrusted('peer_user'));
  assert.equal(late.taken(), 2);
  // Seen but never held within the budget: refused once it is spent.
  const unheld = readingsOf([() => peerNotHeld], 0);
  await assert.rejects(
    checkNodePeer(socket, unheld.inspector, unheld.wait),
    (e: unknown) => untrusted('peer_user')(e) && (e as Error).message.includes('no process holds'),
  );
  assert.ok(unheld.slept.reduce((a, b) => a + b, 0) <= 1000);
  assert.ok(unheld.taken() > 1);
  // Out of sight (a pod): passes at once, without reading again.
  const pod = readingsOf([() => peerOutOfSight], 0);
  await checkNodePeer(socket, pod.inspector, pod.wait);
  assert.equal(pod.taken(), 1);
  // The user's own check still refuses a process not found.
  const notFound = readingsOf([() => peerNotHeld], 501);
  await assert.rejects(checkClientPeer(socket, notFound.inspector, notFound.wait), untrusted('peer_user'));
  // Holders: one found that is not root's is never passed over.
  assert.equal(nodeUser([0, 0]), 0);
  assert.equal(nodeUser([0, 1000]), 1000);
  assert.equal(nodeUser([undefined, 1000]), 1000);
  assert.equal(nodeUser([undefined, 0]), 0);
  assert.equal(nodeUser([undefined]), undefined);
  assert.equal(nodeUser([]), undefined);
  socket.destroy();
});

test('a node service: the client checks root\'s files and process, nothing else is sent first', { skip: process.platform === 'win32' }, async () => {
  const dir = scratch();
  chmodSync(dir, 0o700);
  const service = await serve(dir);
  const asRoot = (f: FileFacts | undefined): FileFacts | undefined => (f === undefined ? undefined : { ...f, owner: 0 });
  try {
    // The user's own folder is no node service's.
    await assert.rejects(
      new SecretsClient({ environment: { TSM_RUNTIME_DIR: dir, TSM_NODE_SERVICE: '1' } }).open(),
      untrusted('owner'),
    );
    // Root's files (as measured), a process out of sight: accepted.
    const client = new SecretsClient({
      environment: { TSM_RUNTIME_DIR: dir, TSM_NODE_SERVICE: '1' },
      inspector: {
        ...systemClientInspector,
        lstat: (p) => asRoot(systemClientInspector.lstat(p)),
        nodePeerUser: () => peerOutOfSight,
      },
    });
    await client.open();
    assert.equal(service.received[0]!['op'], 'hello');
    client.close();
    // Root's files, a process of another user found: refused before hello.
    const before = service.received.length;
    const refused = new SecretsClient({
      environment: { TSM_RUNTIME_DIR: dir, TSM_NODE_SERVICE: '1' },
      inspector: {
        ...systemClientInspector,
        lstat: (p) => asRoot(systemClientInspector.lstat(p)),
        nodePeerUser: () => 1000,
      },
    });
    await assert.rejects(refused.open(), untrusted('peer_user'));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(service.received.length, before);
  } finally {
    await service.close();
  }
});

test('service_untrusted is never read from the wire', () => {
  assert.equal(errorKindFromWire('service_untrusted'), 'internal');
  assert.equal(errorKindFromWire('not_running'), 'internal');
  assert.equal(SecretsError.fromError({ kind: 'service_untrusted', message: 'x', details: { reason: 'mode' } }).kind, 'internal');
});

// ── macOS: lsof ────────────────────────────────────────────────────────────

// `lsof -n -a -U -p <client pid> -F fdn`, recorded on macOS 15.
const lsofOwn = [
  'p92204',
  'f0', 'd0xec8c32a47315e81a', 'n->0xf4062c3dd548ac65',
  'f12', 'd0x2b336cbb1019572e', 'n->0x8cb75bc47cff2daf',
  'f13', 'd0x97fb96b0ac2b3b23', 'n->0xa1b086237fe2866c',
  'f14', 'd0xd5b798d1fdec2db2', 'n/var/folders/demo/T/tsm/client.sock',
  '',
].join('\n');

// `lsof -n -a -U -u 501 -F pufd`, recorded on macOS 15 (shortened).
const lsofUser = [
  'p239', 'u501', 'f7', 'd0x83dd57bb4288f8c2', 'f8', 'd0xd83acd152d2cc2ed',
  'p92204', 'u501', 'f13', 'd0x97fb96b0ac2b3b23',
  'p92246', 'u501', 'f0', 'd0x8cb75bc47cff2daf', 'f12', 'd0xd02e00b5aa82878b', 'f13', 'd0xa1b086237fe2866c',
  'p92334', 'u501', 'f3', 'd0x5f707334092f1b0a',
  '',
].join('\n');

test('lsof: the peer address of the client fd, and who holds it', () => {
  assert.equal(lsofPeerAddress(lsofOwn, 13), '0xa1b086237fe2866c');
  assert.equal(lsofPeerAddress(lsofOwn, 14), undefined); // a path, no peer
  assert.equal(lsofPeerAddress(lsofOwn, 99), undefined);
  assert.equal(lsofPeerAddress('', 13), undefined);
  assert.deepEqual(lsofHolders(lsofUser, '0xa1b086237fe2866c'), [{ pid: 92246, uid: 501 }]);
  assert.deepEqual(lsofHolders(lsofUser, '0x1111111111111111'), []);
  // A socket shared by a parent and a child is held twice.
  assert.deepEqual(
    lsofHolders('p1\nu501\nf3\nd0xabc\np2\nu501\nf4\nd0xabc\nf5\nd0xabc\n', '0xabc'),
    [{ pid: 1, uid: 501 }, { pid: 2, uid: 501 }],
  );
});

// ── Linux: ss and /proc ────────────────────────────────────────────────────

// `ss -xpn` (iproute2 6.x) as user 1000: the service's accepted socket
// (inode 48213, holding /run/user/1000/tsm/client.sock), the client's
// (48212), a pair whose peer is another user's process (no users shown),
// and a socket held by two processes.
const ssOutput = [
  'Netid State Recv-Q Send-Q                     Local Address:Port      Peer Address:Port Process                                    ',
  'u_str ESTAB 0      0      /run/user/1000/tsm/client.sock 48213            * 48212 users:(("tsm",pid=2107,fd=12))           ',
  'u_str ESTAB 0      0                                     * 48212            * 48213 users:(("node",pid=2290,fd=21))          ',
  'u_str ESTAB 0      0                                     * 50001            * 50002 users:(("node",pid=2290,fd=22))          ',
  'u_str ESTAB 0      0       /tmp/tsm-1000/client.sock 50002            * 50001                                              ',
  'u_dgr ESTAB 0      0                                     * 30551            * 7012  users:(("Web Content",pid=3001,fd=4),("Web Content",pid=3002,fd=4))',
  '',
].join('\n');

test('ss: inodes, peers and processes', () => {
  const rows = parseSs(ssOutput);
  assert.deepEqual(rows, [
    { inode: '48213', peer: '48212', pids: [2107] },
    { inode: '48212', peer: '48213', pids: [2290] },
    { inode: '50001', peer: '50002', pids: [2290] },
    { inode: '50002', peer: '50001', pids: [] },
    { inode: '30551', peer: '7012', pids: [3001, 3002] },
  ]);
});

test('ss: a path with a space, rows wrapped onto a second line, no Netid column', () => {
  const wrapped = [
    'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'u_str ESTAB 0      0      /home/demo/my runtime/client.sock 777 * 778',
    '        users:(("tsm",pid=41,fd=9))',
    'u_str ESTAB 0      0      * 778 * 777',
    '        users:(("node",pid=42,fd=20))',
  ].join('\n');
  assert.deepEqual(parseSs(wrapped), [
    { inode: '777', peer: '778', pids: [41] },
    { inode: '778', peer: '777', pids: [42] },
  ]);
  const noNetid = [
    'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'ESTAB 0      0      /run/user/1000/tsm/client.sock 61 * 62 users:(("tsm",pid=7,fd=5))',
    'ESTAB 0      0      * 62 * 61 users:(("node",pid=8,fd=6))',
  ].join('\n');
  assert.deepEqual(parseSs(noNetid), [
    { inode: '61', peer: '62', pids: [7] },
    { inode: '62', peer: '61', pids: [8] },
  ]);
  assert.deepEqual(parseSs(''), []);
});

test('/proc/<pid>/status: the real uid', () => {
  const status = 'Name:\ttsm\nUmask:\t0077\nState:\tS (sleeping)\nTgid:\t2107\nPid:\t2107\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n';
  assert.equal(procStatusUid(status), 1000);
  assert.equal(procStatusUid('Uid:\t0\t1000\t0\t0\n'), 0);
  assert.equal(procStatusUid('Name:\tx\n'), undefined);
});

// ── Windows: netstat, tasklist, whoami ─────────────────────────────────────

const netstatEnglish = [
  '',
  'Active Connections',
  '',
  '  Proto  Local Address          Foreign Address        State           PID',
  '  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032',
  '  TCP    127.0.0.1:49712        0.0.0.0:0              LISTENING       6120',
  '  TCP    127.0.0.1:49712        127.0.0.1:52344        ESTABLISHED     6120',
  '  TCP    127.0.0.1:52344        127.0.0.1:49712        ESTABLISHED     7348',
  '  TCP    127.0.0.1:135          127.0.0.1:52350        ESTABLISHED     1032',
  '',
].join('\r\n');

const netstatGerman = [
  '',
  'Aktive Verbindungen',
  '',
  '  Proto  Lokale Adresse         Remoteadresse          Status           PID',
  '  TCP    0.0.0.0:135            0.0.0.0:0              ABHÖREN          1032',
  '  TCP    127.0.0.1:49712        127.0.0.1:52344        HERGESTELLT      6120',
  '  TCP    127.0.0.1:52344        127.0.0.1:49712        HERGESTELLT      7348',
  '',
].join('\r\n');

test('netstat: the owner of the service end, in English and German', () => {
  assert.equal(netstatOwner(netstatEnglish, 49712, 52344), 6120);
  assert.equal(netstatOwner(netstatEnglish, 52344, 49712), 7348);
  assert.equal(netstatOwner(netstatEnglish, 135, 52350), 1032);
  assert.equal(netstatOwner(netstatEnglish, 49712, 1), undefined);
  assert.equal(netstatOwner(netstatGerman, 49712, 52344), 6120);
  assert.equal(netstatOwner('', 49712, 52344), undefined);
});

test('tasklist: the user of a process, in English and German', () => {
  assert.equal(
    tasklistUser('"tsm.exe","6120","Console","1","24,312 K","Running","DEMO-PC\\alex","0:00:02","N/A"\r\n'),
    'DEMO-PC\\alex',
  );
  assert.equal(
    tasklistUser('"tsm.exe","6120","Console","1","24.312 K","Wird ausgeführt","DEMO-PC\\alex","0:00:02","Nicht zutreffend"\r\n'),
    'DEMO-PC\\alex',
  );
  // Another user's process: its user is not shown.
  assert.equal(tasklistUser('"svchost.exe","1032","Services","0","12,004 K","Unknown","N/A","0:00:10","N/A"\r\n'), undefined);
  assert.equal(
    tasklistUser('"svchost.exe","1032","Services","0","12.004 K","Unbekannt","NT-AUTORITÄT\\Netzwerkdienst","0:00:10","Nicht zutreffend"\r\n'),
    'NT-AUTORITÄT\\Netzwerkdienst',
  );
  assert.equal(tasklistUser('INFO: No tasks are running which match the specified criteria.\r\n'), undefined);
  assert.equal(tasklistUser('INFORMATION: Es werden keine Aufgaben mit den angegebenen Kriterien ausgeführt.\r\n'), undefined);
  assert.deepEqual(csvFields('"a","b ""c""",d,"e,f",'), ['a', 'b "c"', 'd', 'e,f', '']);
});

test('Windows: the peer user from netstat and tasklist, the own from whoami', () => {
  const calls: string[][] = [];
  const run = (file: string, args: readonly string[]) => {
    calls.push([file, ...args]);
    if (file.toLowerCase().endsWith('netstat.exe')) return netstatGerman;
    if (file.toLowerCase().endsWith('tasklist.exe')) {
      return '"tsm.exe","6120","Console","1","24.312 K","Wird ausgeführt","DEMO-PC\\alex","0:00:02","Nicht zutreffend"\r\n';
    }
    if (file.toLowerCase().endsWith('whoami.exe')) return 'demo-pc\\alex\r\n';
    return undefined;
  };
  const socket = { remotePort: 49712, localPort: 52344 } as net.Socket;
  assert.equal(windowsPeerUser(socket, run), 'DEMO-PC\\alex');
  assert.deepEqual(calls[1]!.slice(1), ['/FI', 'PID eq 6120', '/V', '/FO', 'CSV', '/NH']);
  assert.equal(windowsOwnUser(run), 'demo-pc\\alex');
  assert.equal(windowsPeerUser({ remotePort: 135, localPort: 1 } as net.Socket, run), undefined);
  assert.equal(windowsPeerUser(socket, () => undefined), undefined);
});

test('whoami /user: the own SID, in English and German', () => {
  // `whoami /user /fo csv /nh`: no header; the fields do not follow the language.
  assert.equal(whoamiSid('"demo-pc\\alex","S-1-5-21-1-2-3-1001"\r\n'), 'S-1-5-21-1-2-3-1001');
  assert.equal(whoamiSid('"demo-pc\\jürgen","S-1-5-21-4-5-6-1002"\r\n'), 'S-1-5-21-4-5-6-1002');
  assert.equal(whoamiSid(''), undefined);
  assert.equal(whoamiSid('"demo-pc\\alex"\r\n'), undefined);
  assert.equal(whoamiSid('"demo-pc\\alex","not a sid"\r\n'), undefined);
  const calls: string[][] = [];
  const run = (file: string, args: readonly string[]) => {
    calls.push([file, ...args]);
    return '"demo-pc\\alex","S-1-5-21-1-2-3-1001"\r\n';
  };
  assert.equal(windowsOwnSid(run), 'S-1-5-21-1-2-3-1001');
  assert.deepEqual(calls[0]!.slice(1), ['/user', '/fo', 'csv', '/nh']);
  assert.equal(windowsOwnSid(() => undefined), undefined);
});

test('Windows: the account of the user\'s own system service answers for the user', async () => {
  const sid = 'S-1-5-21-1-2-3-1001';
  assert.equal(windowsServiceName(sid), 'TomSecrets-S-1-5-21-1-2-3-1001');
  assert.ok(peerIsOwn('DEMO-PC\\Alex', 'demo-pc\\alex', sid));
  assert.ok(peerIsOwn('NT SERVICE\\TomSecrets-S-1-5-21-1-2-3-1001', 'demo-pc\\alex', sid));
  // The domain may be localized and the case differ.
  assert.ok(peerIsOwn('NT-DIENST\\tomsecrets-s-1-5-21-1-2-3-1001', 'demo-pc\\alex', sid));
  assert.ok(!peerIsOwn('NT SERVICE\\TomSecrets-S-1-5-21-1-2-3-1002', 'demo-pc\\alex', sid), 'another user\'s service');
  assert.ok(!peerIsOwn('NT SERVICE\\TomSecrets-S-1-5-21-1-2-3-1001', 'demo-pc\\alex'), 'no own SID');
  assert.ok(!peerIsOwn('TomSecrets-S-1-5-21-1-2-3-1001', 'demo-pc\\alex', sid), 'no backslash');
  assert.ok(!peerIsOwn('NT AUTHORITY\\SYSTEM', 'demo-pc\\alex', sid));
  assert.ok(!peerIsOwn(undefined, 'demo-pc\\alex', sid));
  assert.ok(!peerIsOwn('demo-pc\\alex', undefined, sid));
  assert.ok(peerIsOwn(501, 501));
  assert.ok(!peerIsOwn(0, 501));
  const socket = new net.Socket();
  const inspector: ClientInspector = {
    ...factsInspector({}),
    ownUser: () => 'demo-pc\\alex',
    ownSid: () => sid,
    peerUser: () => 'NT SERVICE\\TomSecrets-S-1-5-21-1-2-3-1001',
  };
  await checkClientPeer(socket, inspector);
  await assert.rejects(
    checkClientPeer(socket, { ...inspector, peerUser: () => 'NT SERVICE\\TomSecrets-S-1-5-21-1-2-3-1002' }),
    untrusted('peer_user'),
  );
  await assert.rejects(checkClientPeer(socket, { ...inspector, ownSid: () => undefined }), untrusted('peer_user'));
  socket.destroy();
});

// ── A real endpoint on this OS ─────────────────────────────────────────────

/** A service on [dir]/client.sock that records every frame and connection. */
async function serve(dir: string) {
  const received: Message[] = [];
  let connections = 0;
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    connections++;
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => undefined);
    const reader = new FrameReader(maxRequestPayload);
    socket.on('data', (bytes) => {
      for (const frame of reader.add(bytes)) {
        const m = decodePayload(frame.payload);
        received.push(m);
        if (m['op'] === 'hello') {
          socket.write(jsonFrame({ op: 'welcome', protocol: 1, service: { version: '0.2.0' }, features: [], host: 'demo-host', platform: 'macos' }));
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen({ path: join(dir, 'client.sock') }, resolve));
  chmodSync(join(dir, 'client.sock'), 0o600);
  return {
    received,
    connections: () => connections,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

const unix = { skip: process.platform === 'win32' };

test('a real endpoint: chmod 755 is refused with nothing sent, chmod 700 is used', unix, async () => {
  const dir = scratch();
  chmodSync(dir, 0o700);
  const service = await serve(dir);
  const client = new SecretsClient({ clientName: 'demo', environment: { TSM_RUNTIME_DIR: dir } });
  try {
    chmodSync(dir, 0o755);
    await assert.rejects(client.open(), untrusted('mode'));
    chmodSync(join(dir, 'client.sock'), 0o666);
    chmodSync(dir, 0o700);
    await assert.rejects(client.open(), untrusted('mode'));
    chmodSync(join(dir, 'client.sock'), 0o600);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(service.connections(), 0);
    assert.deepEqual(service.received, []);

    // The user's own directory and socket, and the process answering is
    // this user's (measured with the OS's tools).
    await client.open();
    assert.equal(client.welcome?.host, 'demo-host');
    assert.equal(service.received[0]!['op'], 'hello');
  } finally {
    client.close();
    await service.close();
  }
});

test('a real endpoint: a link in the runtime directory\'s place and a file in the socket\'s', unix, async () => {
  const base = scratch();
  const real = join(base, 'real');
  const link = join(base, 'link');
  mkdirSync(real, { mode: 0o700 });
  symlinkSync(real, link);
  writeFileSync(join(real, 'client.sock'), '', { mode: 0o600 });
  await assert.rejects(
    new SecretsClient({ environment: { TSM_RUNTIME_DIR: link } }).open(),
    untrusted('owner'),
  );
  await assert.rejects(
    new SecretsClient({ environment: { TSM_RUNTIME_DIR: real } }).open(),
    untrusted('owner'),
  );
  rmSync(real, { recursive: true });
  await assert.rejects(
    new SecretsClient({ environment: { TSM_RUNTIME_DIR: real }, retryWindowMs: 0 }).open(),
    (e: unknown) => e instanceof SecretsError && e.kind === 'not_running',
  );
});

test('a real endpoint: a peer of another user is refused after connecting, before hello', unix, async () => {
  const dir = scratch();
  chmodSync(dir, 0o700);
  const service = await serve(dir);
  const client = new SecretsClient({
    environment: { TSM_RUNTIME_DIR: dir },
    inspector: { ...systemClientInspector, peerUser: () => 4242 },
  });
  try {
    await assert.rejects(client.open(), untrusted('peer_user'));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(service.connections(), 1);
    assert.deepEqual(service.received, []);
  } finally {
    client.close();
    await service.close();
  }
});

test('the system inspector measures this OS', unix, async () => {
  const dir = scratch();
  chmodSync(dir, 0o700);
  const service = await serve(dir);
  const socket = net.connect(join(dir, 'client.sock'));
  try {
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
    assert.equal(systemClientInspector.ownUser(), process.getuid!());
    assert.equal(systemClientInspector.peerUser(socket), process.getuid!());
    assert.deepEqual(systemClientInspector.lstat(dir), { owner: process.getuid!(), mode: 0o700, type: 'directory' });
    assert.equal(systemClientInspector.lstat(join(dir, 'client.sock'))?.type, 'socket');
    assert.equal(systemClientInspector.exists(join(dir, 'nothing')), false);
  } finally {
    socket.destroy();
    await service.close();
  }
});
