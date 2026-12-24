// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/**
 * Who answers a client (protocol.md 3.3): what the client measures of the
 * endpoint before it sends anything, and the judgement of it. The runtime
 * directory and `client.sock` must be the user's alone (Linux, macOS), and
 * the process answering must run as the user (every OS).
 *
 * Node.js has no `getsockopt` and no foreign-function call, so the user of
 * the process answering is read with the OS's own tools: `lsof` on macOS,
 * `ss` (iproute2) and `/proc` on Linux, `netstat`, `tasklist` and `whoami`
 * on Windows. The parsing of their output is pure and tested with recorded
 * output; the running is behind a [ClientInspector] a test replaces.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, fstatSync, lstatSync, readFileSync } from 'node:fs';
import type * as net from 'node:net';

import { SecretsError } from './errors';

/** Why an endpoint is not trusted (`details.reason`). */
export type UntrustedReason = 'owner' | 'mode' | 'peer_user';

/** What a file is, as the check reads it. */
export type FileType = 'directory' | 'socket' | 'link' | 'file' | 'other';

/** A file as the check reads it: its owner's numeric id, its mode and what it is. */
export interface FileFacts {
  readonly owner: number;
  /** The permission bits (`mode & 0o7777`). */
  readonly mode: number;
  readonly type: FileType;
}

/** A verdict against an endpoint: the reason and a sentence for people. */
export interface Untrusted {
  readonly reason: UntrustedReason;
  readonly message: string;
}

/**
 * A reading of the peer taken before the service took the connection: the
 * other end exists in the kernel but sits in no process's descriptor table
 * yet (it is not `accept`ed), so the tools see no process holding it. A
 * holder of another user's own reads the same to a user who is not root.
 */
export const peerNotHeld: unique symbol = Symbol('peerNotHeld');

/**
 * A reading of the peer that this process cannot see at all: on Linux its
 * socket is in no list of this network namespace (a node service answering
 * a pod from the node's namespace), on macOS a process of root's that a
 * user who is not root cannot list. Only a node service's check passes it
 * ([checkNodePeer]); the user's own check reads it as [peerNotHeld].
 */
export const peerOutOfSight: unique symbol = Symbol('peerOutOfSight');

/**
 * One reading of the peer's user: a uid on Linux and macOS, `DOMAIN\user`
 * on Windows; [peerNotHeld] when no process holds the other end (yet);
 * [peerOutOfSight] when the other end cannot be seen at all; undefined
 * when it cannot be measured.
 */
export type PeerReading = number | string | typeof peerNotHeld | typeof peerOutOfSight | undefined;

/**
 * What a client measures of the endpoint it is about to use (protocol.md
 * 3.3). [systemClientInspector] is the default; a test replaces it.
 */
export interface ClientInspector {
  /** Whether [path] exists (a link counts, whatever it points to). */
  exists(path: string): boolean;
  /** The facts of [path] itself (a link is not followed), or undefined when it cannot be read. */
  lstat(path: string): FileFacts | undefined;
  /** This process's OS user: a uid on Linux and macOS, `DOMAIN\user` on Windows. */
  ownUser(): number | string | undefined;
  /**
   * Windows: this process's user SID (`S-1-5-21-...`), which names the
   * service a system install makes for the user ([windowsServiceName]);
   * undefined elsewhere or when it cannot be read.
   */
  ownSid?(): string | undefined;
  /**
   * The OS user of the process at the other end of [socket]: [peerNotHeld]
   * while no process holds it, undefined when it cannot be measured.
   */
  peerUser(socket: net.Socket): PeerReading;
  /**
   * The OS user of the node service answering on [socket] (a node service,
   * [nodeService]): read as [peerUser] reads it, but among root's
   * processes. Default [peerUser].
   */
  nodePeerUser?(socket: net.Socket): PeerReading;
}

/**
 * Runs an OS tool ([file] an absolute path where one is known) with
 * [args], without a shell; its standard output, or undefined when it cannot
 * be run. A tool that exits non-zero still yields what it wrote.
 */
export type CommandRunner = (file: string, args: readonly string[]) => string | undefined;

function typeOf(stats: {
  isDirectory(): boolean;
  isSocket(): boolean;
  isSymbolicLink(): boolean;
  isFile(): boolean;
}): FileType {
  if (stats.isSymbolicLink()) return 'link';
  if (stats.isDirectory()) return 'directory';
  if (stats.isSocket()) return 'socket';
  if (stats.isFile()) return 'file';
  return 'other';
}

/**
 * Why [file] (the [what]) is not [ownUser]'s alone, or undefined when it
 * is: it is a [type] itself (no link to one), belongs to the user and gives
 * group and others nothing.
 */
export function judgeFile(
  what: string,
  file: FileFacts | undefined,
  type: FileType,
  ownUser: number | string | undefined,
): Untrusted | undefined {
  if (file === undefined) return { reason: 'owner', message: `the ${what} cannot be read` };
  if (file.type !== type) {
    return { reason: 'owner', message: `the ${what} is no ${type} (${file.type})` };
  }
  if (ownUser === undefined || file.owner !== ownUser) {
    return {
      reason: 'owner',
      message: `the ${what} belongs to user ${file.owner}, not to this user (${String(ownUser)})`,
    };
  }
  if ((file.mode & 0o077) !== 0) {
    return {
      reason: 'mode',
      message: `the ${what} is open to others (mode ${(file.mode & 0o777).toString(8)})`,
    };
  }
  return undefined;
}

/** The client error of [why] (`service_untrusted`, `details.reason`). */
export function untrustedError(why: Untrusted, path?: string): SecretsError {
  return new SecretsError(
    'service_untrusted',
    `not this user's secrets service: ${why.message}` +
      `${path === undefined ? '' : ` (${path})`}; nothing was sent`,
    { reason: why.reason },
  );
}

/**
 * Check 1 of protocol.md 3.3, before a client connects on Linux or macOS:
 * the runtime [directory] and its [socket] are the user's alone. Throws
 * `not_running` when either is missing, `service_untrusted` when either is
 * not the user's own.
 */
export function checkClientFiles(directory: string, socket: string, inspector: ClientInspector): void {
  const own = inspector.ownUser();
  const files: readonly [string, string, FileType][] = [
    ['runtime directory', directory, 'directory'],
    ['client socket', socket, 'socket'],
  ];
  for (const [what, path, type] of files) {
    if (!inspector.exists(path)) {
      throw new SecretsError('not_running', `the secrets service is not running: no ${what} ${path}`);
    }
    const why = judgeFile(what, inspector.lstat(path), type, own);
    if (why !== undefined) throw untrustedError(why, path);
  }
}

/** How [checkClientPeer] waits for a peer no process holds yet. */
export interface PeerWait {
  /** The longest the readings may be waited for in all, in ms (default 1000). */
  budgetMs?: number;
  /** The first delay, doubled after every reading (default 20 ms). */
  firstDelayMs?: number;
  /** Waits [ms]; default a timer, which leaves the event loop free. */
  sleep?: (ms: number) => Promise<void>;
  /** The clock, in ms; default `Date.now`. */
  now?: () => number;
}

/**
 * Check 2 of protocol.md 3.3, once connected and before `hello`: the
 * process answering on [socket] runs as this process's user. Rejects with
 * `service_untrusted` (`peer_user`) when it does not or cannot be measured.
 *
 * `connect` returns before the service has `accept`ed: the tools then see
 * no process holding the other end ([peerNotHeld]). Such a reading is
 * taken again after 20, 40, 80, ... ms, within [PeerWait.budgetMs] in all;
 * the waits are timers, the readings themselves synchronous. A holder of
 * another user, or a peer that cannot be measured, is refused at once.
 */
export async function checkClientPeer(
  socket: net.Socket,
  inspector: ClientInspector,
  wait: PeerWait = {},
): Promise<void> {
  const budget = wait.budgetMs ?? 1000;
  const sleep = wait.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = wait.now ?? Date.now;
  const start = now();
  let delay = wait.firstDelayMs ?? 20;
  let own: number | string | undefined;
  let peer: PeerReading;
  let ownSid: string | undefined;
  try {
    ownSid = inspector.ownSid?.();
  } catch {
    ownSid = undefined;
  }
  for (;;) {
    try {
      own = inspector.ownUser();
      peer = inspector.peerUser(socket);
      if (peer === peerOutOfSight) peer = peerNotHeld;
    } catch {
      peer = undefined;
    }
    if (peer !== peerNotHeld || now() - start + delay > budget) break;
    await sleep(delay);
    delay *= 2;
  }
  if (peer !== peerNotHeld && peerIsOwn(peer, own, ownSid)) return;
  throw untrustedError({
    reason: 'peer_user',
    message:
      peer === undefined
        ? 'the user of the process answering cannot be read'
        : peer === peerNotHeld
          ? 'no process of this user holds the other end of the connection'
          : `the process answering runs as user ${String(peer)}, not as this user (${String(own)})`,
  });
}

// ── The node service (K-A, protocol.md 3.3, 6.29) ──────────────────────────

/**
 * Whether [environment] names a node service (`TSM_NODE_SERVICE=1`,
 * exactly `1`): the service a Kubernetes node runs for its pods, in the
 * folder `TSM_RUNTIME_DIR` names. Its folder and socket are root's, and it
 * runs as root. Ignored on Windows (the client does not ask there).
 */
export function nodeService(environment: Readonly<Record<string, string | undefined>>): boolean {
  return environment['TSM_NODE_SERVICE'] === '1';
}

/**
 * Why [file] (the [what]) is not a node service's, or undefined when it
 * is: a [type] itself, root's, and (a directory) writable by root alone; a
 * socket may be open to every user.
 */
export function judgeNodeFile(what: string, file: FileFacts | undefined, type: FileType): Untrusted | undefined {
  if (file === undefined) return { reason: 'owner', message: `the ${what} cannot be read` };
  if (file.type !== type) {
    return { reason: 'owner', message: `the ${what} is no ${type} (${file.type})` };
  }
  if (file.owner !== 0) {
    return { reason: 'owner', message: `the ${what} belongs to user ${file.owner}, not to root` };
  }
  if (type === 'directory' && (file.mode & 0o022) !== 0) {
    return {
      reason: 'mode',
      message: `the ${what} is writable by others (mode ${(file.mode & 0o777).toString(8)})`,
    };
  }
  return undefined;
}

/**
 * Check 1 for a node service, before connecting: the runtime [directory]
 * is a directory of root's that only root writes, and [socket] a socket of
 * root's. Throws `not_running` when either is missing, `service_untrusted`
 * otherwise.
 */
export function checkNodeFiles(directory: string, socket: string, inspector: ClientInspector): void {
  const files: readonly [string, string, FileType][] = [
    ['runtime directory', directory, 'directory'],
    ['client socket', socket, 'socket'],
  ];
  for (const [what, path, type] of files) {
    if (!inspector.exists(path)) {
      throw new SecretsError('not_running', `the secrets service is not running: no ${what} ${path}`);
    }
    const why = judgeNodeFile(what, inspector.lstat(path), type);
    if (why !== undefined) throw untrustedError(why, path);
  }
}

/**
 * Check 2 for a node service, once connected and before `hello`: the
 * process answering on [socket] runs as root. A process found that is not
 * root's is refused (`service_untrusted`, `peer_user`).
 *
 * Node.js only: a peer this process cannot see is accepted. In a
 * Kubernetes pod the node service runs in the node's namespaces, and
 * `ss` in the pod does not list its end of the connection at all
 * ([peerOutOfSight]; the clients that read `SO_PEERCRED` still get its
 * user there); on macOS `lsof` run by a user who is not root does not
 * list root's processes. The check then rests on check 1
 * ([checkNodeFiles]): only root can bind a socket in a folder that only
 * root writes. A reading that cannot be taken (no tools) passes too. A
 * peer seen but held by no process ([peerNotHeld]) is taken again as
 * [checkClientPeer] does, since right after `connect` the service has not
 * `accept`ed yet; still unheld once [PeerWait.budgetMs] is spent, it is
 * refused. A process found must be root's.
 */
export async function checkNodePeer(
  socket: net.Socket,
  inspector: ClientInspector,
  wait: PeerWait = {},
): Promise<void> {
  const budget = wait.budgetMs ?? 1000;
  const sleep = wait.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = wait.now ?? Date.now;
  const start = now();
  let delay = wait.firstDelayMs ?? 20;
  let peer: PeerReading;
  for (;;) {
    try {
      peer = inspector.nodePeerUser !== undefined ? inspector.nodePeerUser(socket) : inspector.peerUser(socket);
    } catch {
      peer = undefined;
    }
    if (peer !== peerNotHeld || now() - start + delay > budget) break;
    await sleep(delay);
    delay *= 2;
  }
  if (peer === undefined || peer === peerOutOfSight || peer === 0) return;
  throw untrustedError({
    reason: 'peer_user',
    message:
      peer === peerNotHeld
        ? 'no process holds the other end of the connection'
        : `the process answering runs as user ${String(peer)}, not as root`,
  });
}

/**
 * Windows: the name of the service a system install makes for the user
 * with the SID [userSid] (`tsm install --system`, protocol.md 3.3): one per
 * user, which only an administrator can create. It runs as the virtual
 * account `NT SERVICE\<name>`.
 */
export function windowsServiceName(userSid: string): string {
  return `TomSecrets-${userSid}`;
}

/**
 * Whether a peer running as [peer] answers for this process's user [own]
 * (protocol.md 3.3): the same user (on Windows `DOMAIN\user`, without
 * case), or on Windows the account of the service a system install made
 * for the user with the SID [ownSid]: a name whose part after the
 * backslash is [windowsServiceName] of it, without case. The domain
 * (`NT SERVICE`) is not read: it may be localized.
 */
export function peerIsOwn(
  peer: number | string | undefined,
  own: number | string | undefined,
  ownSid?: string,
): boolean {
  if (peer === undefined || own === undefined) return false;
  if (typeof peer === 'number' || typeof own === 'number') return peer === own;
  if (peer.toLowerCase() === own.toLowerCase()) return true;
  if (ownSid === undefined || !ownSid.startsWith('S-1-5-')) return false;
  const slash = peer.lastIndexOf('\\');
  if (slash < 0) return false;
  return peer.substring(slash + 1).toLowerCase() === windowsServiceName(ownSid).toLowerCase();
}

// ── The OS's own tools ─────────────────────────────────────────────────────

/** The file descriptor of a connected [socket] (Linux, macOS), or undefined. */
export function socketFd(socket: net.Socket): number | undefined {
  const handle = (socket as unknown as { _handle?: { fd?: unknown } })._handle;
  const fd = handle?.fd;
  return typeof fd === 'number' && Number.isInteger(fd) && fd >= 0 ? fd : undefined;
}

/**
 * `lsof -F fdn` of this process's Unix sockets: the peer address
 * (`0x...`) of descriptor [fd], from its name `->0x...`, or undefined.
 */
export function lsofPeerAddress(output: string, fd: number): string | undefined {
  let current: string | undefined;
  for (const line of output.split(/\r?\n/)) {
    const tag = line.charAt(0);
    const value = line.substring(1);
    if (tag === 'p') current = undefined;
    else if (tag === 'f') current = value;
    else if (tag === 'n' && current === String(fd)) {
      const match = /^->(0x[0-9a-f]+)$/i.exec(value);
      return match === null ? undefined : match[1]!.toLowerCase();
    }
  }
  return undefined;
}

/**
 * `lsof -F pufd` of the Unix sockets of the user's processes: every
 * process (`pid`, and `uid` when the output names it) holding a socket
 * whose address (`d0x...`) is [address].
 */
export function lsofHolders(output: string, address: string): { pid: number; uid?: number }[] {
  const holders: { pid: number; uid?: number }[] = [];
  let pid: number | undefined;
  let uid: number | undefined;
  let counted = false;
  for (const line of output.split(/\r?\n/)) {
    const tag = line.charAt(0);
    const value = line.substring(1);
    if (tag === 'p') {
      pid = /^\d+$/.test(value) ? Number(value) : undefined;
      uid = undefined;
      counted = false;
    } else if (tag === 'u') {
      uid = /^\d+$/.test(value) ? Number(value) : undefined;
    } else if (tag === 'd' && pid !== undefined && !counted && value.toLowerCase() === address) {
      holders.push(uid === undefined ? { pid } : { pid, uid });
      counted = true;
    }
  }
  return holders;
}

/** How the uids of the processes holding a peer are read as one user. */
export type UserOfHolders = (uids: readonly (number | undefined)[]) => number | undefined;

/** The one uid of [uids], or undefined when there is none, one is unknown or they differ. */
export const oneUser: UserOfHolders = (uids) => {
  if (uids.length === 0 || uids.some((u) => u === undefined)) return undefined;
  return uids.every((u) => u === uids[0]) ? uids[0] : undefined;
};

/**
 * The holders' user as a node service's check reads it: the first known
 * uid that is not root's when there is one (a holder found and not root
 * is never passed over), else root (0) when some holder is root's, else
 * undefined.
 */
export const nodeUser: UserOfHolders = (uids) => {
  const other = uids.find((u) => u !== undefined && u !== 0);
  if (other !== undefined) return other;
  return uids.includes(0) ? 0 : undefined;
};

/** One Unix socket of `ss -xpn`: its inode, its peer's inode and the processes holding it. */
export interface SsSocket {
  readonly inode: string;
  readonly peer: string;
  readonly pids: readonly number[];
}

const ssNetids = /^u_(str|dgr|seq)$/;

/**
 * The Unix sockets of `ss -xpn` (iproute2). A row is `Netid State Recv-Q
 * Send-Q <local address> <local inode> <peer address> <peer inode>
 * [users:(("name",pid=N,fd=M),...)]`; an unnamed address is `*`. A row
 * the output wraps onto further lines is joined again.
 */
export function parseSs(output: string): SsSocket[] {
  const lines = output.split(/\r?\n/);
  let withNetid = true;
  const records: string[][] = [];
  for (const line of lines) {
    const tokens = line.trim().split(/\s+/).filter((t) => t !== '');
    if (tokens.length === 0) continue;
    if (tokens[0] === 'Netid' || tokens[0] === 'State') {
      withNetid = tokens[0] === 'Netid';
      continue;
    }
    const starts = withNetid ? ssNetids.test(tokens[0]!) : !/^\s/.test(line);
    if (starts || records.length === 0) records.push(tokens);
    else records[records.length - 1]!.push(...tokens);
  }
  const sockets: SsSocket[] = [];
  for (const record of records) {
    const rest = record.slice(withNetid ? 4 : 3); // after Send-Q
    const usersAt = rest.findIndex((t) => t.startsWith('users:'));
    const address = usersAt < 0 ? rest : rest.slice(0, usersAt);
    if (address.length < 4) continue;
    const peer = address[address.length - 1]!;
    // The local inode: the first number after the local address's first
    // token (`*` or a path), before the peer address.
    let inode: string | undefined;
    for (let i = 1; i < address.length - 2; i++) {
      if (/^\d+$/.test(address[i]!)) {
        inode = address[i];
        break;
      }
    }
    if (inode === undefined || !/^\d+$/.test(peer)) continue;
    const users = usersAt < 0 ? '' : rest.slice(usersAt).join(' ');
    const pids = [...users.matchAll(/pid=(\d+),fd=\d+/g)].map((m) => Number(m[1]));
    sockets.push({ inode, peer, pids });
  }
  return sockets;
}

/** The real uid of a `/proc/<pid>/status` (`Uid:\t<real>\t<effective>...`), or undefined. */
export function procStatusUid(status: string): number | undefined {
  const match = /^Uid:\s+(\d+)/m.exec(status);
  return match === null ? undefined : Number(match[1]);
}

/**
 * `netstat -ano -p TCP` (Windows): the PID owning the TCP row whose local
 * address is `127.0.0.1:<localPort>` and whose remote address is
 * `127.0.0.1:<remotePort>`, or undefined. The state column is localized
 * and not read.
 */
export function netstatOwner(output: string, localPort: number, remotePort: number): number | undefined {
  for (const line of output.split(/\r?\n/)) {
    const tokens = line.trim().split(/\s+/);
    if (tokens.length < 4 || tokens[0]!.toUpperCase() !== 'TCP') continue;
    if (tokens[1] !== `127.0.0.1:${localPort}` || tokens[2] !== `127.0.0.1:${remotePort}`) continue;
    const pid = tokens[tokens.length - 1]!;
    return /^\d+$/.test(pid) ? Number(pid) : undefined;
  }
  return undefined;
}

/** The fields of one CSV line ([line] without its line end); `""` in a quoted field is a quote. */
export function csvFields(line: string): string[] {
  const fields: string[] = [];
  let i = 0;
  for (;;) {
    let field = '';
    if (line[i] === '"') {
      i++;
      for (;;) {
        if (i >= line.length) break;
        if (line[i] === '"') {
          if (line[i + 1] === '"') {
            field += '"';
            i += 2;
            continue;
          }
          i++;
          break;
        }
        field += line[i++];
      }
      while (i < line.length && line[i] !== ',') i++;
    } else {
      while (i < line.length && line[i] !== ',') field += line[i++];
    }
    fields.push(field);
    if (i >= line.length) return fields;
    i++; // the comma
  }
}

/**
 * `tasklist /FI "PID eq <pid>" /V /FO CSV /NH` (Windows): the user of the
 * one process listed (column 7, `DOMAIN\user`), or undefined when none is
 * listed or its user is not shown (`N/A`, a process of another user).
 */
export function tasklistUser(output: string): string | undefined {
  for (const line of output.split(/\r?\n/)) {
    if (!line.startsWith('"')) continue;
    const user = csvFields(line)[6];
    if (user === undefined || !user.includes('\\')) return undefined;
    return user;
  }
  return undefined;
}

/** The OS's tools, run without a shell and without a window. */
export function runCommand(file: string, args: readonly string[]): string | undefined {
  const encoding = process.platform === 'win32' ? 'latin1' : 'utf8';
  try {
    return execFileSync(file, args, {
      encoding,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 10000,
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (e) {
    const stdout = (e as { stdout?: unknown }).stdout;
    return typeof stdout === 'string' && stdout !== '' ? stdout : undefined;
  }
}

function firstExisting(candidates: readonly string[]): string {
  return candidates.find((c) => existsSync(c)) ?? candidates[candidates.length - 1]!;
}

function windowsTool(name: string): string {
  const root = process.env['SystemRoot'] ?? process.env['windir'] ?? 'C:\\Windows';
  const file = `${root}\\System32\\${name}.exe`;
  return existsSync(file) ? file : `${name}.exe`;
}

/**
 * macOS, from `lsof`'s output: [own] (`-p <own pid> -F fdn`) names the
 * peer address of descriptor [fd], [all] (`-u <uid> -F pufd`) the user's
 * processes holding a socket of that address. Their one uid, [peerNotHeld]
 * when none holds it, undefined when it cannot be read.
 */
export function macosPeerFromLsof(
  own: string | undefined,
  all: string | undefined,
  fd: number,
  uid: number,
  user: UserOfHolders = oneUser,
): PeerReading {
  const address = own === undefined ? undefined : lsofPeerAddress(own, fd);
  if (address === undefined || all === undefined) return undefined;
  const holders = lsofHolders(all, address);
  if (holders.length === 0) return peerNotHeld;
  return user(holders.map((h) => h.uid ?? uid));
}

/**
 * macOS: the uid of the processes holding the other end of [socket], read
 * with `lsof`: this process's descriptor names the peer's address, and
 * some process of the user [among] (default the user's own) holds a socket
 * of that address.
 */
export function macosPeerUser(
  socket: net.Socket,
  run: CommandRunner = runCommand,
  among: number | undefined = process.getuid?.(),
  user: UserOfHolders = oneUser,
): PeerReading {
  const fd = socketFd(socket);
  if (fd === undefined || among === undefined) return undefined;
  const lsof = '/usr/sbin/lsof';
  const own = run(lsof, ['-n', '-a', '-U', '-p', String(process.pid), '-F', 'fdn']);
  if (own === undefined) return undefined;
  const all = run(lsof, ['-n', '-a', '-U', '-u', String(among), '-F', 'pufd']);
  return macosPeerFromLsof(own, all, fd, among, user);
}

/**
 * Linux: the uid of the processes holding the other end of [socket], read
 * with `ss -xpn` (the peer's inode and the processes holding it) and
 * `/proc/<pid>/status`.
 */
export function linuxPeerUser(
  socket: net.Socket,
  run: CommandRunner = runCommand,
  readFile: (path: string) => string | undefined = readOrUndefined,
  user: UserOfHolders = oneUser,
): PeerReading {
  const fd = socketFd(socket);
  if (fd === undefined) return undefined;
  const inode = fstatSync(fd, { bigint: true }).ino.toString();
  const ss = firstExisting(['/usr/sbin/ss', '/sbin/ss', '/usr/bin/ss', '/bin/ss']);
  const output = run(ss, ['-x', '-p', '-n']);
  return output === undefined ? undefined : linuxPeerFromSs(output, inode, readFile, user);
}

/**
 * Linux, from `ss -xpn`'s [output]: the uid of the processes holding the
 * other end of the socket [inode] (`/proc/<pid>/status` read with
 * [readFile]); [peerNotHeld] when no process holds it, [peerOutOfSight]
 * when it is in no row (another network namespace's), undefined when it
 * cannot be read.
 */
export function linuxPeerFromSs(
  output: string,
  inode: string,
  readFile: (path: string) => string | undefined,
  user: UserOfHolders = oneUser,
): PeerReading {
  const sockets = parseSs(output);
  const mine = sockets.find((s) => s.inode === inode);
  if (mine === undefined) return undefined;
  const peer = sockets.find((s) => s.inode === mine.peer);
  if (peer === undefined) return peerOutOfSight;
  if (peer.pids.length === 0) return peerNotHeld;
  return user(
    peer.pids.map((pid) => {
      const status = readFile(`/proc/${pid}/status`);
      return status === undefined ? undefined : procStatusUid(status);
    }),
  );
}

/**
 * Windows: the user (`DOMAIN\user`) of the process owning the other end of
 * the localhost TCP connection [socket], read with `netstat` and
 * `tasklist`.
 *
 * No reading is taken again here: unlike a Unix socket's tools, the TCP
 * table has the service's end before it is `accept`ed. `listen` puts the
 * socket where "incoming connection requests are acknowledged and queued
 * pending acceptance by the process" (Microsoft Learn, listen), `accept`
 * "extracts the first connection on the queue of pending connections"
 * (accept), and a row's `dwOwningPid` is "the PID of the process that
 * issued a context bind for this TCP connection" (MIB_TCPROW_OWNER_PID):
 * the listener's, which bound the port.
 */
export function windowsPeerUser(socket: net.Socket, run: CommandRunner = runCommand): string | undefined {
  const servicePort = socket.remotePort;
  const clientPort = socket.localPort;
  if (servicePort === undefined || clientPort === undefined) return undefined;
  const netstat = run(windowsTool('netstat'), ['-ano', '-p', 'TCP']);
  const pid = netstat === undefined ? undefined : netstatOwner(netstat, servicePort, clientPort);
  if (pid === undefined) return undefined;
  const tasklist = run(windowsTool('tasklist'), ['/FI', `PID eq ${pid}`, '/V', '/FO', 'CSV', '/NH']);
  return tasklist === undefined ? undefined : tasklistUser(tasklist);
}

/** Windows: this process's user (`DOMAIN\user`), read with `whoami`. */
export function windowsOwnUser(run: CommandRunner = runCommand): string | undefined {
  const user = run(windowsTool('whoami'), [])?.trim();
  return user === undefined || !user.includes('\\') ? undefined : user;
}

/**
 * `whoami /user /fo csv /nh` (Windows): the SID of the user (the second
 * field, `S-1-5-...`), or undefined. The fields do not follow the user's
 * language; the header, which does, is left out.
 */
export function whoamiSid(output: string): string | undefined {
  for (const line of output.split(/\r?\n/)) {
    if (!line.startsWith('"')) continue;
    const sid = csvFields(line)[1]?.trim();
    return sid !== undefined && /^S-1-\d+(-\d+)+$/.test(sid) ? sid : undefined;
  }
  return undefined;
}

/** Windows: this process's user SID, read with `whoami /user`. */
export function windowsOwnSid(run: CommandRunner = runCommand): string | undefined {
  const output = run(windowsTool('whoami'), ['/user', '/fo', 'csv', '/nh']);
  return output === undefined ? undefined : whoamiSid(output);
}

function readOrUndefined(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
}

let windowsUser: string | undefined;
let windowsSid: string | undefined;

/** The inspector of this OS. */
export const systemClientInspector: ClientInspector = Object.freeze({
  exists(path: string): boolean {
    try {
      lstatSync(path);
      return true;
    } catch (e) {
      return (e as { code?: unknown }).code !== 'ENOENT' && (e as { code?: unknown }).code !== 'ENOTDIR';
    }
  },
  lstat(path: string): FileFacts | undefined {
    try {
      const s = lstatSync(path);
      return { owner: s.uid, mode: s.mode & 0o7777, type: typeOf(s) };
    } catch {
      return undefined;
    }
  },
  ownUser(): number | string | undefined {
    if (process.platform === 'win32') return (windowsUser ??= windowsOwnUser());
    return process.getuid?.();
  },
  ownSid(): string | undefined {
    if (process.platform !== 'win32') return undefined;
    return (windowsSid ??= windowsOwnSid());
  },
  peerUser(socket: net.Socket): PeerReading {
    switch (process.platform) {
      case 'darwin':
        return macosPeerUser(socket);
      case 'win32':
        return windowsPeerUser(socket);
      case 'linux':
        return linuxPeerUser(socket);
      default:
        return undefined;
    }
  },
  nodePeerUser(socket: net.Socket): PeerReading {
    switch (process.platform) {
      case 'darwin': {
        // lsof run by a user who is not root lists none of root's processes.
        const reading = macosPeerUser(socket, runCommand, 0, nodeUser);
        return reading === peerNotHeld && process.getuid?.() !== 0 ? peerOutOfSight : reading;
      }
      case 'linux':
        return linuxPeerUser(socket, runCommand, readOrUndefined, nodeUser);
      default:
        return undefined;
    }
  },
});
