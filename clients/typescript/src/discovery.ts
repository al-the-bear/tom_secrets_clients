// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/** Finding the service (protocol.md section 3). */

import { lstatSync } from 'node:fs';

import { type FileFacts, systemClientInspector } from './peer_check';

/** The operating systems the rules name. */
export type OperatingSystem = 'linux' | 'macos' | 'windows';

/** The runtime directory and its endpoint files. */
export interface Endpoints {
  readonly kind: 'endpoints';
  /** The runtime directory. */
  readonly directory: string;
  /** Linux and macOS: the client endpoint's Unix domain socket. */
  readonly clientSocket?: string;
  /** Linux and macOS: the admin endpoint's Unix domain socket. */
  readonly adminSocket?: string;
  /** Windows: the client endpoint's port file. */
  readonly clientPortFile?: string;
  /** Windows: the client token of this service start. */
  readonly clientTokenFile?: string;
  /** Windows: the admin endpoint's port file. */
  readonly adminPortFile?: string;
}

/**
 * No runtime directory can be named (Windows without `LOCALAPPDATA` and
 * `USERPROFILE`): the service is `not_running`.
 */
export interface NoRuntimeDirectory {
  readonly kind: 'noRuntimeDirectory';
  /** `no_runtime_directory`. */
  readonly reason: string;
}

/** Where the service's endpoints are. */
export type Location = Endpoints | NoRuntimeDirectory;

/** The operating system of this process, as the rules name it. */
export function currentOperatingSystem(): OperatingSystem {
  switch (process.platform) {
    case 'win32':
      return 'windows';
    case 'darwin':
      return 'macos';
    default:
      return 'linux';
  }
}

function strip(path: string, windows: boolean): string {
  let end = path.length;
  while (end > 0 && (path[end - 1] === '/' || (windows && path[end - 1] === '\\'))) {
    end--;
  }
  return end === 0 ? path : path.substring(0, end);
}

function lstatFacts(path: string): FileFacts | undefined {
  return systemClientInspector.lstat(path);
}

/**
 * The candidate runtime directories in order (protocol.md 3.1):
 * `TSM_RUNTIME_DIR` alone when set (it may list several, separated by `:`,
 * `;` on Windows); on Linux `$XDG_RUNTIME_DIR/tsm`, `/run/user/<uid>/tsm`
 * when that folder is a directory of the user's own closed to everyone else,
 * `/tmp/tsm-<uid>`; on macOS `$TMPDIR/tsm`, `/tmp/tsm-<uid>`; on Windows the
 * `LOCALAPPDATA` folder (none without `LOCALAPPDATA` and `USERPROFILE`). A
 * service binds in the first; a client takes the first holding its endpoint,
 * else the first. [lstat] reads a path itself (tests).
 */
export function candidates(
  operatingSystem: string,
  environment: Readonly<Record<string, string | undefined>>,
  uid: () => number | undefined = () => process.getuid?.(),
  lstat: (path: string) => FileFacts | undefined = lstatFacts,
): string[] {
  const windows = operatingSystem === 'windows';
  const out: string[] = [];
  const override = environment['TSM_RUNTIME_DIR'] ?? '';
  if (override !== '') {
    for (const entry of override.split(windows ? ';' : ':')) {
      if (entry !== '') out.push(strip(entry, windows));
    }
  } else if (windows) {
    const local = environment['LOCALAPPDATA'] ?? '';
    const profile = environment['USERPROFILE'] ?? '';
    let base: string;
    if (local !== '') {
      base = strip(local, true);
    } else if (profile !== '') {
      base = `${strip(profile, true)}\\AppData\\Local`;
    } else {
      return [];
    }
    out.push(`${base}\\TomSecretsManager\\run`);
  } else {
    const user = uid();
    const variable = operatingSystem === 'macos' ? 'TMPDIR' : 'XDG_RUNTIME_DIR';
    const value = environment[variable] ?? '';
    if (value.startsWith('/')) out.push(`${strip(value, false)}/tsm`);
    if (operatingSystem !== 'macos' && user !== undefined) {
      const run = `/run/user/${user}`;
      const facts = lstat(run);
      if (
        facts !== undefined &&
        facts.type === 'directory' &&
        facts.owner === user &&
        (facts.mode & 0o077) === 0
      ) {
        out.push(`${run}/tsm`);
      }
    }
    out.push(`/tmp/tsm-${user}`);
  }
  return [...new Set(out)];
}

function holds(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

/**
 * The location of the service (protocol.md 3.1) for [operatingSystem]
 * (others than `macos` and `windows` are treated as `linux`), [environment]
 * and the numeric user id [uid] (needed only for the `/run/user/<uid>` and
 * `/tmp/tsm-<uid>` candidates). Without [lookFor] the first candidate, where
 * a service binds; with `client` or `admin` the first candidate holding that
 * endpoint, else the first.
 */
export function discover(
  operatingSystem: string,
  environment: Readonly<Record<string, string | undefined>>,
  uid: () => number | undefined = () => process.getuid?.(),
  lstat: (path: string) => FileFacts | undefined = lstatFacts,
  lookFor?: 'client' | 'admin',
): Location {
  const windows = operatingSystem === 'windows';
  const found = candidates(operatingSystem, environment, uid, lstat);
  if (found.length === 0) {
    return { kind: 'noRuntimeDirectory', reason: 'no_runtime_directory' };
  }
  let directory = found[0]!;
  if (lookFor !== undefined) {
    const name = `${lookFor}.${windows ? 'port' : 'sock'}`;
    const separator = windows ? '\\' : '/';
    directory = found.find((d) => holds(`${d}${separator}${name}`)) ?? directory;
  }
  if (windows) {
    return {
      kind: 'endpoints',
      directory,
      clientPortFile: `${directory}\\client.port`,
      clientTokenFile: `${directory}\\client.token`,
      adminPortFile: `${directory}\\admin.port`,
    };
  }
  return {
    kind: 'endpoints',
    directory,
    clientSocket: `${directory}/client.sock`,
    adminSocket: `${directory}/admin.sock`,
  };
}

/** [text] without one trailing LF or CR LF. */
export function stripLineEnd(text: string): string {
  if (text.endsWith('\r\n')) return text.substring(0, text.length - 2);
  if (text.endsWith('\n')) return text.substring(0, text.length - 1);
  return text;
}

/**
 * The port of a port file's [text] (decimal 1-65535, no sign or leading
 * zero, at most one trailing LF or CR LF), or undefined when unreadable.
 */
export function readPortFile(text: string): number | undefined {
  const body = stripLineEnd(text);
  if (!/^[1-9][0-9]{0,4}$/.test(body)) return undefined;
  const port = Number.parseInt(body, 10);
  return port <= 65535 ? port : undefined;
}
