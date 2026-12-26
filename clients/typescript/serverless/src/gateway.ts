// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { randomBytes } from 'node:crypto';
import * as https from 'node:https';
import { isIP } from 'node:net';
import type { Duplex } from 'node:stream';
import * as tls from 'node:tls';

import { sha256Hex } from './encoding.js';
import { ServerlessError } from './errors.js';
import { processEnvironment, type Environment } from './http.js';
import { proofFromEnvironment, type Proof } from './proof.js';
import { binding, checkSession, type Session } from './session.js';
import { parseApproverKeys, type ApproverKey } from './signatures.js';
import { ServerlessValue } from './value.js';

/** One reference of a `getMany`: the tsm reference and, when it names one, the field. */
export interface Ref {
  readonly ref: string;
  readonly field?: string;
}

/** The options of `get` and `getMany`. */
export interface GetOptions {
  /** The field (`get` only; default the reference's own or Password). */
  readonly field?: string;
  /** Read the value again instead of the one kept. */
  readonly refresh?: boolean;
  /**
   * Wait for an approval or an unlock on the approver side; false (the
   * default, what a function starting cold wants) answers
   * `approval_needed` at once.
   */
  readonly wait?: boolean;
}

/** The options of a {@link GatewayClient}. */
export interface GatewayClientOptions {
  /** The gateway, `https://host:port`. */
  readonly url: string;
  /** Its server group. */
  readonly group: string;
  /** The approver keys of the group the function trusts. */
  readonly approvers: readonly ApproverKey[];
  /** Makes the function's platform proof. */
  readonly proof: Proof;
  /** How long one call may take, in milliseconds (default 30 s). */
  readonly timeoutMs?: number;
  /**
   * How long a request whose connection is refused, reset or closed before
   * an answer is tried again, in milliseconds (protocol.md 6.31
   * `retryWindowMs`; default 10 s; 0: never). The values kept and the
   * session survive it.
   */
  readonly retryWindowMs?: number;
  /** The clock (default the system's). */
  readonly now?: () => Date;
}

const maxReferenceBytes = 1024;

/** How long a refused or dropped request is tried again by default, in ms. */
export const defaultRetryWindowMs = 10_000;

/** The longest wait between two attempts of a request, in ms. */
const maxRetryWaitMs = 1_000;

/** The error codes of a connection refused, reset or closed before an answer. */
const droppedCodes = new Set(['ECONNREFUSED', 'ECONNRESET', 'ECONNABORTED', 'EPIPE']);

/** A connection to the gateway refused or dropped: tried again. */
class Refused extends Error {}

function key(r: Ref): string {
  return r.field ? `${r.ref}#${r.field}` : r.ref;
}

function checkRef(ref: string): void {
  if (ref === '' || Buffer.byteLength(ref, 'utf8') > maxReferenceBytes) {
    throw new ServerlessError('malformed', `a reference is 1 to ${maxReferenceBytes} bytes`);
  }
}

function failure(m: Record<string, unknown>): ServerlessError {
  const details = m['details'] as Record<string, unknown> | undefined;
  return new ServerlessError(
    typeof m['kind'] === 'string' ? m['kind'] : 'internal',
    typeof m['message'] === 'string' && m['message'] !== '' ? m['message'] : 'the gateway refused',
    typeof details?.['reason'] === 'string' ? details['reason'] : undefined,
  );
}

/**
 * A {@link Refused} when [cause] is a connection refused, reset or closed
 * before an answer, else a {@link ServerlessError} (`transport`).
 */
function transportError(message: string, cause: Error): Error {
  const code = (cause as NodeJS.ErrnoException).code;
  if (code !== undefined && droppedCodes.has(code)) return new Refused(cause.message);
  return new ServerlessError('transport', message);
}

function valueOf(m: Record<string, unknown>): ServerlessValue {
  const value = m['value'];
  const version = m['version'] as Record<string, unknown> | undefined;
  if (typeof value !== 'string' || version === null || typeof version !== 'object') {
    throw new ServerlessError('transport', 'the gateway answered no value');
  }
  const binary = m['encoding'] === 'base64';
  return new ServerlessValue(
    binary ? Buffer.from(value, 'base64') : Buffer.from(value, 'utf8'),
    !binary,
    `${String(version['modified'])} ${String(version['revision'])}`,
  );
}

/**
 * A function's client of a network gateway (protocol.md 6.30, L-B). It
 * opens a session with the proof, takes it only when one of the approvers
 * signed the member statement naming the answering member and that member
 * signed it for the TLS certificate the connection shows, and then reads
 * values. No root is trusted: once a session is open, a new connection must
 * show the certificate the member signed before anything is sent on it.
 * The session is opened again when it ends or the gateway forgot it.
 * A request whose connection is refused, reset or closed before an answer
 * is tried again for `retryWindowMs` (protocol.md 6.31: a gateway member
 * restarted in a rolling update fails no call). Values are kept per process with their versions until a refresh or
 * {@link clear}.
 */
export class GatewayClient {
  readonly url: URL;
  readonly group: string;
  readonly approvers: readonly ApproverKey[];
  readonly proof: Proof;
  readonly timeoutMs: number;
  readonly retryWindowMs: number;
  readonly #now: () => Date;
  #session: Session | undefined;
  #pin: string | undefined;
  #agent: https.Agent | undefined;
  #values = new Map<string, ServerlessValue>();
  #queue: Promise<unknown> = Promise.resolve();

  constructor(options: GatewayClientOptions) {
    const url = new URL(options.url);
    if (url.protocol !== 'https:' || url.host === '') {
      throw new ServerlessError('malformed', `the gateway is https://host:port, not ${options.url}`);
    }
    if (!options.group || options.approvers.length === 0) {
      throw new ServerlessError('malformed', 'a gateway client needs its group and the approver keys');
    }
    this.url = url;
    this.group = options.group;
    this.approvers = options.approvers;
    this.proof = options.proof;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.retryWindowMs = options.retryWindowMs ?? defaultRetryWindowMs;
    this.#now = options.now ?? (() => new Date());
  }

  /**
   * A client from `env`: `TSM_GATEWAY` (`https://host:port`),
   * `TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS` (the group's approver keys
   * as `tsm groups bundle` prints them), the proof from
   * {@link proofFromEnvironment}.
   */
  static fromEnvironment(env: Environment = processEnvironment): GatewayClient {
    const url = env('TSM_GATEWAY');
    const group = env('TSM_GATEWAY_GROUP');
    const keys = env('TSM_GROUP_APPROVERS');
    if (!url || !group || !keys) {
      throw new ServerlessError(
        'malformed',
        "TSM_GATEWAY (https), TSM_GATEWAY_GROUP and TSM_GROUP_APPROVERS name the gateway, its group and the group's approver keys",
      );
    }
    return new GatewayClient({ url, group, approvers: parseApproverKeys(keys), proof: proofFromEnvironment(undefined, env) });
  }

  /** The open session's subject, or undefined. */
  get subject(): string | undefined {
    return this.#session?.subject;
  }

  // The agent's connections: a TLS connection checked before it is handed
  // to the request (so nothing is written on a connection showing another
  // certificate once a session is open).
  #client(): https.Agent {
    if (this.#agent) return this.#agent;
    const agent = new https.Agent({ keepAlive: true, maxSockets: 4 });
    const pinned = (): string | undefined => this.#pin;
    (agent as unknown as { createConnection: unknown }).createConnection = (
      options: tls.ConnectionOptions,
      callback: (err: Error | null, socket?: Duplex) => void,
    ): undefined => {
      const socket = tls.connect({
        ...options,
        // Why: the gateway's certificate is self-signed or private; it is
        // checked by its hash, which the member signs.
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
        minVersion: 'TLSv1.2',
      });
      socket.once('secureConnect', () => {
        const pin = pinned();
        if (pin !== undefined && sha256Hex(socket.getPeerCertificate(false).raw) !== pin) {
          socket.destroy();
          callback(new Error("the gateway's certificate is not the one its member signed"));
          return;
        }
        callback(null, socket);
      });
      socket.once('error', (e) => callback(e));
      return undefined;
    };
    this.#agent = agent;
    return agent;
  }

  /**
   * {@link #postOnce}, tried again while the connection is refused, reset
   * or closed before an answer (transport level only, never an HTTP status)
   * until `retryWindowMs` has passed since the first failure, waiting
   * 100 ms, then twice as long up to a second (protocol.md 6.31).
   */
  async #post(path: string, body: unknown, token?: string): Promise<{ answer: Record<string, unknown>; tls: string }> {
    let deadline: number | undefined;
    let wait = 100;
    for (;;) {
      try {
        return await this.#postOnce(path, body, token);
      } catch (e) {
        if (!(e instanceof Refused)) throw e;
        const now = Date.now();
        deadline ??= now + this.retryWindowMs;
        if (now >= deadline) {
          throw new ServerlessError('transport', `the gateway cannot be reached: ${e.message}`);
        }
        await new Promise((resolve) => setTimeout(resolve, Math.min(wait, deadline! - now)));
        wait = Math.min(wait * 2, maxRetryWaitMs);
      }
    }
  }

  #postOnce(path: string, body: unknown, token?: string): Promise<{ answer: Record<string, unknown>; tls: string }> {
    const data = Buffer.from(JSON.stringify(body));
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: this.url.hostname,
          port: this.url.port || 443,
          path,
          method: 'POST',
          agent: this.#client(),
          servername: isIP(this.url.hostname) ? undefined : this.url.hostname,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': String(data.length),
            ...(token ? { Authorization: `Tsm ${token}` } : {}),
          },
        },
        (res) => {
          const socket = res.socket as tls.TLSSocket;
          const cert = typeof socket.getPeerCertificate === 'function' ? socket.getPeerCertificate(false) : undefined;
          const hash = cert?.raw ? sha256Hex(cert.raw) : '';
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            let answer: unknown;
            try {
              answer = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
              answer = undefined;
            }
            if (answer === null || typeof answer !== 'object' || Array.isArray(answer)) {
              reject(new ServerlessError('transport', `the gateway answered no object (${res.statusCode})`));
              return;
            }
            resolve({ answer: answer as Record<string, unknown>, tls: hash });
          });
          res.on('error', (e) => reject(transportError(`the gateway's answer: ${e.message}`, e)));
        },
      );
      req.setTimeout(this.timeoutMs, () => req.destroy(new Error(`no answer within ${this.timeoutMs} ms`)));
      req.on('error', (e) => reject(transportError(`the gateway cannot be reached: ${e.message}`, e)));
      req.end(data);
    });
  }

  // Calls run one after another, so a session is opened once.
  #serial<T>(work: () => Promise<T>): Promise<T> {
    const next = this.#queue.then(work, work);
    this.#queue = next.catch(() => undefined);
    return next;
  }

  /** Opens a session (again) and answers it after the check. */
  openSession(): Promise<Session> {
    return this.#serial(() => this.#openSession());
  }

  async #openSession(): Promise<Session> {
    this.#session = undefined;
    this.#pin = undefined;
    const nonce = randomBytes(32);
    const proof = await this.proof(binding(this.group, nonce));
    const { answer, tls: hash } = await this.#post('/v1/session', {
      op: 'gateway.auth',
      proof,
      nonce: nonce.toString('base64'),
    });
    if (answer['op'] === 'error') throw failure(answer);
    let session: Session;
    try {
      session = checkSession(answer, nonce, this.group, this.approvers, hash, this.#now());
    } catch (e) {
      // Connections of a gateway that failed the check are not kept.
      this.#agent?.destroy();
      this.#agent = undefined;
      throw e;
    }
    this.#session = session;
    // The session's own connection showed this certificate (its hash is
    // what was checked), so it is kept; new ones must show it too.
    this.#pin = hash;
    return session;
  }

  async #call(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.#serial(async () => {
      if (!this.#session || this.#session.expires.getTime() <= this.#now().getTime() + 30_000) {
        await this.#openSession();
      }
      let { answer, tls: hash } = await this.#post('/v1/client', request, this.#session!.token);
      const details = answer['details'] as Record<string, unknown> | undefined;
      if (answer['op'] === 'error' && details?.['reason'] === 'session') {
        // The gateway restarted or forgot it: once more with a new one.
        await this.#openSession();
        ({ answer, tls: hash } = await this.#post('/v1/client', request, this.#session!.token));
      }
      if (hash !== this.#pin) {
        throw new ServerlessError('session', 'the answer came over a connection with another certificate', 'tls');
      }
      return answer;
    });
  }

  #timeout(wait?: boolean): number {
    return wait ? this.timeoutMs : 0;
  }

  /**
   * The value of `ref`: the one kept when this process read it before,
   * unless `options.refresh`. Throws {@link ServerlessError}.
   */
  async get(ref: string, options: GetOptions = {}): Promise<ServerlessValue> {
    checkRef(ref);
    const k = key({ ref, field: options.field });
    const kept = this.#values.get(k);
    if (kept && !options.refresh) return kept;
    const answer = await this.#call({
      op: 'get',
      ref,
      ...(options.field ? { field: options.field } : {}),
      wait: options.wait ?? false,
      timeoutMs: this.#timeout(options.wait),
    });
    if (answer['op'] !== 'value') throw failure(answer);
    const value = valueOf(answer);
    this.#values.set(k, value);
    return value;
  }

  /**
   * The values of `refs` in one request: each a value or, in its place, a
   * {@link ServerlessError}. Values are kept as by {@link get}.
   */
  async getMany(refs: readonly Ref[], options: Omit<GetOptions, 'field'> = {}): Promise<Array<ServerlessValue | ServerlessError>> {
    refs.forEach((r) => checkRef(r.ref));
    const results: Array<ServerlessValue | ServerlessError | undefined> = refs.map((r) =>
      options.refresh ? undefined : this.#values.get(key(r)),
    );
    const missing = refs.map((_, i) => i).filter((i) => results[i] === undefined);
    if (missing.length > 0) {
      const answer = await this.#call({
        op: 'getMany',
        refs: missing.map((i) => ({ ref: refs[i]!.ref, ...(refs[i]!.field ? { field: refs[i]!.field } : {}) })),
        wait: options.wait ?? false,
        timeoutMs: this.#timeout(options.wait),
      });
      if (answer['op'] !== 'values') throw failure(answer);
      const list = Array.isArray(answer['results']) ? (answer['results'] as unknown[]) : [];
      missing.forEach((i, j) => {
        const r = list[j] as Record<string, unknown> | undefined;
        if (!r || typeof r !== 'object') {
          results[i] = new ServerlessError('internal', 'no answer');
        } else if (r['op'] === 'value') {
          try {
            const v = valueOf(r);
            this.#values.set(key(refs[i]!), v);
            results[i] = v;
          } catch (e) {
            results[i] = e as ServerlessError;
          }
        } else {
          results[i] = failure(r);
        }
      });
    }
    return results as Array<ServerlessValue | ServerlessError>;
  }

  /** Forgets the values kept. */
  clear(): void {
    this.#values.clear();
  }

  /** Closes the connections. */
  close(): void {
    this.#agent?.destroy();
    this.#agent = undefined;
  }
}
