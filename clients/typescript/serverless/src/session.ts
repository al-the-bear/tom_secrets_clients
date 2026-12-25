// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import { fromBase64, lps, sha256Hex } from './encoding.js';
import { ServerlessError } from './errors.js';
import { signedByApprover, verifyComposite, type ApproverKey } from './signatures.js';

/** The context a member signs a gateway session under. */
export const gatewayContext = 'tsm-gateway-v1';

/** How long a gateway session lasts (protocol.md 6.30), in milliseconds. */
export const sessionLifetimeMs = 15 * 60 * 1000;

const groupMembersLabel = 'tsm-groupmembers-v1';
const groupMembersFields = ['group', 'version', 'members', 'approvers', 'written', 'writer'] as const;

/**
 * What a function's platform proof is bound to for a session: SHA-256 of
 * lp("tsm-gateway-v1") || lp(group) || nonce, in hex.
 */
export function binding(group: string, nonce: Uint8Array): string {
  return sha256Hex(Buffer.concat([lps(gatewayContext), lps(group), nonce]));
}

/** What the member signs: nonce || lp(subject) || lp(token) || lp(tls). */
export function sessionBytes(nonce: Uint8Array, subject: string, token: string, tls: string): Buffer {
  return Buffer.concat([nonce, lps(subject), lps(token), lps(tls)]);
}

/** A gateway session the function's check took. */
export interface Session {
  readonly token: string;
  readonly expires: Date;
  readonly subject: string;
  /** The device name of the group member that answered. */
  readonly member: string;
  /** The SHA-256 (hex) of the certificate the member signed it for. */
  readonly tls: string;
}

/**
 * Checks a `gateway.session` answer as protocol.md 6.30 says: the member
 * statement is of `group` and signed by one of `approvers`, it names the
 * answering identity as an active member, that identity signed the
 * session for `nonce` and the certificate it names, that certificate is
 * the connection's (`tls`, the SHA-256 hex of its DER), and the session
 * has not expired. A refusal is a {@link ServerlessError} of kind
 * `session` with the reason `format`, `group`, `member`, `signature`,
 * `tls` or `expired`.
 */
export function checkSession(
  answer: Record<string, unknown>,
  nonce: Uint8Array,
  group: string,
  approvers: readonly ApproverKey[],
  tls: string,
  now: Date = new Date(),
): Session {
  const refuse = (reason: string, message: string): never => {
    throw new ServerlessError('session', message, reason);
  };
  const { token, subject, expires, identity, tls: signedTls, group: statement, signature } = answer;
  if (
    answer['op'] !== 'gateway.session' ||
    typeof token !== 'string' ||
    typeof subject !== 'string' ||
    typeof expires !== 'string' ||
    typeof identity !== 'string' ||
    typeof signedTls !== 'string' ||
    statement === null ||
    typeof statement !== 'object' ||
    Array.isArray(statement) ||
    typeof signature !== 'string'
  ) {
    return refuse('format', 'not a gateway.session');
  }
  const until = new Date(expires);
  if (Number.isNaN(until.getTime())) return refuse('format', 'no expiry');
  if (until.getTime() <= now.getTime()) return refuse('expired', `the session expired at ${expires}`);
  const identityKey = fromBase64(identity);
  const sig = fromBase64(signature);
  if (!identityKey || !sig) return refuse('format', 'the identity or signature is no base64');
  const members = statement as Record<string, unknown>;
  if (members['group'] !== group || !signedByApprover(groupMembersLabel, groupMembersFields, members, approvers)) {
    return refuse('group', `the member statement is not signed by an approver of ${group} this function trusts`);
  }
  const id = sha256Hex(identityKey);
  const list = Array.isArray(members['members']) ? (members['members'] as unknown[]) : [];
  const member = list.find((m) => {
    const r = m as Record<string, unknown> | null;
    return r !== null && typeof r === 'object' && r['identity'] === id && r['state'] === 'active';
  }) as Record<string, unknown> | undefined;
  if (!member) return refuse('member', `the gateway is not an active member of ${group}`);
  if (!verifyComposite(identityKey, sessionBytes(nonce, subject, token, signedTls), sig, Buffer.from(gatewayContext))) {
    return refuse('signature', 'the session is not signed by the member');
  }
  if (signedTls !== tls) return refuse('tls', "the connection's certificate is not the one the member signed");
  return { token, expires: until, subject, member: String(member['device'] ?? '?'), tls };
}
