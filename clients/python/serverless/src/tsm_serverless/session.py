# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The gateway session (protocol.md 6.30): the binding a proof carries and
the function's check of a ``gateway.session`` answer."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional

from ._core import ApproverKey, ServerlessError, from_base64, lps, sha256_hex, signed_by_approver, verify_composite

GATEWAY_CONTEXT = "tsm-gateway-v1"
"""The context a member signs a gateway session under."""

SESSION_LIFETIME_SECONDS = 15 * 60
"""How long a gateway session lasts."""

_GROUP_MEMBERS_LABEL = "tsm-groupmembers-v1"
_GROUP_MEMBERS_FIELDS = ("group", "version", "members", "approvers", "written", "writer")


def binding(group: str, nonce: bytes) -> str:
    """What a function's platform proof is bound to for a session: SHA-256
    of lp("tsm-gateway-v1") || lp(group) || nonce, in hex."""
    return hashlib.sha256(lps(GATEWAY_CONTEXT) + lps(group) + nonce).hexdigest()


def session_bytes(nonce: bytes, subject: str, token: str, tls: str) -> bytes:
    """What the member signs: nonce || lp(subject) || lp(token) || lp(tls)."""
    return nonce + lps(subject) + lps(token) + lps(tls)


@dataclass(frozen=True)
class Session:
    """A gateway session the function's check took."""

    token: str
    expires: datetime
    subject: str
    member: str
    """The device name of the group member that answered."""
    tls: str
    """The SHA-256 (hex) of the certificate the member signed it for."""


def _parse_time(text: str) -> Optional[datetime]:
    t = text.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    # Python before 3.11 reads at most 6 fraction digits.
    if "." in t:
        head, _, rest = t.partition(".")
        digits = "".join(c for c in rest if c.isdigit())
        tail = rest[len(digits):]
        t = f"{head}.{digits[:6].ljust(6, '0')}{tail}"
    try:
        d = datetime.fromisoformat(t)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def check_session(
    answer: Mapping[str, Any],
    nonce: bytes,
    group: str,
    approvers: Iterable[ApproverKey],
    tls: str,
    now: Optional[datetime] = None,
) -> Session:
    """Checks a ``gateway.session`` answer as protocol.md 6.30 says: the
    member statement is of ``group`` and signed by one of ``approvers``, it
    names the answering identity as an active member, that identity signed
    the session for ``nonce`` and the certificate it names, that certificate
    is the connection's (``tls``, the SHA-256 hex of its DER), and the
    session has not expired. A refusal is a :class:`ServerlessError` of kind
    ``session`` with the reason ``format``, ``group``, ``member``,
    ``signature``, ``tls`` or ``expired``."""

    def refuse(reason: str, message: str):
        raise ServerlessError("session", message, reason)

    token = answer.get("token")
    subject = answer.get("subject")
    expires = answer.get("expires")
    identity = answer.get("identity")
    signed_tls = answer.get("tls")
    statement = answer.get("group")
    signature = answer.get("signature")
    if (
        answer.get("op") != "gateway.session"
        or not all(isinstance(x, str) for x in (token, subject, expires, identity, signed_tls, signature))
        or not isinstance(statement, dict)
    ):
        refuse("format", "not a gateway.session")
    until = _parse_time(expires)
    if until is None:
        refuse("format", "no expiry")
    if until <= (now or datetime.now(timezone.utc)):
        refuse("expired", f"the session expired at {expires}")
    identity_key = from_base64(identity)
    sig = from_base64(signature)
    if identity_key is None or sig is None:
        refuse("format", "the identity or signature is no base64")
    if statement.get("group") != group or not signed_by_approver(
        _GROUP_MEMBERS_LABEL, _GROUP_MEMBERS_FIELDS, statement, list(approvers)
    ):
        refuse("group", f"the member statement is not signed by an approver of {group} this function trusts")
    fingerprint = sha256_hex(identity_key)
    members = statement.get("members") if isinstance(statement.get("members"), list) else []
    member = next(
        (m for m in members if isinstance(m, dict) and m.get("identity") == fingerprint and m.get("state") == "active"),
        None,
    )
    if member is None:
        refuse("member", f"the gateway is not an active member of {group}")
    if not verify_composite(identity_key, session_bytes(nonce, subject, token, signed_tls), sig, GATEWAY_CONTEXT.encode()):
        refuse("signature", "the session is not signed by the member")
    if signed_tls != tls:
        refuse("tls", "the connection's certificate is not the one the member signed")
    return Session(token, until, subject, str(member.get("device", "?")), tls)
