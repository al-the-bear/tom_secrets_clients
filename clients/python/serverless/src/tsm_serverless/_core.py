# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The errors, values, encodings and signature checks the rest builds on."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey


class ServerlessError(Exception):
    """A failure of a gateway call or a bundle.

    ``kind`` is the protocol's error kind (``denied``, ``unavailable``,
    ``rate_limited``, ``malformed``, ``not_found``, ...) or one of this
    package's: ``session`` (the gateway's session was refused by the
    function's check; ``reason`` says why: ``format``, ``group``,
    ``member``, ``signature``, ``tls``, ``expired``), ``transport``, and for
    bundles ``format``, ``expired``, ``kms``, ``sealed``, ``missing``,
    ``invalid``.
    """

    def __init__(self, kind: str, message: str, reason: Optional[str] = None):
        super().__init__(f"{kind} ({reason}): {message}" if reason else f"{kind}: {message}")
        self.kind = kind
        self.message = message
        self.reason = reason


class Value:
    """A value read through the gateway or from a bundle: its bytes, whether
    it is text, and the entry's version (``<modified> <revision>``).
    ``str``, ``repr`` and formatting never show the value."""

    __slots__ = ("_bytes", "is_text", "version")

    def __init__(self, data: bytes, is_text: bool, version: str):
        self._bytes = bytearray(data)
        self.is_text = is_text
        self.version = version

    @property
    def text(self) -> str:
        """The value as text (a binary value as its bytes read as UTF-8,
        what is no UTF-8 replaced)."""
        return bytes(self._bytes).decode("utf-8", "replace")

    @property
    def bytes(self) -> bytes:
        """A copy of the value's bytes."""
        return bytes(self._bytes)

    def dispose(self) -> None:
        """Overwrites the value's bytes; the value is empty afterwards."""
        for i in range(len(self._bytes)):
            self._bytes[i] = 0
        self._bytes = bytearray()

    def __repr__(self) -> str:
        return f"Value(@{self.version})"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)


def lp(data: bytes) -> bytes:
    """protocol.md 9.1's length prefix: the length as 4 bytes big-endian, then the bytes."""
    return len(data).to_bytes(4, "big") + data


def lps(text: str) -> bytes:
    """``lp`` of a string's UTF-8."""
    return lp(text.encode("utf-8"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    """Canonical JSON: object members sorted at every depth, no whitespace,
    escaped as Dart's jsonEncode does (quote, backslash, control characters;
    everything else as UTF-8), so the bytes are the ones the Dart side signs."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_B64 = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")


def from_base64(text: Any) -> Optional[bytes]:
    """Strict standard base64: None when ``text`` is not."""
    if not isinstance(text, str) or len(text) % 4 or not _B64.match(text):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


# --- signatures ------------------------------------------------------------

_ML_PK = 1952
_ML_SIG = 3309
_ED_PK = 32
_ED_SIG = 64
_COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
_COMPOSITE_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != _ED_PK or len(signature) != _ED_SIG:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _mldsa65_verify(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    if len(public_key) != _ML_PK or len(signature) != _ML_SIG:
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_composite(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    """Whether ``signature`` is a valid composite ML-DSA-65 + Ed25519
    signature (RFC 10073, the service identity's algorithm) of ``message``
    under ``public_key`` (ML-DSA-65's key, then Ed25519's) and the
    application ``context``: both halves must verify. Malformed input is an
    invalid signature."""
    if len(public_key) != _ML_PK + _ED_PK or len(signature) != _ML_SIG + _ED_SIG or len(context) > 255:
        return False
    m = _COMPOSITE_PREFIX + _COMPOSITE_LABEL + bytes([len(context)]) + context + hashlib.sha512(message).digest()
    return _mldsa65_verify(public_key[:_ML_PK], m, signature[:_ML_SIG], _COMPOSITE_LABEL) and _ed25519_verify(
        public_key[_ML_PK:], m, signature[_ML_SIG:]
    )


@dataclass(frozen=True)
class ApproverKey:
    """The public half of a group approver's key (protocol.md 9.2): Ed25519
    and ML-DSA-65 used together."""

    ed25519: bytes
    ml_dsa65: bytes

    @property
    def key_id(self) -> str:
        """The first 16 bytes of SHA-256(lp(label) || lp(ed25519) ||
        lp(ml-dsa-65)) in lower-case hex."""
        return hashlib.sha256(lps("tsm-approver-key-v1") + lp(self.ed25519) + lp(self.ml_dsa65)).digest()[:16].hex()


def parse_approver_keys(keys: Any) -> list:
    """The group's approver keys as ``tsm groups bundle`` prints them
    (``TSM_GROUP_APPROVERS``): a JSON array (text or parsed) whose items are
    each ``{ed25519, mlDsa65}`` (base64) or ``{device, approverKey}``."""
    items = keys
    if isinstance(keys, str):
        try:
            items = json.loads(keys)
        except ValueError:
            raise ServerlessError("malformed", "the approver keys are a JSON array of keys") from None
    if not isinstance(items, list):
        raise ServerlessError("malformed", "the approver keys are a JSON array of keys")
    out = []
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("approverKey"), dict):
            item = item["approverKey"]
        ed = from_base64(item.get("ed25519")) if isinstance(item, dict) else None
        ml = from_base64(item.get("mlDsa65")) if isinstance(item, dict) else None
        if ed is None or ml is None or len(ed) != _ED_PK or len(ml) != _ML_PK:
            raise ServerlessError("malformed", "an approver key is {ed25519, mlDsa65} in base64")
        out.append(ApproverKey(ed, ml))
    if not out:
        raise ServerlessError("malformed", "no approver key to trust")
    return out


def _member_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return canonical_json(value)


def signed_bytes(label: str, fields: Sequence[str], obj: Mapping[str, Any]) -> bytes:
    """protocol.md 9.3's signed bytes: lp(label), then lp(member text) of each field in order."""
    return lps(label) + b"".join(lps(_member_text(obj.get(f))) for f in fields)


def signed_by_approver(label: str, fields: Sequence[str], obj: Mapping[str, Any], trusted: Iterable[ApproverKey]) -> bool:
    """Whether one key of ``trusted`` signed ``obj`` under ``label`` with
    both Ed25519 and ML-DSA-65 (9.4: both required, items of the same key
    id, ML-DSA-65 with the label as its context)."""
    message = signed_bytes(label, fields, obj)
    items = obj.get("signatures")
    items = items if isinstance(items, list) else []
    context = label.encode("utf-8")
    for key in trusted:
        ed = ml = False
        for item in items:
            if not isinstance(item, dict) or item.get("keyId") != key.key_id:
                continue
            sig = from_base64(item.get("sig"))
            if sig is None:
                continue
            if item.get("alg") == "ed25519":
                ed = ed or _ed25519_verify(key.ed25519, message, sig)
            elif item.get("alg") == "ml-dsa-65":
                ml = ml or _mldsa65_verify(key.ml_dsa65, message, sig, context)
        if ed and ml:
            return True
    return False
