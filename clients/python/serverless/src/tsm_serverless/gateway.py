# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""A function's client of a network gateway (protocol.md 6.30, L-B)."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import secrets
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from ._core import ApproverKey, ServerlessError, Value, parse_approver_keys
from .identity import Environment, Proof, process_environment, proof_from_environment
from .session import Session, binding, check_session

Ref = Tuple[str, Optional[str]]
"""One reference of a ``get_many``: the tsm reference and the field (or None)."""

_MAX_REFERENCE_BYTES = 1024

DEFAULT_RETRY_WINDOW = 10.0
"""How long a request whose connection is refused or dropped is tried again
by default, in seconds (protocol.md 6.31 ``retryWindowMs``)."""

_MAX_RETRY_WAIT = 1.0

# The connection was refused, reset or closed before an answer: a gateway
# member restarting. A timeout, a name that does not resolve or a certificate
# that does not match is no restart.
_RESTARTING = (
    ConnectionError,
    http.client.RemoteDisconnected,
    http.client.IncompleteRead,
    ssl.SSLEOFError,
    ssl.SSLZeroReturnError,
)


class _Refused(Exception):
    """A connection to the gateway refused or dropped: tried again."""


def _key(ref: str, field: Optional[str]) -> str:
    return f"{ref}#{field}" if field else ref


def _check_ref(ref: str) -> None:
    if not isinstance(ref, str) or not ref or len(ref.encode("utf-8")) > _MAX_REFERENCE_BYTES:
        raise ServerlessError("malformed", f"a reference is 1 to {_MAX_REFERENCE_BYTES} bytes")


def _failure(m: Dict[str, Any]) -> ServerlessError:
    details = m.get("details") if isinstance(m.get("details"), dict) else {}
    return ServerlessError(
        m["kind"] if isinstance(m.get("kind"), str) else "internal",
        m["message"] if isinstance(m.get("message"), str) and m["message"] else "the gateway refused",
        details.get("reason") if isinstance(details.get("reason"), str) else None,
    )


def _value_of(m: Dict[str, Any]) -> Value:
    value, version = m.get("value"), m.get("version")
    if not isinstance(value, str) or not isinstance(version, dict):
        raise ServerlessError("transport", "the gateway answered no value")
    binary = m.get("encoding") == "base64"
    data = base64.b64decode(value) if binary else value.encode("utf-8")
    return Value(data, not binary, f"{version.get('modified')} {version.get('revision')}")


class GatewayClient:
    """A function's client of a network gateway. It opens a session with
    ``proof``, takes it only when one of ``approvers`` signed the member
    statement naming the answering member and that member signed it for the
    TLS certificate the connection shows, and then reads values. No root is
    trusted: a new connection's certificate is checked against the signed
    one before anything is sent on it. The session is opened again when it
    ends or the gateway forgot it. Values are kept per process with their
    versions until a refresh or :meth:`clear`. A request whose connection is
    refused, reset or closed before an answer is tried again for
    ``retry_window`` seconds (protocol.md 6.31: a gateway member restarted
    in a rolling update fails no call; default 10, 0: never), waiting 100
    ms, then twice as long each time up to a second; the values kept and the
    session survive it. Thread-safe (calls run one at a time)."""

    def __init__(self, url: str, group: str, approvers: Sequence[ApproverKey], proof: Proof,
                 timeout: float = 30.0, now: Optional[Callable[[], datetime]] = None,
                 retry_window: float = DEFAULT_RETRY_WINDOW):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ServerlessError("malformed", f"the gateway is https://host:port, not {url}")
        if not group or not approvers:
            raise ServerlessError("malformed", "a gateway client needs its group and the approver keys")
        self.url = url
        self.group = group
        self.approvers = list(approvers)
        self.proof = proof
        self.timeout = timeout
        self.retry_window = retry_window
        self._host = parts.hostname
        self._port = parts.port or 443
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self._session: Optional[Session] = None
        self._pin: Optional[str] = None
        self._conn: Optional[http.client.HTTPSConnection] = None
        self._values: Dict[str, Value] = {}

    @classmethod
    def from_environment(cls, env: Environment = process_environment) -> "GatewayClient":
        """A client from ``env``: ``TSM_GATEWAY`` (``https://host:port``),
        ``TSM_GATEWAY_GROUP``, ``TSM_GROUP_APPROVERS`` (the group's approver
        keys as ``tsm groups bundle`` prints them), the proof from
        :func:`proof_from_environment`."""
        url, group, keys = env("TSM_GATEWAY"), env("TSM_GATEWAY_GROUP"), env("TSM_GROUP_APPROVERS")
        if not url or not group or not keys:
            raise ServerlessError(
                "malformed",
                "TSM_GATEWAY (https), TSM_GATEWAY_GROUP and TSM_GROUP_APPROVERS name the gateway, "
                "its group and the group's approver keys",
            )
        return cls(url, group, parse_approver_keys(keys), proof_from_environment(None, env))

    @property
    def subject(self) -> Optional[str]:
        """The open session's subject, or None."""
        return self._session.subject if self._session else None

    def _connection(self) -> http.client.HTTPSConnection:
        if self._conn is not None and self._conn.sock is not None:
            return self._conn
        context = ssl.create_default_context()
        # Why: the gateway's certificate is self-signed or private; it is
        # checked by its hash, which the member signs.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(self._host, self._port, timeout=self.timeout, context=context)
        try:
            conn.connect()
        except _RESTARTING as e:
            raise _Refused(e) from None
        except OSError as e:
            raise ServerlessError("transport", f"the gateway cannot be reached: {e}") from None
        if self._pin is not None and self._hash(conn) != self._pin:
            conn.close()
            raise ServerlessError("session", "the gateway's certificate is not the one its member signed", "tls")
        self._conn = conn
        return conn

    @staticmethod
    def _hash(conn: http.client.HTTPSConnection) -> str:
        der = conn.sock.getpeercert(binary_form=True) if conn.sock else None
        return hashlib.sha256(der).hexdigest() if der else ""

    def _post(self, path: str, body: Dict[str, Any], token: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
        """:meth:`_post_once`, tried again while the connection is refused
        or drops until ``retry_window`` has passed since the first failure,
        waiting 100 ms, then twice as long up to a second (protocol.md
        6.31). An HTTP status is an answer and never tried again."""
        deadline: Optional[float] = None
        wait = 0.1
        while True:
            try:
                return self._post_once(path, body, token)
            except _Refused as refused:
                now = time.monotonic()
                if deadline is None:
                    deadline = now + max(self.retry_window, 0.0)
                if now >= deadline:
                    raise ServerlessError(
                        "transport", f"the gateway cannot be reached: {refused.args[0]}"
                    ) from None
                time.sleep(min(wait, deadline - now))
                wait = min(wait * 2, _MAX_RETRY_WAIT)

    def _post_once(self, path: str, body: Dict[str, Any],
                   token: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
        data = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Tsm {token}"
        for attempt in (0, 1):
            conn = self._connection()
            cert = self._hash(conn)
            try:
                conn.request("POST", path, body=data, headers=headers)
                response = conn.getresponse()
                text = response.read()
                break
            except _RESTARTING as e:
                # A kept connection the gateway closed: once more on a new
                # one; then the gateway is restarting.
                self.close()
                if attempt:
                    raise _Refused(e) from None
            except (OSError, http.client.HTTPException) as e:
                self.close()
                raise ServerlessError("transport", f"the gateway cannot be reached: {e}") from None
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise ServerlessError("transport", f"the gateway answered no object ({response.status})")
        return answer, cert

    def open_session(self) -> Session:
        """Opens a session (again) and answers it after the check."""
        with self._lock:
            return self._open_session()

    def _open_session(self) -> Session:
        self._session = None
        self._pin = None
        nonce = secrets.token_bytes(32)
        proof = self.proof(binding(self.group, nonce))
        answer, cert = self._post("/v1/session", {
            "op": "gateway.auth", "proof": proof, "nonce": base64.b64encode(nonce).decode(),
        })
        if answer.get("op") == "error":
            raise _failure(answer)
        try:
            session = check_session(answer, nonce, self.group, self.approvers, cert, self._now())
        except ServerlessError:
            # A connection of a gateway that failed the check is not kept.
            self.close()
            raise
        self._session = session
        # The session's own connection showed this certificate (its hash is
        # what was checked), so it is kept; new ones must show it too.
        self._pin = cert
        return session

    def _call(self, request: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if self._session is None or self._session.expires <= self._now() + timedelta(seconds=30):
                self._open_session()
            answer, cert = self._post("/v1/client", request, self._session.token)
            details = answer.get("details") if isinstance(answer.get("details"), dict) else {}
            if answer.get("op") == "error" and details.get("reason") == "session":
                # The gateway restarted or forgot it: once more with a new one.
                self._open_session()
                answer, cert = self._post("/v1/client", request, self._session.token)
            if cert != self._pin:
                raise ServerlessError("session", "the answer came over a connection with another certificate", "tls")
            return answer

    def _timeout_ms(self, wait: bool) -> int:
        return int(self.timeout * 1000) if wait else 0

    def get(self, ref: str, field: Optional[str] = None, refresh: bool = False, wait: bool = False) -> Value:
        """The value of ``ref`` (``field``, default the reference's own or
        Password): the one kept when this process read it before, unless
        ``refresh``. ``wait``: wait for an approval or an unlock on the
        approver side (a cold start wants the default, ``approval_needed``
        at once). Raises :class:`ServerlessError`."""
        _check_ref(ref)
        k = _key(ref, field)
        if not refresh and k in self._values:
            return self._values[k]
        request: Dict[str, Any] = {"op": "get", "ref": ref, "wait": wait, "timeoutMs": self._timeout_ms(wait)}
        if field:
            request["field"] = field
        answer = self._call(request)
        if answer.get("op") != "value":
            raise _failure(answer)
        value = _value_of(answer)
        self._values[k] = value
        return value

    def get_many(self, refs: Sequence[Union[str, Ref]], refresh: bool = False,
                 wait: bool = False) -> List[Union[Value, ServerlessError]]:
        """The values of ``refs`` (references, or ``(ref, field)`` pairs) in
        one request: each a value or, in its place, a
        :class:`ServerlessError`. Values are kept as by :meth:`get`."""
        pairs = [(r, None) if isinstance(r, str) else (r[0], r[1]) for r in refs]
        for ref, _ in pairs:
            _check_ref(ref)
        results: List[Optional[Union[Value, ServerlessError]]] = [
            None if refresh else self._values.get(_key(ref, field)) for ref, field in pairs
        ]
        missing = [i for i, r in enumerate(results) if r is None]
        if missing:
            answer = self._call({
                "op": "getMany",
                "refs": [dict({"ref": pairs[i][0]}, **({"field": pairs[i][1]} if pairs[i][1] else {})) for i in missing],
                "wait": wait,
                "timeoutMs": self._timeout_ms(wait),
            })
            if answer.get("op") != "values":
                raise _failure(answer)
            listed = answer.get("results") if isinstance(answer.get("results"), list) else []
            for j, i in enumerate(missing):
                r = listed[j] if j < len(listed) else None
                if not isinstance(r, dict):
                    results[i] = ServerlessError("internal", "no answer")
                elif r.get("op") == "value":
                    try:
                        value = _value_of(r)
                        self._values[_key(*pairs[i])] = value
                        results[i] = value
                    except ServerlessError as e:
                        results[i] = e
                else:
                    results[i] = _failure(r)
        return results  # type: ignore[return-value]

    def clear(self) -> None:
        """Forgets the values kept."""
        self._values.clear()

    def close(self) -> None:
        """Closes the connection."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "GatewayClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
