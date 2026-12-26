# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The gateway client against a fake gateway on loopback: HTTPS with the
throwaway demo certificate of tom_secrets_provider's tests, a real composite
identity key, a member statement signed by a real approver key. A session is
opened with the function's proof and taken; a value is kept with its version
and read again only on refresh; get_many answers values and errors in place;
a statement no trusted approver signed, a session signed for another
certificate and a removed member are refused with no request after; a
session the gateway forgot is opened again; a gateway restarting is waited
out within the retry window, the values kept and the session opened again,
and one down longer than the window is a transport error; the client from
the environment. Demo keys and values only."""

import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import tsm_serverless as t

_FIXTURES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "dart", "tom_secrets_provider", "test", "fixtures"
)
_CERT = os.path.join(_FIXTURES, "gateway_demo_cert.pem")
_KEY = os.path.join(_FIXTURES, "gateway_demo_key.pem")
with open(_CERT, encoding="ascii") as f:
    _CERT_HASH = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def lps(s):
    b = s.encode()
    return len(b).to_bytes(4, "big") + b


class Approver:
    """An approver key: Ed25519 and ML-DSA-65."""

    def __init__(self):
        self.ed = Ed25519PrivateKey.generate()
        self.ml = MLDSA65PrivateKey.generate()
        self.key = t.ApproverKey(self.ed.public_key().public_bytes(*_RAW), self.ml.public_key().public_bytes_raw())

    @property
    def json(self):
        return {"ed25519": base64.b64encode(self.key.ed25519).decode(),
                "mlDsa65": base64.b64encode(self.key.ml_dsa65).decode()}

    def sign_statement(self, statement):
        label = "tsm-groupmembers-v1"
        fields = ["group", "version", "members", "approvers", "written", "writer"]
        msg = t.signed_bytes(label, fields, statement)
        kid = self.key.key_id
        return dict(statement, signatures=[
            {"alg": "ed25519", "keyId": kid, "sig": base64.b64encode(self.ed.sign(msg)).decode()},
            {"alg": "ml-dsa-65", "keyId": kid, "sig": base64.b64encode(self.ml.sign(msg, label.encode())).decode()},
        ])


class Identity:
    """A composite ML-DSA-65 + Ed25519 identity key."""

    def __init__(self):
        self.ml = MLDSA65PrivateKey.generate()
        self.ed = Ed25519PrivateKey.generate()
        self.public = self.ml.public_key().public_bytes_raw() + self.ed.public_key().public_bytes(*_RAW)

    def sign(self, message, context):
        label = b"COMPSIG-MLDSA65-Ed25519-SHA512"
        m = b"CompositeAlgorithmSignatures2025" + label + bytes([len(context)]) + context + hashlib.sha512(message).digest()
        return self.ml.sign(m, label) + self.ed.sign(m)


class FakeGateway:
    def __init__(self):
        self.identity = Identity()
        self.approver = Approver()
        self.member_state = "active"
        self.sign_other_tls = False
        self.tokens = set()
        self.sessions = 0
        self.client_calls = 0
        self.proofs = []
        self.values = {
            "team/Api/Token": ("demo-api-token", "2026-12-24T10:00:00Z", "r1"),
            "team/Db/Main#UserName": ("demo-user", "2026-12-20T08:00:00Z", "r2"),
        }
        fake = self
        self._handler = None
        self.connections = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def setup(self):
                super().setup()
                fake.connections.append(self.connection)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                status, answer = 200, None
                if self.path == "/v1/session":
                    answer = fake.session(body)
                else:
                    fake.client_calls += 1
                    auth = (self.headers.get("Authorization") or "").removeprefix("Tsm ")
                    if auth not in fake.tokens:
                        status = 401
                        answer = {"op": "error", "kind": "denied", "message": "no session",
                                  "details": {"reason": "session"}}
                    elif body["op"] == "get":
                        answer = fake.value(body)
                    else:
                        answer = {"op": "values", "id": 1, "results": [fake.value(r) for r in body["refs"]]}
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._handler = Handler
        self._listen(0)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"

    def _listen(self, port):
        self.server = ThreadingHTTPServer(("127.0.0.1", port), self._handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(_CERT, _KEY)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def stop(self):
        """Stops listening (the port refuses), drops the open connections and
        forgets every session."""
        self.close()
        for connection in self.connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.connections.clear()
        self.tokens.clear()

    def restart(self, down):
        """Stops listening for ``down`` seconds, forgetting every session,
        then listens again on the same port: a member restarted in a
        rolling update."""
        port = self.server.server_address[1]
        self.stop()

        def listen():
            time.sleep(down)
            self._listen(port)

        threading.Thread(target=listen, daemon=True).start()

    def session(self, body):
        self.sessions += 1
        self.proofs.append(body["proof"])
        nonce = base64.b64decode(body["nonce"])
        token = secrets.token_urlsafe(24)
        self.tokens.add(token)
        subject = "aws:111122223333:fn-web-api"
        signed_tls = "0" * 64 if self.sign_other_tls else _CERT_HASH
        fingerprint = hashlib.sha256(self.identity.public).hexdigest()
        return {
            "op": "gateway.session",
            "token": token,
            "expires": (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "subject": subject,
            "identity": base64.b64encode(self.identity.public).decode(),
            "group": self.approver.sign_statement({
                "group": "web-api",
                "version": 2,
                "members": [{"device": "gw-1", "identity": fingerprint, "state": self.member_state}],
                "approvers": [self.approver.key.key_id],
                "written": "2026-12-24T10:00:00Z",
                "writer": "mbp",
            }),
            "tls": signed_tls,
            "signature": base64.b64encode(self.identity.sign(
                nonce + lps(subject) + lps(token) + lps(signed_tls), b"tsm-gateway-v1"
            )).decode(),
        }

    def value(self, r):
        k = f"{r['ref']}#{r['field']}" if r.get("field") else r["ref"]
        if k not in self.values:
            return {"op": "error", "kind": "denied", "message": "no grant", "details": {"reason": "approval_needed"}}
        text, modified, revision = self.values[k]
        return {"op": "value", "id": 1, "value": text, "encoding": "utf8",
                "version": {"modified": modified, "revision": revision}}


class GatewayTest(unittest.TestCase):
    def start(self, trusted=None, retry_window=t.DEFAULT_RETRY_WINDOW):
        gateway = FakeGateway()
        self.addCleanup(lambda: gateway.close())
        client = t.GatewayClient(
            gateway.url, "web-api", t.parse_approver_keys([(trusted or gateway.approver).json]),
            lambda b: {"kind": "kubernetes", "jwt": f"demo.{b}"},
            retry_window=retry_window,
        )
        self.addCleanup(client.close)
        return client, gateway

    def test_session_value_kept_and_refreshed(self):
        client, gateway = self.start()
        v = client.get("team/Api/Token")
        self.assertEqual((v.text, v.version), ("demo-api-token", "2026-12-24T10:00:00Z r1"))
        for shown in (str(v), repr(v), f"{v}", f"{v!r}"):
            self.assertNotIn("demo-api-token", shown)
        self.assertEqual(client.subject, "aws:111122223333:fn-web-api")
        self.assertEqual(len(gateway.proofs[0]["jwt"]), len("demo.") + 64)
        client.get("team/Api/Token")
        self.assertEqual(gateway.client_calls, 1, "kept")
        client.get("team/Api/Token", refresh=True)
        self.assertEqual((gateway.sessions, gateway.client_calls), (1, 2))

    def test_get_many_values_and_errors(self):
        client, _ = self.start()
        first, second = client.get_many([("team/Db/Main", "UserName"), "team/Other"])
        self.assertEqual(first.text, "demo-user")
        self.assertIsInstance(second, t.ServerlessError)
        self.assertEqual((second.kind, second.reason), ("denied", "approval_needed"))
        with self.assertRaises(t.ServerlessError) as e:
            client.get("team/Other")
        self.assertEqual(e.exception.reason, "approval_needed")

    def test_refused_by_the_client(self):
        for why, reason in (("stranger", "group"), ("tls", "tls"), ("member", "member")):
            with self.subTest(why):
                client, gateway = self.start(Approver() if why == "stranger" else None)
                gateway.sign_other_tls = why == "tls"
                gateway.member_state = "removed" if why == "member" else "active"
                with self.assertRaises(t.ServerlessError) as e:
                    client.get("team/Api/Token")
                self.assertEqual((e.exception.kind, e.exception.reason), ("session", reason))
                self.assertEqual(gateway.client_calls, 0, "no request after a refusal")

    def test_forgotten_session_opened_again(self):
        client, gateway = self.start()
        client.get("team/Api/Token")
        gateway.tokens.clear()
        self.assertEqual(client.get("team/Api/Token", refresh=True).text, "demo-api-token")
        self.assertEqual(gateway.sessions, 2)

    def test_restart_waited_out_within_the_window(self):
        client, gateway = self.start()
        client.get("team/Api/Token")
        gateway.restart(0.6)
        began = time.monotonic()
        self.assertEqual(client.get("team/Db/Main", "UserName").text, "demo-user")
        self.assertGreaterEqual(time.monotonic() - began, 0.5)
        # The read refused for the forgotten session, then read again.
        self.assertEqual((gateway.sessions, gateway.client_calls), (2, 3))
        self.assertEqual(client.get("team/Api/Token").text, "demo-api-token")
        self.assertEqual(gateway.client_calls, 3, "the value read before is kept")

    def test_down_longer_than_the_window(self):
        for window in (0.0, 0.3):
            with self.subTest(window):
                client, gateway = self.start(retry_window=window)
                client.get("team/Api/Token")
                gateway.stop()
                began = time.monotonic()
                with self.assertRaises(t.ServerlessError) as e:
                    client.get("team/Db/Main", "UserName")
                elapsed = time.monotonic() - began
                self.assertEqual(e.exception.kind, "transport")
                self.assertGreaterEqual(elapsed, window)
                self.assertLess(elapsed, window + 2)
                self.assertEqual(client.get("team/Api/Token").text, "demo-api-token")

    def test_from_environment(self):
        a = Approver()
        for keys in ([a.json], [{"device": "mbp", "approverKey": a.json}]):
            client = t.GatewayClient.from_environment(t.environment_of({
                "TSM_GATEWAY": "https://gateway.internal:8443",
                "TSM_GATEWAY_GROUP": "web-api",
                "TSM_GROUP_APPROVERS": json.dumps(keys),
                "TSM_GATEWAY_PROOF": "kubernetes",
            }))
            self.assertEqual(client.group, "web-api")
            self.assertEqual(client.approvers[0].key_id, a.key.key_id)
        with self.assertRaises(t.ServerlessError):
            t.GatewayClient.from_environment(t.environment_of({
                "TSM_GATEWAY": "http://gateway.internal", "TSM_GATEWAY_GROUP": "g", "TSM_GROUP_APPROVERS": "[]",
            }))


if __name__ == "__main__":
    unittest.main()
