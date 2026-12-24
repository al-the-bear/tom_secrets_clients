# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The package against protocol/vectors/serverless.json (written by
tool/vectors_dart from the Dart implementation, which tom_secrets_provider's
tests check against the Dart code): the composite signature, the member
statement, ten gateway sessions accepted or refused, an aws-sts proof byte
for byte, a bundle of each KMS against fake KMS servers; and the refused
bundle headers of workloads.json."""

import base64
import json
import os
import threading
import unittest
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import tsm_serverless as t

_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "protocol", "vectors")


def load(name):
    with open(os.path.join(_VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


V = load("serverless.json")


def b64(s):
    return base64.b64decode(s)


def when(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class SignatureVectors(unittest.TestCase):
    def test_composite(self):
        c = V["composite"]
        pk, msg, ctx = b64(c["publicKey"]), bytes.fromhex(c["messageHex"]), c["context"].encode()
        self.assertTrue(t.verify_composite(pk, msg, b64(c["signature"]), ctx))
        for r in c["refused"]:
            self.assertFalse(t.verify_composite(pk, msg, b64(r["signature"]), ctx), r["name"])
        self.assertFalse(t.verify_composite(pk, msg[1:], b64(c["signature"]), ctx))

    def test_approver_and_statement(self):
        (approver,) = t.parse_approver_keys([V["approver"]])
        self.assertEqual(approver.key_id, V["approver"]["keyId"])
        g = V["groupMembers"]
        fields = ["group", "version", "members", "approvers", "written", "writer"]
        self.assertEqual(t.signed_bytes(g["label"], fields, g["statement"]).hex(), g["signedBytesHex"])
        self.assertTrue(t.signed_by_approver(g["label"], fields, g["statement"], [approver]))
        (stranger,) = t.parse_approver_keys([V["stranger"]])
        self.assertFalse(t.signed_by_approver(g["label"], fields, g["statement"], [stranger]))
        (wrapped,) = t.parse_approver_keys(json.dumps([{"device": "mbp", "approverKey": V["approver"]}]))
        self.assertEqual(wrapped.key_id, approver.key_id)
        with self.assertRaises(t.ServerlessError):
            t.parse_approver_keys("[]")


class SessionVectors(unittest.TestCase):
    def test_sessions(self):
        g = V["gateway"]
        nonce = b64(g["nonce"])
        self.assertEqual(t.binding(g["group"], nonce), g["binding"])
        approvers = t.parse_approver_keys([V["approver"]])
        for c in g["sessions"]:
            with self.subTest(c["name"]):
                def check():
                    return t.check_session(c["answer"], nonce, g["group"], approvers, g["tls"], when(g["now"]))

                if c["outcome"] == "ok":
                    s = check()
                    self.assertEqual(s.member, "web-api-gw1")
                    self.assertTrue(s.subject)
                else:
                    with self.assertRaises(t.ServerlessError) as e:
                        check()
                    self.assertEqual((e.exception.kind, e.exception.reason), ("session", c["outcome"]))


class AwsProofVector(unittest.TestCase):
    def test_proof_is_what_tom_cores_signer_writes(self):
        a = V["awsProof"]
        proof = t.aws_identity_proof(
            t.AwsCredentials(a["accessKeyId"], a["secretAccessKey"], a["sessionToken"]),
            a["serverId"], a["region"], when(a["now"]), a["nonce"],
        )
        got = json.loads(base64.urlsafe_b64decode(proof + "=" * (-len(proof) % 4)))
        self.assertEqual(got["headers"], a["headers"])
        self.assertEqual((got["url"], got["body"], got["method"]), (a["url"], a["body"], "POST"))
        creds = t.AwsCredentials("A", "S")
        now = datetime.now().astimezone()
        self.assertNotEqual(t.aws_identity_proof(creds, "x", now=now), t.aws_identity_proof(creds, "x", now=now))


class FakeKms:
    """A fake cloud answering the KMS of one bundle vector, only for ``allowed``."""

    def __init__(self, vector):
        self.vector = vector
        self.allowed = "function-role"
        self.bindings = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.do_POST()

            def do_PUT(self):
                self.do_POST()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else {}
                auth = self.headers.get("Authorization") or ""
                url = urllib.parse.urlsplit(self.path)
                v, f = fake.vector, fake.vector["fake"]
                if url.path.startswith("/computeMetadata/"):
                    return self._answer(200, {"access_token": "function-role", "expires_in": 3600})
                if url.path == "/identity":
                    return self._answer(200, {"access_token": "function-role", "expires_in": "3600"})
                if v["provider"] == "aws":
                    if f"Credential={fake.allowed}/" not in auth or self.headers.get("X-Amz-Target") != "TrentService.Decrypt":
                        return self._answer(400, {"__type": "AccessDeniedException"})
                    ctx = body["EncryptionContext"]["tom-data-key"]
                    fake.bindings.append(ctx)
                    if ctx != v["binding"]:
                        return self._answer(400, {"__type": "InvalidCiphertextException"})
                    return self._answer(200, {"Plaintext": f["dataKey"]})
                if v["provider"] == "gcp":
                    if auth != f"Bearer {fake.allowed}" or not url.path.endswith(":decrypt"):
                        return self._answer(403, {"error": "denied"})
                    aad = base64.b64decode(body["additionalAuthenticatedData"]).decode()
                    fake.bindings.append(aad)
                    if aad != v["binding"]:
                        return self._answer(400, {"error": "aad"})
                    return self._answer(200, {"plaintext": f["dataKey"]})
                query = urllib.parse.parse_qs(url.query)
                if (
                    auth != f"Bearer {fake.allowed}"
                    or url.path != f"/keys/tsm-bundle/{f['version']}/unwrapkey"
                    or body.get("value") != f["vaultValue"]
                    or query.get("api-version") != ["7.4"]
                ):
                    return self._answer(403, {"error": "denied"})
                fake.bindings.append(v["binding"])
                return self._answer(200, {"kid": "k", "value": f["frame"]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class BundleVectors(unittest.TestCase):
    def test_bundles(self):
        for vector in V["bundles"]:
            with self.subTest(vector["provider"]):
                kms = FakeKms(vector)
                self.addCleanup(kms.close)
                env = t.environment_of({
                    "AWS_ACCESS_KEY_ID": "function-role",
                    "AWS_SECRET_ACCESS_KEY": "demo-secret",
                    "AWS_SESSION_TOKEN": "demo-session",
                    "GCE_METADATA_HOST": kms.url.replace("http://", ""),
                    "IDENTITY_ENDPOINT": kms.url + "/identity",
                    "IDENTITY_HEADER": "demo-header",
                })
                unwrapper = t.KmsUnwrapper(env, aws_endpoint=kms.url + "/", gcp_endpoint=kms.url + "/",
                                           azure_endpoint=kms.url)
                now = when(vector["now"])
                data = b64(vector["bundle"])
                bundle = t.Bundle.open(data, unwrapper=unwrapper, now=now)
                self.assertEqual(kms.bindings, [vector["binding"]])
                self.assertEqual(bundle.subject, vector["subject"])
                self.assertEqual(bundle.refs, [x["ref"] for x in vector["values"]])
                for want in vector["values"]:
                    got = bundle.value(want["ref"])
                    self.assertEqual(got.version, want["version"])
                    if want.get("encoding") == "base64":
                        self.assertFalse(got.is_text)
                        self.assertEqual(base64.b64encode(got.bytes).decode(), want["value"])
                    else:
                        self.assertEqual(got.text, want["value"])
                    for shown in (str(got), repr(got), f"{got}", f"{got!r}"):
                        self.assertNotIn(got.text, shown)
                with self.assertRaises(t.ServerlessError) as e:
                    bundle.value("team/Other")
                self.assertEqual(e.exception.kind, "missing")
                for blob, at, kind in (
                    (b64(vector["changed"]), now, "sealed"),
                    (data, when(vector["afterExpiry"]), "expired"),
                ):
                    with self.assertRaises(t.ServerlessError) as e:
                        t.Bundle.open(blob, unwrapper=unwrapper, now=at)
                    self.assertEqual(e.exception.kind, kind)
                kms.allowed = "another-role"
                with self.assertRaises(t.ServerlessError) as e:
                    t.Bundle.open(data, unwrapper=unwrapper, now=now)
                self.assertEqual(e.exception.kind, "kms")

    def test_refused_headers(self):
        w = load("workloads.json")
        header = t.read_bundle_header(bytes.fromhex(w["bundle"]["headerHex"]) + bytes(32))
        parsed = w["bundle"]["parsed"]["header"]
        self.assertEqual(header.data_key_id, f"tsm-bundle:{parsed['id']}")
        self.assertEqual(header.provider, parsed["kms"]["provider"])
        for r in w["refusedHeaders"]:
            data = bytes.fromhex(r["hex"])
            if b"tsm-bundle" not in data:
                continue  # sealed state (6.31), another format
            with self.subTest(r["why"]):
                with self.assertRaises(t.ServerlessError) as e:
                    t.read_bundle_header(data)
                self.assertEqual(e.exception.kind, "format")


if __name__ == "__main__":
    unittest.main()
