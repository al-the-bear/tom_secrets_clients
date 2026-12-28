# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The library against every vector of protocol/vectors/ that a client
computes: references (parse, canonical form, malformed reasons,
formatting), discovery and port files, and the frames of the client
endpoint."""

import json
import os
import unittest

import tsm
from tsm import _frames
from tsm.discovery import (
    Endpoints,
    NoRuntimeDirectory,
    candidates,
    discover,
    read_port_file,
)

_VECTORS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "protocol", "vectors"
)


def vectors(name):
    with open(os.path.join(_VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


def shape(r, realms=False):
    t = r.target
    if isinstance(t, tsm.KeyTarget):
        target = {"kind": "key", "key": t.key}
    elif isinstance(t, tsm.UuidTarget):
        target = {"kind": "uuid", "store": t.store, "uuid": t.uuid}
    else:
        target = {"kind": "path", "store": t.store, "segments": list(t.segments)}
    return {
        "qualifiers": [{"dimension": q.dimension, "value": q.value} for q in r.qualifiers],
        "target": target,
        "field": r.field,
        "fieldGiven": r.field_given,
        **({"realm": r.realm, "realmGiven": r.realm_given} if realms else {}),
    }


def from_shape(m):
    t = m["target"]
    if t["kind"] == "key":
        target = tsm.KeyTarget(t["key"])
    elif t["kind"] == "uuid":
        target = tsm.UuidTarget(t["store"], t["uuid"])
    else:
        target = tsm.PathTarget(t["store"], tuple(t["segments"]))
    return tsm.SecretReference(
        target,
        tuple(tsm.SecretBinding(q["dimension"], q["value"]) for q in m["qualifiers"]),
        m.get("field") or tsm.DEFAULT_FIELD,
        realm=m.get("realm"),
        realm_given=m.get("realm") is not None,
    )


class References(unittest.TestCase):
    v = vectors("references.json")

    def test_limit(self):
        from tsm.reference import MAX_REFERENCE_BYTES

        self.assertEqual(self.v["maxReferenceBytes"], MAX_REFERENCE_BYTES)

    def test_valid(self):
        for c in self.v["valid"]:
            with self.subTest(c["input"]):
                parsed = tsm.SecretReference.parse(c["input"], realms=False)
                self.assertEqual(shape(parsed), c["parsed"])
                self.assertEqual(parsed.canonical, c["canonical"])
                self.assertEqual(
                    tsm.SecretReference.parse(parsed.canonical, realms=False).canonical,
                    parsed.canonical,
                )

    def test_invalid(self):
        for c in self.v["invalid"]:
            with self.subTest(c["input"]):
                with self.assertRaises(tsm.SecretsError) as caught:
                    tsm.SecretReference.parse(c["input"], realms=False)
                self.assertIs(caught.exception.kind, tsm.ErrorKind.MALFORMED)
                self.assertEqual(caught.exception.reason, c["reason"])

    def test_format(self):
        for c in self.v["format"]:
            with self.subTest(c["formatted"]):
                self.assertEqual(
                    tsm.SecretReference.format(from_shape(c["parsed"])), c["formatted"]
                )
                self.assertEqual(
                    shape(tsm.SecretReference.parse(c["formatted"], realms=False)),
                    c["reparsed"],
                )


class RealmReferences(unittest.TestCase):
    """The realm grammar (protocol.md 4.8), the feature ``realms`` on: the
    library's default."""

    v = vectors("references_realms.json")

    def test_limits(self):
        from tsm.reference import MAX_REALM_BYTES, MAX_REFERENCE_BYTES

        self.assertEqual(self.v["maxReferenceBytes"], MAX_REFERENCE_BYTES)
        self.assertEqual(self.v["maxRealmBytes"], MAX_REALM_BYTES)

    def test_valid(self):
        for c in self.v["valid"]:
            with self.subTest(c["input"]):
                parsed = tsm.SecretReference.parse(c["input"])
                self.assertEqual(shape(parsed, realms=True), c["parsed"])
                self.assertEqual(parsed.canonical, c["canonical"])
                self.assertEqual(
                    tsm.SecretReference.parse(parsed.canonical).canonical,
                    parsed.canonical,
                )

    def test_invalid(self):
        for c in self.v["invalid"]:
            with self.subTest(c["input"]):
                with self.assertRaises(tsm.SecretsError) as caught:
                    tsm.SecretReference.parse(c["input"])
                self.assertIs(caught.exception.kind, tsm.ErrorKind.MALFORMED)
                self.assertEqual(caught.exception.reason, c["reason"])

    def test_changed(self):
        for c in self.v["changed"]:
            for realms, key in ((False, "withoutRealms"), (True, "withRealms")):
                with self.subTest(c["input"], realms=realms):
                    try:
                        got = {
                            "canonical": tsm.SecretReference.parse(
                                c["input"], realms=realms
                            ).canonical
                        }
                    except tsm.SecretsError as e:
                        got = {"reason": e.reason}
                    self.assertEqual(got, c[key])

    def test_format(self):
        for c in self.v["format"]:
            with self.subTest(c["formatted"]):
                self.assertEqual(
                    tsm.SecretReference.format(from_shape(c["parsed"])), c["formatted"]
                )
                self.assertEqual(
                    shape(tsm.SecretReference.parse(c["formatted"]), realms=True),
                    c["reparsed"],
                )


class Discovery(unittest.TestCase):
    v = vectors("discovery.json")

    def test_cases(self):
        for c in self.v["cases"]:
            with self.subTest(os=c["os"], env=c["env"]):
                run_user = c.get("runUser")

                def lstat(path, c=c, run_user=run_user):
                    if run_user is None or path != f"/run/user/{c['uid']}":
                        return None
                    return (run_user["owner"], int(run_user["mode"], 8), run_user["type"])

                location = discover(c["os"], c["env"], lambda: c["uid"], lstat)
                expected = c["expect"]
                if isinstance(location, NoRuntimeDirectory):
                    self.assertEqual({"notRunning": location.reason}, expected)
                    continue
                self.assertIsInstance(location, Endpoints)
                client, admin = expected["client"], expected["admin"]
                self.assertEqual(location.directory, expected["directory"])
                self.assertEqual(
                    candidates(c["os"], c["env"], lambda: c["uid"], lstat),
                    expected["candidates"],
                )
                self.assertEqual(location.client_socket, client.get("socket"))
                self.assertEqual(location.client_port_file, client.get("portFile"))
                self.assertEqual(location.client_token_file, client.get("tokenFile"))
                self.assertEqual(location.admin_socket, admin.get("socket"))
                self.assertEqual(location.admin_port_file, admin.get("portFile"))

    def test_look_for(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            os.mkdir(a)
            os.mkdir(b)
            osname = "windows" if os.name == "nt" else "linux"
            sep = ";" if os.name == "nt" else ":"
            env = {"TSM_RUNTIME_DIR": a + sep + b}
            endpoint = "client.port" if os.name == "nt" else "client.sock"
            self.assertEqual(discover(osname, env, look_for="client").directory, a)
            open(os.path.join(b, endpoint), "w").close()
            self.assertEqual(discover(osname, env, look_for="client").directory, b)
            self.assertEqual(discover(osname, env).directory, a)
            self.assertEqual(discover(osname, env, look_for="admin").directory, a)

    def test_port_files(self):
        for c in self.v["portFiles"]:
            with self.subTest(c["text"]):
                self.assertEqual(read_port_file(c["text"]), c["port"])


class Frames(unittest.TestCase):
    v = vectors("frames.json")

    def test_protocol(self):
        self.assertEqual(self.v["protocol"], tsm.PROTOCOL_VERSION)

    def test_json_frames(self):
        for c in self.v["frames"]:
            if c["type"] != _frames.FRAME_JSON:
                continue
            with self.subTest(c["name"]):
                read = _frames.FrameReader(_frames.MAX_ANSWER_PAYLOAD).add(
                    bytes.fromhex(c["hex"])
                )
                self.assertEqual(len(read), 1)
                self.assertEqual(_frames.decode_payload(read[0][1]), c["json"])
                self.assertEqual(
                    _frames.encode_frame(
                        _frames.FRAME_JSON, _frames.json_payload(c["json"])
                    ).hex(),
                    c["hex"],
                )

    def test_binary_frames(self):
        for c in self.v["frames"]:
            if c["type"] != _frames.FRAME_BINARY:
                continue
            with self.subTest(c["name"]):
                with self.assertRaises(_frames.FrameError):
                    _frames.FrameReader(_frames.MAX_ANSWER_PAYLOAD).add(
                        bytes.fromhex(c["hex"])
                    )
                negotiated = _frames.FrameReader(_frames.MAX_ANSWER_PAYLOAD)
                negotiated.binary_allowed = True
                read = negotiated.add(bytes.fromhex(c["hex"]))
                self.assertEqual(len(read), 1)
                payload = read[0][1]
                self.assertEqual(int.from_bytes(payload[:8], "big"), c["requestId"])
                self.assertEqual(payload[8:].hex(), c["chunkHex"])

    def test_split_reads(self):
        data = bytes.fromhex(self.v["frames"][0]["hex"])
        reader = _frames.FrameReader(_frames.MAX_REQUEST_PAYLOAD)
        self.assertEqual(reader.add(data[:3]), [])
        self.assertEqual(reader.add(data[3:20]), [])
        self.assertEqual(len(reader.add(data[20:] + data)), 2)

    def test_invalid(self):
        for c in self.v["invalid"]:
            with self.subTest(c["name"]):
                reader = _frames.FrameReader(
                    _frames.MAX_REQUEST_PAYLOAD
                    if c["direction"] == "to service"
                    else _frames.MAX_ANSWER_PAYLOAD
                )
                data = bytes.fromhex(c["hex"])
                if c["outcome"] == "close":
                    with self.assertRaises(_frames.FrameError):
                        reader.add(data)
                elif c["outcome"] == "read":
                    self.assertEqual(reader.add(data), [])
                elif c["name"] == "a first frame that is not hello":
                    # A frame the client reads whole; the service closes on it.
                    self.assertEqual(len(reader.add(data)), 1)
                else:
                    read = reader.add(data)
                    self.assertEqual(len(read), 1)
                    with self.assertRaises(_frames.FrameError):
                        _frames.decode_payload(read[0][1])


if __name__ == "__main__":
    unittest.main()
