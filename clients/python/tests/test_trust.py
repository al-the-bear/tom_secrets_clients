# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Who answers a client (protocol.md 3.3): the judgement of recorded facts,
the Windows TCP table read from a recorded buffer, and the checks on this
OS against a runtime directory and a socket the test serves."""

import asyncio
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
import warnings

import tsm
from tsm import _frames, trust
from tsm.discovery import Endpoints

_DIR = "/run/user/1000/tsm"
_SOCK = _DIR + "/client.sock"
_ENDPOINTS = Endpoints(directory=_DIR, client_socket=_SOCK)


class Recorded(trust.Inspector):
    """Facts recorded per path; a peer and an own user of the test's
    choosing."""

    def __init__(self, files, own=1000, peer=1000):
        self.files = files
        self.own = own
        self.peer = peer

    def exists(self, path):
        return path in self.files

    def lstat(self, path):
        return self.files.get(path)

    def own_user(self):
        return self.own

    def peer_user(self, sock):
        return self.peer

    def node_peer_user(self, sock):
        return self.peer


def _good():
    return {
        _DIR: trust.FileFacts(1000, 0o700, "directory"),
        _SOCK: trust.FileFacts(1000, 0o600, "socket"),
    }


class Judgement(unittest.TestCase):
    def assertUntrusted(self, call, reason):
        with self.assertRaises(tsm.SecretsError) as caught:
            call()
        self.assertIs(caught.exception.kind, tsm.ErrorKind.SERVICE_UNTRUSTED)
        self.assertEqual(caught.exception.reason, reason)
        self.assertIn("nothing was sent", caught.exception.message)

    def test_the_users_own_directory_and_socket_pass(self):
        trust.check_client_files(_ENDPOINTS, Recorded(_good()))

    def test_a_missing_directory_or_socket_is_not_running(self):
        for missing in (_DIR, _SOCK):
            files = _good()
            del files[missing]
            with self.assertRaises(tsm.SecretsError) as caught:
                trust.check_client_files(_ENDPOINTS, Recorded(files))
            self.assertIs(caught.exception.kind, tsm.ErrorKind.NOT_RUNNING)

    def test_files_not_the_users_own(self):
        cases = [
            (_DIR, trust.FileFacts(1000, 0o755, "directory"), "mode"),
            (_DIR, trust.FileFacts(1000, 0o750, "directory"), "mode"),
            (_DIR, trust.FileFacts(1000, 0o701, "directory"), "mode"),
            (_DIR, trust.FileFacts(1000, 0o777, "link"), "owner"),
            (_DIR, trust.FileFacts(0, 0o700, "directory"), "owner"),
            (_DIR, None, "owner"),
            (_SOCK, trust.FileFacts(1000, 0o666, "socket"), "mode"),
            (_SOCK, trust.FileFacts(1000, 0o640, "socket"), "mode"),
            (_SOCK, trust.FileFacts(1000, 0o600, "file"), "owner"),
            (_SOCK, trust.FileFacts(1000, 0o777, "link"), "owner"),
            (_SOCK, trust.FileFacts(1001, 0o600, "socket"), "owner"),
        ]
        for path, facts, reason in cases:
            with self.subTest(path=path, facts=facts):
                files = _good()
                files[path] = facts
                self.assertUntrusted(
                    lambda: trust.check_client_files(_ENDPOINTS, Recorded(files)),
                    reason,
                )

    def test_an_own_user_that_cannot_be_read_fails(self):
        self.assertUntrusted(
            lambda: trust.check_client_files(_ENDPOINTS, Recorded(_good(), own=None)),
            "owner",
        )

    def test_the_process_answering(self):
        trust.check_client_peer(None, Recorded({}, own=1000, peer=1000))
        trust.check_client_peer(None, Recorded({}, own="S-1-5-21-1-2-3-1001",
                                               peer="S-1-5-21-1-2-3-1001"))
        for own, peer in ((1000, 0), (1000, None), (None, None),
                          ("S-1-5-21-1-2-3-1001", "S-1-5-18")):
            with self.subTest(own=own, peer=peer):
                self.assertUntrusted(
                    lambda: trust.check_client_peer(None, Recorded({}, own, peer)),
                    "peer_user",
                )

    def test_a_node_service_is_roots(self):
        # K-A (protocol.md 3.3): a folder of root's only root writes, a
        # socket of root's (any mode), root answering.
        node = {
            _DIR: trust.FileFacts(0, 0o755, "directory"),
            _SOCK: trust.FileFacts(0, 0o666, "socket"),
        }
        trust.check_node_files(_ENDPOINTS, Recorded(node))
        trust.check_node_peer(None, Recorded({}, peer=0))
        self.assertTrue(trust.node_service({"TSM_NODE_SERVICE": "1"}))
        self.assertFalse(trust.node_service({"TSM_NODE_SERVICE": "yes"}))
        self.assertFalse(trust.node_service({}))
        cases = [
            (_DIR, trust.FileFacts(1000, 0o700, "directory"), "owner"),
            (_DIR, trust.FileFacts(0, 0o775, "directory"), "mode"),
            (_DIR, trust.FileFacts(0, 0o757, "directory"), "mode"),
            (_DIR, trust.FileFacts(0, 0o777, "link"), "owner"),
            (_DIR, None, "owner"),
            (_SOCK, trust.FileFacts(1000, 0o666, "socket"), "owner"),
            (_SOCK, trust.FileFacts(0, 0o666, "file"), "owner"),
        ]
        for path, facts, reason in cases:
            with self.subTest(path=path, facts=facts):
                files = dict(node)
                files[path] = facts
                self.assertUntrusted(
                    lambda: trust.check_node_files(_ENDPOINTS, Recorded(files)),
                    reason,
                )
        for peer in (1000, None):
            with self.subTest(peer=peer):
                self.assertUntrusted(
                    lambda: trust.check_node_peer(None, Recorded({}, peer=peer)),
                    "peer_user",
                )

    def test_the_account_of_the_users_own_system_service(self):
        # Recorded on a Windows 11 host with `sc.exe showsid <name>`.
        self.assertEqual(
            trust.windows_service_sid("TomSecrets-S-1-5-21-1-2-3-1001"),
            "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722",
        )
        self.assertEqual(
            trust.windows_service_sid("TomSecrets-Test"),
            "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264",
        )
        # The name is upper-cased first, as Windows does.
        self.assertEqual(trust.windows_service_sid("tomsecrets-test"),
                         trust.windows_service_sid("TomSecrets-Test"))
        user = "S-1-5-21-1-2-3-1001"
        self.assertEqual(trust.windows_service_name(user),
                         "TomSecrets-S-1-5-21-1-2-3-1001")
        service = trust.windows_service_sid(trust.windows_service_name(user))
        other = trust.windows_service_sid(
            trust.windows_service_name("S-1-5-21-1-2-3-1002"))
        self.assertTrue(trust.peer_is_own(user, user))
        self.assertTrue(trust.peer_is_own(service, user))
        self.assertFalse(trust.peer_is_own(other, user))
        self.assertFalse(trust.peer_is_own("S-1-5-18", user))
        self.assertFalse(trust.peer_is_own(None, user))
        self.assertFalse(trust.peer_is_own(user, None))
        self.assertTrue(trust.peer_is_own(501, 501))
        self.assertFalse(trust.peer_is_own(0, 501))
        trust.check_client_peer(None, Recorded({}, own=user, peer=service))
        self.assertUntrusted(
            lambda: trust.check_client_peer(None, Recorded({}, own=user, peer=other)),
            "peer_user",
        )

    def test_service_untrusted_is_never_read_from_the_wire(self):
        e = tsm.SecretsError.from_error(
            {"op": "error", "kind": "service_untrusted", "message": "x",
             "details": {"reason": "owner"}}
        )
        self.assertIs(e.kind, tsm.ErrorKind.INTERNAL)
        self.assertIs(tsm.ErrorKind.from_wire("not_running"), tsm.ErrorKind.INTERNAL)


# GetExtendedTcpTable(AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS): three rows,
# the service's end 127.0.0.1:50000 -> :61234 (PID 4242), the client's end
# 127.0.0.1:61234 -> :50000 (PID 777) and a listener on port 135 (PID 1100).
_TCP_TABLE = bytes.fromhex(
    "03000000050000007f000001c35000007f000001ef320000"
    "92100000050000007f000001ef3200007f000001c3500000"
    "090300000200000000000000008700000000000000000000"
    "4c040000"
)


class WindowsTcpTable(unittest.TestCase):
    def test_the_row_of_the_services_end(self):
        self.assertEqual(trust.parse_tcp_owner(_TCP_TABLE, 50000, 61234), 4242)
        self.assertEqual(trust.parse_tcp_owner(_TCP_TABLE, 61234, 50000), 777)

    def test_no_row(self):
        self.assertIsNone(trust.parse_tcp_owner(_TCP_TABLE, 50000, 61235))
        self.assertIsNone(trust.parse_tcp_owner(_TCP_TABLE, 135, 1))

    def test_a_short_table(self):
        self.assertIsNone(trust.parse_tcp_owner(b"", 50000, 61234))
        self.assertIsNone(trust.parse_tcp_owner(_TCP_TABLE[:30], 61234, 50000))
        # A count over the rows there are: the rows there are, then none.
        longer = b"\x09" + _TCP_TABLE[1:]
        self.assertEqual(trust.parse_tcp_owner(longer, 135, 0), 1100)
        self.assertIsNone(trust.parse_tcp_owner(longer, 1, 2))


class Service:
    """A socket served in a runtime directory: counts the connections and
    the bytes it receives, answers hello with welcome and get with a demo
    value."""

    def __init__(self, directory):
        self.path = os.path.join(directory, "client.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        os.chmod(self.path, 0o600)
        self.listener.listen(8)
        self.connections = 0
        self.received = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                peer, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(peer,), daemon=True).start()

    def _serve(self, peer):
        reader = _frames.FrameReader(_frames.MAX_REQUEST_PAYLOAD)
        with peer:
            while True:
                data = peer.recv(65536)
                if not data:
                    return
                self.received += len(data)
                for _, payload in reader.add(data):
                    m = _frames.decode_payload(payload)
                    if m["op"] == "hello":
                        answer = {"op": "welcome", "protocol": 1,
                                  "service": {"version": "0.0.0-test"},
                                  "host": "testhost", "platform": "test",
                                  "features": []}
                    else:
                        answer = {
                            "op": "value", "id": m["id"], "value": "demo-value",
                            "entry": {"store": "demo",
                                      "uuid": "8f1c0f0e-0000-4000-8000-000000000002",
                                      "source": "file",
                                      "fetchedAt": "2026-11-19T10:00:00Z"},
                            "bound": {},
                            "version": {"modified": "2026-11-19T09:00:00Z",
                                        "revision": "r1"},
                        }
                    peer.sendall(_frames.encode_frame(
                        _frames.FRAME_JSON, _frames.json_payload(answer)))

    def close(self):
        self.listener.close()


class Counting(trust.Inspector):
    def __init__(self, peer=None):
        self.files = 0
        self.peers = 0
        self.fixed_peer = peer

    def own_user(self):
        self.files += 1
        return super().own_user()

    def peer_user(self, sock):
        self.peers += 1
        if self.fixed_peer is not None:
            return self.fixed_peer
        return super().peer_user(sock)


@unittest.skipIf(sys.platform == "win32", "the Windows endpoint is TCP")
class ThisOs(unittest.TestCase):
    def setUp(self):
        # The system's temporary folder (mode 0700): a socket path is short.
        self.directory = tempfile.mkdtemp(prefix="tsm-trust-")
        self.service = Service(self.directory)
        self.env = {"TSM_RUNTIME_DIR": self.directory}

    def tearDown(self):
        self.service.close()
        os.chmod(self.directory, 0o700)
        shutil.rmtree(self.directory, ignore_errors=True)

    def test_lstat_reads_a_directory_a_link_and_a_socket_themselves(self):
        link = os.path.join(self.directory, "link")
        os.symlink(self.directory, link)
        d = trust.lstat_facts(self.directory)
        self.assertEqual((d.type, d.owner, d.mode), ("directory", os.getuid(), 0o700))
        self.assertEqual(trust.lstat_facts(link).type, "link")
        s = trust.lstat_facts(self.service.path)
        self.assertEqual((s.type, s.mode), ("socket", 0o600))
        self.assertIsNone(trust.lstat_facts(os.path.join(self.directory, "none")))

    def test_the_peer_of_a_connection_to_this_process_is_this_user(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.connect(self.service.path)
            self.assertEqual(trust.peer_user(c), os.getuid())

    def test_a_directory_open_to_others_is_refused_and_nothing_sent(self):
        os.chmod(self.directory, 0o755)
        with tsm.Client(environment=self.env) as c:
            with self.assertRaises(tsm.SecretsError) as caught:
                c.get("db.main")
        self.assertIs(caught.exception.kind, tsm.ErrorKind.SERVICE_UNTRUSTED)
        self.assertEqual(caught.exception.reason, "mode")
        self.assertEqual(self.service.connections, 0)
        # Closed to others again, it is used.
        os.chmod(self.directory, 0o700)
        with tsm.Client(environment=self.env) as c:
            with c.get("db.main") as v:
                self.assertEqual(v.text, "demo-value")
        self.assertEqual(self.service.connections, 1)

    def test_asyncio_refuses_a_socket_open_to_others(self):
        os.chmod(self.service.path, 0o666)

        async def run():
            async with tsm.aio.Client(environment=self.env) as c:
                await c.get("db.main")

        with self.assertRaises(tsm.SecretsError) as caught:
            asyncio.run(run())
        self.assertEqual(caught.exception.reason, "mode")
        self.assertEqual(self.service.connections, 0)

    def test_a_peer_of_another_user_is_refused_before_hello(self):
        inspector = Counting(peer=os.getuid() + 1)

        async def run():
            async with tsm.aio.Client(environment=self.env, inspector=inspector) as c:
                await c.get("db.main")

        with self.assertRaises(tsm.SecretsError) as caught:
            asyncio.run(run())
        self.assertIs(caught.exception.kind, tsm.ErrorKind.SERVICE_UNTRUSTED)
        self.assertEqual(caught.exception.reason, "peer_user")
        self.assertEqual(self.service.received, 0)

    def test_every_connect_checks(self):
        inspector = Counting()
        with tsm.Client(environment=self.env, inspector=inspector) as c:
            c.get("db.main").close()
        with tsm.Client(environment=self.env, inspector=inspector) as c:
            c.get("db.main").close()
        self.assertEqual(inspector.peers, 2)
        self.assertGreaterEqual(inspector.files, 4)

    @unittest.skipUnless(hasattr(os, "fork"), "no fork")
    def test_a_client_after_fork_checks_again(self):
        c = tsm.Client(environment=self.env)
        try:
            c.get("db.main").close()
            os.chmod(self.directory, 0o755)
            read, write = os.pipe()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                pid = os.fork()
            if pid == 0:  # the child: a connection of its own, checked
                os.close(read)
                ok = 0
                try:
                    c.get("db.main").close()
                except tsm.SecretsError as e:
                    ok = 1 if e.reason == "mode" else 0
                finally:
                    os.write(write, bytes([ok]))
                    os._exit(0)
            os.close(write)
            self.assertEqual(os.read(read, 1), b"\x01")
            os.close(read)
            os.waitpid(pid, 0)
            self.assertEqual(self.service.connections, 1)
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
