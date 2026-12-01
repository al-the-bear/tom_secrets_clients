// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import static net.kyaw.tom.secrets.AllTests.check;
import static net.kyaw.tom.secrets.AllTests.equal;
import static net.kyaw.tom.secrets.AllTests.raises;
import static net.kyaw.tom.secrets.AllTests.test;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;

/** Who answers a client (protocol.md 3.3); run by {@link AllTests}. */
final class PeerCheckTests {
    private PeerCheckTests() {}

    static final String DIR = "/run/user/1000/tsm";
    static final String SOCK = DIR + "/client.sock";

    /** Measures nothing: answers what the test recorded. */
    static final class Recorded implements PeerCheck.Inspector {
        final Map<String, PeerCheck.FileFacts> files;
        final Object own;
        final Object peer;

        Recorded(Map<String, PeerCheck.FileFacts> files, Object own, Object peer) {
            this.files = files;
            this.own = own;
            this.peer = peer;
        }

        @Override
        public boolean exists(String path) {
            return files.containsKey(path);
        }

        @Override
        public PeerCheck.FileFacts lstat(String path) {
            return files.get(path);
        }

        @Override
        public Object ownUser() {
            return own;
        }

        @Override
        public Object peerUser(SocketChannel channel) {
            return peer;
        }
    }

    static PeerCheck.FileFacts dir(int owner, int mode) {
        return new PeerCheck.FileFacts(owner, mode, "directory");
    }

    static PeerCheck.FileFacts sock(int owner, int mode) {
        return new PeerCheck.FileFacts(owner, mode, "socket");
    }

    static final Discovery.Endpoints ENDPOINTS = new Discovery.Endpoints(DIR, SOCK, DIR + "/admin.sock", null, null, null);

    /** The reason checkFiles gives for the recorded files, "ok", or the kind's name. */
    static String files(PeerCheck.FileFacts directory, PeerCheck.FileFacts socket, Object own) {
        Map<String, PeerCheck.FileFacts> f = new java.util.HashMap<>();
        if (directory != null) {
            f.put(DIR, directory);
        }
        if (socket != null) {
            f.put(SOCK, socket);
        }
        try {
            PeerCheck.checkFiles(ENDPOINTS, new Recorded(f, own, null));
            return "ok";
        } catch (SecretsException e) {
            if (e.kind() == SecretsException.Kind.SERVICE_UNTRUSTED) {
                check(e.getMessage().endsWith("nothing was sent"), e.getMessage());
                return e.reason();
            }
            return e.kind().wireName();
        }
    }

    static final String NETSTAT_EN = String.join("\r\n",
            "",
            "Active Connections",
            "",
            "  Proto  Local Address          Foreign Address        State           PID",
            "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032",
            "  TCP    127.0.0.1:52000        0.0.0.0:0              LISTENING       4242",
            "  TCP    127.0.0.1:52000        127.0.0.1:61234        ESTABLISHED     4242",
            "  TCP    127.0.0.1:61234        127.0.0.1:52000        ESTABLISHED     7310",
            "  TCP    127.0.0.1:52000        127.0.0.1:61111        TIME_WAIT       0",
            "  TCP    192.168.1.20:61300     140.82.121.4:443       ESTABLISHED     9120",
            "");

    static final String NETSTAT_DE = String.join("\r\n",
            "",
            "Aktive Verbindungen",
            "",
            "  Proto  Lokale Adresse         Remoteadresse          Status           PID",
            "  TCP    0.0.0.0:135            0.0.0.0:0              ABHÖREN          1032",
            "  TCP    127.0.0.1:52000        0.0.0.0:0              ABHÖREN          4242",
            "  TCP    127.0.0.1:52000        127.0.0.1:61234        HERGESTELLT     4242",
            "  TCP    127.0.0.1:61234        127.0.0.1:52000        HERGESTELLT     7310",
            "  TCP    127.0.0.1:52000        127.0.0.1:61111        WARTEND         0",
            "");

    static final String TASKLIST_EN =
            "\"tsm-service.exe\",\"4242\",\"Console\",\"1\",\"23,416 K\",\"Running\","
            + "\"DESKTOP-DEMO\\Demo User\",\"0:00:02\",\"N/A\"\r\n";

    static final String TASKLIST_DE =
            "\"tsm-service.exe\",\"4242\",\"Console\",\"1\",\"23.416 K\",\"Wird ausgeführt\","
            + "\"DESKTOP-DEMO\\Demo User\",\"0:00:02\",\"Nicht zutreffend\"\r\n";

    static final String TASKLIST_OTHER =
            "\"svchost.exe\",\"1032\",\"Services\",\"0\",\"12,100 K\",\"Unknown\",\"N/A\",\"0:00:10\",\"N/A\"\r\n";

    static final String TASKLIST_NONE_EN =
            "INFO: No tasks are running which match the specified criteria.\r\n";

    static final String TASKLIST_NONE_DE =
            "INFORMATION: Es werden keine Aufgaben mit den angegebenen Kriterien ausgeführt.\r\n";

    static void run() {
        test("trust: service_untrusted is never read from the wire", () -> {
            equal(SecretsException.Kind.SERVICE_UNTRUSTED.wireName(), "service_untrusted", "wire name");
            equal(SecretsException.Kind.fromWire("service_untrusted"), SecretsException.Kind.INTERNAL, "from wire");
            equal(SecretsException.fromMessage(Map.of("op", "error", "kind", "service_untrusted",
                    "message", "x", "details", Map.of("reason", "mode"))).kind(),
                    SecretsException.Kind.INTERNAL, "from a message");
            SecretsException e = SecretsException.untrusted("mode", "the runtime directory is open", DIR);
            equal(e.reason(), "mode", "reason");
            check(e.getMessage().contains(DIR) && e.getMessage().endsWith("; nothing was sent"), e.getMessage());
        });
        test("trust: the files, recorded", () -> {
            equal(files(dir(1000, 0700), sock(1000, 0600), 1000), "ok", "the user's own");
            equal(files(dir(1000, 0700), sock(1000, 0700), 1000), "ok", "socket 0700");
            equal(files(dir(1000, 0755), sock(1000, 0600), 1000), "mode", "directory 0755");
            equal(files(dir(1000, 0750), sock(1000, 0600), 1000), "mode", "directory 0750");
            equal(files(dir(1000, 0701), sock(1000, 0600), 1000), "mode", "directory 0701");
            equal(files(dir(1000, 0700), sock(1000, 0666), 1000), "mode", "socket 0666");
            equal(files(dir(1000, 0700), sock(1000, 0660), 1000), "mode", "socket 0660");
            equal(files(new PeerCheck.FileFacts(1000, 0777, "link"), sock(1000, 0600), 1000), "owner", "a link");
            equal(files(dir(1001, 0700), sock(1000, 0600), 1000), "owner", "directory of another");
            equal(files(dir(1000, 0700), sock(0, 0600), 1000), "owner", "socket of root");
            equal(files(dir(1000, 0700), new PeerCheck.FileFacts(1000, 0600, "file"), 1000), "owner", "no socket");
            equal(files(dir(1000, 0700), sock(1000, 0600), null), "owner", "own user unreadable");
            Map<String, PeerCheck.FileFacts> unreadable = new java.util.HashMap<>();
            unreadable.put(DIR, null);
            unreadable.put(SOCK, sock(1000, 0600));
            equal(raises(SecretsException.class, () -> PeerCheck.checkFiles(ENDPOINTS, new Recorded(unreadable, 1000, null)))
                    .reason(), "owner", "unreadable");
            equal(files(null, sock(1000, 0600), 1000), "not_running", "no directory");
            equal(files(dir(1000, 0700), null, 1000), "not_running", "no socket");
            equal(files(dir(1000, 0755), null, 1000), "mode", "the directory is judged first");
        });
        test("trust: file types of st_mode", () -> {
            equal(PeerCheck.typeOf(0040700), "directory", "directory");
            equal(PeerCheck.typeOf(0140600), "socket", "socket");
            equal(PeerCheck.typeOf(0120777), "link", "link");
            equal(PeerCheck.typeOf(0100600), "file", "file");
            equal(PeerCheck.typeOf(0010600), "other", "fifo");
        });
        test("trust: the peer, recorded", () -> {
            peer(1000, 1000, true);
            peer(1000, 0, false);
            peer(1000, "root", false);
            peer(1000, null, false);
            peer(null, 1000, false);
            peer("desktop-demo\\demo user", "DESKTOP-DEMO\\Demo User", true);
            peer("desktop-demo\\demo user", "N/A", false);
            peer("desktop-demo\\demo user", "DESKTOP-DEMO\\Other", false);
        });
        test("trust: netstat names the service's end", () -> {
            equal(PeerCheck.netstatOwner(NETSTAT_EN, 52000, 61234), 4242L, "English");
            equal(PeerCheck.netstatOwner(NETSTAT_DE, 52000, 61234), 4242L, "German");
            equal(PeerCheck.netstatOwner(NETSTAT_EN, 61234, 52000), 7310L, "the other end");
            equal(PeerCheck.netstatOwner(NETSTAT_EN, 52000, 61235), -1L, "no row");
            equal(PeerCheck.netstatOwner(NETSTAT_EN, 52000, 61111), -1L, "PID 0");
            equal(PeerCheck.netstatOwner(NETSTAT_EN, 5200, 61234), -1L, "a port's prefix");
            equal(PeerCheck.netstatOwner(NETSTAT_EN
                    + "  TCP    127.0.0.1:52000        127.0.0.1:61234        ESTABLISHED     5555\r\n", 52000, 61234),
                    -1L, "two PIDs");
            equal(PeerCheck.netstatOwner("", 52000, 61234), -1L, "empty");
        });
        test("trust: tasklist names the user", () -> {
            equal(PeerCheck.tasklistUser(TASKLIST_EN, 4242), "DESKTOP-DEMO\\Demo User", "English");
            equal(PeerCheck.tasklistUser(TASKLIST_DE, 4242), "DESKTOP-DEMO\\Demo User", "German");
            equal(PeerCheck.tasklistUser(TASKLIST_OTHER, 1032), "N/A", "another user's");
            equal(PeerCheck.tasklistUser(TASKLIST_EN, 4243), null, "another PID");
            equal(PeerCheck.tasklistUser(TASKLIST_NONE_EN, 4242), null, "no task, English");
            equal(PeerCheck.tasklistUser(TASKLIST_NONE_DE, 4242), null, "no task, German");
            equal(PeerCheck.tasklistUser(TASKLIST_EN + TASKLIST_EN, 4242), null, "two rows");
            equal(PeerCheck.tasklistUser("", 4242), null, "empty");
            equal(PeerCheck.csvRow("\"a\",\"b,c\",\"d\"\"e\""), List.of("a", "b,c", "d\"e"), "csv");
            equal(PeerCheck.csvRow("\"a\",b"), null, "unquoted");
            equal(PeerCheck.csvRow("\"a\","), null, "trailing comma");
            equal(PeerCheck.csvRow("\"a"), null, "open quote");
            equal(PeerCheck.whoamiUser("desktop-demo\\demo user\r\n"), "desktop-demo\\demo user", "whoami");
            equal(PeerCheck.whoamiUser("\r\n"), null, "whoami empty");
            check(PeerCheck.sameUser(PeerCheck.whoamiUser("desktop-demo\\demo user\r\n"),
                    PeerCheck.tasklistUser(TASKLIST_DE, 4242)), "whoami and tasklist agree");
        });
    }

    static void peer(Object own, Object peer, boolean trusted) throws Exception {
        SocketChannel channel = SocketChannel.open();
        try {
            PeerCheck.checkPeer(channel, new Recorded(Map.of(), own, peer));
            check(trusted, "trusted " + own + " / " + peer);
            check(channel.isOpen(), "kept open");
        } catch (SecretsException e) {
            check(!trusted, "refused " + own + " / " + peer + ": " + e);
            equal(e.kind(), SecretsException.Kind.SERVICE_UNTRUSTED, "kind");
            equal(e.reason(), "peer_user", "reason");
            check(!channel.isOpen(), "closed");
        } finally {
            channel.close();
        }
    }

    /** This OS's own measuring, against a service the test runs (Linux, macOS). */
    static void endpointTests() {
        test("trust: a runtime directory open to others, then the user's own again", () -> {
            try (AllTests.FakeService s = new AllTests.FakeService(); SecretsClient c = s.client()) {
                Files.setPosixFilePermissions(s.dir, PosixFilePermissions.fromString("rwxr-xr-x"));
                SecretsException e = raises(SecretsException.class, c::open);
                equal(e.kind(), SecretsException.Kind.SERVICE_UNTRUSTED, "kind");
                equal(e.reason(), "mode", "reason");
                check(e.getMessage().contains("755"), e.getMessage());
                equal(s.connections(), 0, "connections");
                equal(s.hellos.size(), 0, "hellos");
                Files.setPosixFilePermissions(s.dir, PosixFilePermissions.fromString("rwx------"));
                try (SecretValue v = c.get("db.main")) {
                    equal(v.text(), "secret-of-db.main", "text");
                }
                equal(s.hellos.size(), 1, "hellos");
            }
        });
        test("trust: a socket open to others, a link to the directory", () -> {
            try (AllTests.FakeService s = new AllTests.FakeService(); SecretsClient c = s.client()) {
                Path sock = s.dir.resolve("client.sock");
                Files.setPosixFilePermissions(sock, PosixFilePermissions.fromString("rw-rw-rw-"));
                equal(raises(SecretsException.class, () -> c.get("db.main")).reason(), "mode", "socket 0666");
                Files.setPosixFilePermissions(sock, PosixFilePermissions.fromString("rw-------"));
                Path link = Files.createTempDirectory("tsm-java-link-");
                Path linked = link.resolve("tsm");
                Files.createSymbolicLink(linked, s.dir);
                try (SecretsClient viaLink = new SecretsClient(ClientOptions.builder()
                        .environment(Map.of("TSM_RUNTIME_DIR", linked.toString())).build())) {
                    SecretsException e = raises(SecretsException.class, viaLink::open);
                    equal(e.kind(), SecretsException.Kind.SERVICE_UNTRUSTED, "kind");
                    equal(e.reason(), "owner", "reason");
                } finally {
                    Files.delete(linked);
                    Files.delete(link);
                }
                equal(s.connections(), 0, "connections");
                equal(s.hellos.size(), 0, "hellos");
            }
        });
        test("trust: the peer of a socket the test serves is this user", () -> {
            try (AllTests.FakeService s = new AllTests.FakeService();
                    SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                ch.connect(UnixDomainSocketAddress.of(s.dir.resolve("client.sock")));
                Object own = PeerCheck.SYSTEM.ownUser();
                check(own instanceof Integer, "own uid " + own);
                equal(PeerCheck.SYSTEM.peerUser(ch), own, "peer");
                PeerCheck.FileFacts facts = PeerCheck.SYSTEM.lstat(s.dir.toString());
                equal(facts, new PeerCheck.FileFacts((Integer) own, 0700, "directory"), "directory facts");
                equal(PeerCheck.SYSTEM.lstat(s.dir.resolve("client.sock").toString()),
                        new PeerCheck.FileFacts((Integer) own, 0600, "socket"), "socket facts");
                equal(PeerCheck.SYSTEM.lstat(s.dir.resolve("missing").toString()), null, "missing");
            }
        });
        test("trust: a peer of another user is refused before hello", () -> {
            try (AllTests.FakeService s = new AllTests.FakeService()) {
                Object own = PeerCheck.SYSTEM.ownUser();
                PeerCheck.Inspector other = new PeerCheck.Inspector() {
                    @Override
                    public boolean exists(String path) {
                        return PeerCheck.SYSTEM.exists(path);
                    }

                    @Override
                    public PeerCheck.FileFacts lstat(String path) {
                        return PeerCheck.SYSTEM.lstat(path);
                    }

                    @Override
                    public Object ownUser() {
                        return own;
                    }

                    @Override
                    public Object peerUser(SocketChannel channel) {
                        return (Integer) own + 1;
                    }
                };
                try (SecretsClient c = new SecretsClient(s.options().inspector(other).build())) {
                    SecretsException e = raises(SecretsException.class, () -> c.get("db.main"));
                    equal(e.kind(), SecretsException.Kind.SERVICE_UNTRUSTED, "kind");
                    equal(e.reason(), "peer_user", "reason");
                }
                AllTests.FakeService.sleep(100);
                equal(s.hellos.size(), 0, "hellos");
            }
        });
    }
}
