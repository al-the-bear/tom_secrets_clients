// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Who answers a client (protocol.md 3.3): before it sends anything, {@code
 * hello} included, the client checks that the runtime directory and {@code
 * client.sock} are its user's alone (Linux, macOS) and that the process
 * answering runs as its user (every OS). A Kubernetes node service ({@code
 * TSM_NODE_SERVICE=1}, Linux and macOS) is checked against root instead:
 * {@link #checkNodeFiles}, {@link #checkNodePeer}.
 *
 * <p>The measuring is an {@link Inspector}, the system's by default; a test
 * replaces it.
 */
final class PeerCheck {
    private PeerCheck() {}

    /**
     * A file as the check reads it with {@code lstat}: its owner's numeric
     * id, its permission bits and what it is ({@code directory}, {@code
     * socket}, {@code link}, {@code file}, {@code other}).
     */
    record FileFacts(int owner, int mode, String type) {}

    /** What a client measures of the endpoint it is about to use. */
    interface Inspector {
        /** Whether {@code path} exists (a link counts, whatever it points to). */
        boolean exists(String path);

        /** The facts of {@code path} itself (a link not followed), or null. */
        FileFacts lstat(String path);

        /**
         * This process's OS user: the uid ({@link Integer}) on Linux and
         * macOS, {@code DOMAIN\\user} on Windows; null when unreadable.
         */
        Object ownUser();

        /**
         * The OS user of the process at the other end of {@code channel}, in
         * the form {@link #ownUser} has; null when it cannot be measured.
         */
        Object peerUser(SocketChannel channel);

        /**
         * Windows: this process's user SID ({@code S-1-5-21-...}), which
         * names the service a system install makes for the user ({@link
         * #windowsServiceName}); null elsewhere or when unreadable.
         */
        default String ownSid() {
            return null;
        }

        /**
         * The OS user of the node service answering on {@code channel}, also
         * when it runs in another PID namespace (a pod's program asking its
         * node's service): read from the kernel's credentials of the socket
         * ({@code SO_PEERCRED}, {@code LOCAL_PEERCRED}), which name its user
         * where no pid is seen. The uid ({@link Integer}) or the user's name;
         * null when it cannot be measured. Default: {@link #peerUser}.
         */
        default Object nodePeerUser(SocketChannel channel) {
            return peerUser(channel);
        }
    }

    /** The inspector of the OS this process runs on. */
    static final Inspector SYSTEM = new SystemInspector();

    /**
     * Check 1, before connecting (Linux, macOS): the runtime directory and
     * {@code client.sock} are the user's alone. {@code not_running} when
     * either is missing, {@code service_untrusted} when either is not the
     * user's own.
     */
    static void checkFiles(Discovery.Endpoints endpoints, Inspector inspector) throws SecretsException {
        Object own = inspector.ownUser();
        String[][] files = {
            {"runtime directory", endpoints.directory(), "directory"},
            {"client socket", endpoints.clientSocket(), "socket"},
        };
        for (String[] f : files) {
            if (!inspector.exists(f[1])) {
                throw SecretsException.notRunning("no " + f[0] + " " + f[1]);
            }
            SecretsException why = judgeFile(f[0], inspector.lstat(f[1]), f[2], own, f[1]);
            if (why != null) {
                throw why;
            }
        }
    }

    /**
     * Why {@code file} (the {@code what}) is not {@code own}'s alone, or
     * null when it is: a {@code type} itself, the user's, and nothing for
     * group or others.
     */
    static SecretsException judgeFile(String what, FileFacts file, String type, Object own, String path) {
        if (file == null) {
            return SecretsException.untrusted("owner", "the " + what + " cannot be read", path);
        }
        if (!type.equals(file.type())) {
            return SecretsException.untrusted("owner", "the " + what + " is no " + type + " (" + file.type() + ")", path);
        }
        if (!(own instanceof Integer) || file.owner() != (Integer) own) {
            return SecretsException.untrusted("owner",
                    "the " + what + " belongs to user " + file.owner() + ", not to this user (" + own + ")", path);
        }
        if ((file.mode() & 077) != 0) {
            return SecretsException.untrusted("mode",
                    "the " + what + " is open to others (mode " + Integer.toOctalString(file.mode() & 0777) + ")",
                    path);
        }
        return null;
    }

    /**
     * Check 2, once connected and before {@code hello}: the process
     * answering on {@code channel} runs as this process's user. On failure
     * the channel is closed and {@code service_untrusted} ({@code
     * peer_user}) thrown.
     */
    static void checkPeer(SocketChannel channel, Inspector inspector) throws SecretsException {
        Object own;
        Object peer;
        String ownSid;
        try {
            own = inspector.ownUser();
            peer = inspector.peerUser(channel);
            ownSid = inspector.ownSid();
        } catch (RuntimeException e) {
            own = null;
            peer = null;
            ownSid = null;
        }
        if (peerIsOwn(own, peer, ownSid)) {
            return;
        }
        try {
            channel.close();
        } catch (IOException e) {
            // closed already
        }
        throw SecretsException.untrusted("peer_user", peer == null
                ? "the user of the process answering cannot be read"
                : "the process answering runs as user " + peer + ", not as this user (" + own + ")", null);
    }

    // ── The node service (K-A, protocol.md 3.3, 6.29) ──────────────────────

    /**
     * Whether {@code environment} names a node service ({@code
     * TSM_NODE_SERVICE=1}, exactly "1"): the service a Kubernetes node runs
     * for its pods, in the folder {@code TSM_RUNTIME_DIR} names. Its folder
     * and socket are root's, and it runs as root. Ignored on Windows.
     */
    static boolean nodeService(Map<String, String> environment) {
        return "1".equals(environment.get("TSM_NODE_SERVICE"));
    }

    /**
     * Why {@code file} (the {@code what}) is not a node service's, or null
     * when it is: a {@code type} itself, root's, and (a directory) writable
     * by root alone; a socket may be open to every user.
     */
    static SecretsException judgeNodeFile(String what, FileFacts file, String type, String path) {
        if (file == null) {
            return SecretsException.untrusted("owner", "the " + what + " cannot be read", path);
        }
        if (!type.equals(file.type())) {
            return SecretsException.untrusted("owner", "the " + what + " is no " + type + " (" + file.type() + ")", path);
        }
        if (file.owner() != 0) {
            return SecretsException.untrusted("owner",
                    "the " + what + " belongs to user " + file.owner() + ", not to root", path);
        }
        if ("directory".equals(type) && (file.mode() & 022) != 0) {
            return SecretsException.untrusted("mode",
                    "the " + what + " is writable by others (mode " + Integer.toOctalString(file.mode() & 0777) + ")",
                    path);
        }
        return null;
    }

    /**
     * Check 1 for a node service, before connecting: the runtime directory
     * is a directory of root's that only root writes, and {@code
     * client.sock} a socket of root's. {@code not_running} when either is
     * missing, {@code service_untrusted} otherwise.
     */
    static void checkNodeFiles(Discovery.Endpoints endpoints, Inspector inspector) throws SecretsException {
        String[][] files = {
            {"runtime directory", endpoints.directory(), "directory"},
            {"client socket", endpoints.clientSocket(), "socket"},
        };
        for (String[] f : files) {
            if (!inspector.exists(f[1])) {
                throw SecretsException.notRunning("no " + f[0] + " " + f[1]);
            }
            SecretsException why = judgeNodeFile(f[0], inspector.lstat(f[1]), f[2], f[1]);
            if (why != null) {
                throw why;
            }
        }
    }

    /** Whether {@code user} is root: uid 0, or (no uid read) the name {@code root}. */
    static boolean isRoot(Object user) {
        return Integer.valueOf(0).equals(user) || "root".equals(user);
    }

    /**
     * Check 2 for a node service, once connected and before {@code hello}:
     * the process answering on {@code channel} runs as root ({@link
     * Inspector#nodePeerUser}). On failure the channel is closed and {@code
     * service_untrusted} ({@code peer_user}) thrown.
     */
    static void checkNodePeer(SocketChannel channel, Inspector inspector) throws SecretsException {
        Object peer;
        try {
            peer = inspector.nodePeerUser(channel);
        } catch (RuntimeException e) {
            peer = null;
        }
        if (isRoot(peer)) {
            return;
        }
        try {
            channel.close();
        } catch (IOException e) {
            // closed already
        }
        throw SecretsException.untrusted("peer_user", peer == null
                ? "the user of the process answering cannot be read"
                : "the process answering runs as user " + peer + ", not as root", null);
    }

    /** Whether two users are one: uids equal, Windows names equal without case. */
    static boolean sameUser(Object own, Object peer) {
        if (own instanceof String && peer instanceof String) {
            return ((String) own).toLowerCase(Locale.ROOT).equals(((String) peer).toLowerCase(Locale.ROOT));
        }
        return Objects.equals(own, peer);
    }

    /**
     * The name of the Windows service a system install makes for the user
     * with the SID {@code userSid} ({@code tsm install --system}, protocol.md
     * 3.3): one per user, which only an administrator can create. It runs as
     * the virtual account {@code NT SERVICE\\<name>}.
     */
    static String windowsServiceName(String userSid) {
        return "TomSecrets-" + userSid;
    }

    /**
     * The SID of the virtual account {@code NT SERVICE\\<serviceName>} a
     * Windows service runs as: {@code S-1-5-80} and the SHA-1 of the
     * upper-cased name in UTF-16LE, read as five little-endian 32-bit
     * numbers (what {@code sc showsid} shows).
     */
    static String windowsServiceSid(String serviceName) {
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-1")
                    .digest(serviceName.toUpperCase(Locale.ROOT).getBytes(StandardCharsets.UTF_16LE));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-1", e);
        }
        StringBuilder sid = new StringBuilder("S-1-5-80");
        for (int i = 0; i < 5; i++) {
            long n = (digest[4 * i] & 0xFFL) | (digest[4 * i + 1] & 0xFFL) << 8
                    | (digest[4 * i + 2] & 0xFFL) << 16 | (digest[4 * i + 3] & 0xFFL) << 24;
            sid.append('-').append(n);
        }
        return sid.toString();
    }

    /**
     * Whether a peer running as {@code peer} answers for this process's
     * user {@code own} (protocol.md 3.3): the same user ({@link #sameUser}),
     * or on Windows the account of the service a system install made for
     * the user with the SID {@code ownSid}: a name whose part after the
     * backslash is {@link #windowsServiceName} of it, without case (the
     * domain, {@code NT SERVICE}, may be localized and is not read), or that
     * account's SID ({@link #windowsServiceSid}).
     */
    static boolean peerIsOwn(Object own, Object peer, String ownSid) {
        if (own == null || peer == null) {
            return false;
        }
        if (sameUser(own, peer)) {
            return true;
        }
        if (!(peer instanceof String) || ownSid == null || !ownSid.startsWith("S-1-5-")) {
            return false;
        }
        String name = (String) peer;
        String service = windowsServiceName(ownSid);
        int slash = name.lastIndexOf('\\');
        return slash >= 0 && name.substring(slash + 1).equalsIgnoreCase(service)
                || name.equals(windowsServiceSid(service));
    }

    /** The file type of a raw {@code st_mode} ({@code S_IFMT}). */
    static String typeOf(int rawMode) {
        switch (rawMode & 0xF000) {
            case 0x4000:
                return "directory";
            case 0xC000:
                return "socket";
            case 0xA000:
                return "link";
            case 0x8000:
                return "file";
            default:
                return "other";
        }
    }

    // ── Windows: the OS's own tools ─────────────────────────────────────────
    //
    // Java 16 has no foreign-function call (and a library like JNA would be
    // a dependency), so the owner of the service's end of the connection is
    // read from netstat and tasklist, the own user from whoami, as
    // protocol.md 3.3 allows. Their output is read as ISO-8859-1: each byte
    // stays itself, so names in the console's code page compare equal.

    /**
     * The PID of the TCP row of {@code netstat -ano -p TCP} whose local
     * address is {@code 127.0.0.1:<servicePort>} and whose foreign address
     * is {@code 127.0.0.1:<clientPort>}, or -1 when there is none, or rows
     * name different PIDs. The state column is localized and not read.
     */
    static long netstatOwner(String output, int servicePort, int clientPort) {
        String local = "127.0.0.1:" + servicePort;
        String foreign = "127.0.0.1:" + clientPort;
        long found = -1;
        for (String line : output.split("\r?\n")) {
            String[] cols = line.trim().split("\\s+");
            if (cols.length < 4 || !cols[0].equalsIgnoreCase("TCP")
                    || !cols[1].equals(local) || !cols[2].equals(foreign)) {
                continue;
            }
            String last = cols[cols.length - 1];
            if (!last.matches("[0-9]{1,10}")) {
                return -1;
            }
            long pid = Long.parseLong(last);
            if (pid <= 0 || (found != -1 && found != pid)) {
                return -1;
            }
            found = pid;
        }
        return found;
    }

    /**
     * The user of the one row of {@code tasklist /FI "PID eq <pid>" /V /FO
     * CSV /NH} that names {@code pid} (column 7, {@code DOMAIN\\user}), or
     * null. {@code N/A} (a process of another user) is returned as it
     * stands and matches no user.
     */
    static String tasklistUser(String output, long pid) {
        String user = null;
        for (String line : output.split("\r?\n")) {
            List<String> row = csvRow(line.trim());
            if (row == null || row.size() < 7 || !row.get(1).equals(Long.toString(pid))) {
                continue;
            }
            if (user != null) {
                return null;
            }
            user = row.get(6);
        }
        return user == null || user.isEmpty() ? null : user;
    }

    /** The fields of one CSV line, every field quoted; null when it is no such line. */
    static List<String> csvRow(String line) {
        List<String> fields = new ArrayList<>();
        int i = 0;
        int n = line.length();
        while (i < n) {
            if (line.charAt(i) != '"') {
                return null;
            }
            StringBuilder field = new StringBuilder();
            i++;
            while (true) {
                if (i >= n) {
                    return null;
                }
                char c = line.charAt(i++);
                if (c == '"') {
                    if (i < n && line.charAt(i) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        break;
                    }
                } else {
                    field.append(c);
                }
            }
            fields.add(field.toString());
            if (i < n) {
                if (line.charAt(i) != ',') {
                    return null;
                }
                i++;
                if (i == n) {
                    return null;
                }
            }
        }
        return fields.isEmpty() ? null : fields;
    }

    /** The user {@code whoami} names ({@code DOMAIN\\user}), or null. */
    static String whoamiUser(String output) {
        String user = output.trim();
        return user.isEmpty() || user.contains("\n") || !user.contains("\\") ? null : user;
    }

    /**
     * The SID {@code whoami /user /fo csv /nh} names (the second field,
     * {@code S-1-5-...}), or null. The fields do not follow the user's
     * language; the header, which does, is left out.
     */
    static String whoamiSid(String output) {
        for (String line : output.split("\r?\n")) {
            List<String> row = csvRow(line.trim());
            if (row == null) {
                continue;
            }
            String sid = row.size() < 2 ? "" : row.get(1).trim();
            return sid.matches("S-1-[0-9]+(-[0-9]+)+") ? sid : null;
        }
        return null;
    }

    private static final Duration TOOL_TIMEOUT = Duration.ofSeconds(10);

    /** A tool of System32 (no shell), its output, or null when it fails or takes too long. */
    static String runTool(Duration timeout, String tool, String... args) {
        String root = System.getenv("SystemRoot");
        List<String> command = new ArrayList<>();
        command.add(root == null || root.isEmpty() ? tool : root + "\\System32\\" + tool + ".exe");
        command.addAll(List.of(args));
        Process process;
        try {
            process = new ProcessBuilder(command)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
        } catch (IOException | RuntimeException e) {
            return null;
        }
        try {
            process.getOutputStream().close();
            InputStream out = process.getInputStream();
            FutureTask<byte[]> reading = new FutureTask<>(out::readAllBytes);
            Thread reader = new Thread(reading, "tsm-peer-check");
            reader.setDaemon(true);
            reader.start();
            if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS) || process.exitValue() != 0) {
                return null;
            }
            return new String(reading.get(timeout.toMillis(), TimeUnit.MILLISECONDS), StandardCharsets.ISO_8859_1);
        } catch (IOException | ExecutionException | TimeoutException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            process.destroyForcibly();
        }
    }

    private static final class SystemInspector implements Inspector {
        private final boolean windows = "windows".equals(Discovery.currentOperatingSystem());
        private volatile String windowsUser;
        private volatile String windowsSid;

        @Override
        public boolean exists(String path) {
            return Files.exists(Path.of(path), LinkOption.NOFOLLOW_LINKS);
        }

        @Override
        public FileFacts lstat(String path) {
            try {
                Map<String, Object> a = Files.readAttributes(Path.of(path), "unix:mode,uid", LinkOption.NOFOLLOW_LINKS);
                Object mode = a.get("mode");
                Object uid = a.get("uid");
                if (!(mode instanceof Integer) || !(uid instanceof Integer)) {
                    return null;
                }
                int raw = (Integer) mode;
                return new FileFacts((Integer) uid, raw & 07777, typeOf(raw));
            } catch (IOException | RuntimeException e) {
                return null;
            }
        }

        @Override
        public Object ownUser() {
            if (!windows) {
                int uid = Discovery.processUid();
                return uid < 0 ? null : uid;
            }
            String user = windowsUser;
            if (user == null) {
                String out = runTool(TOOL_TIMEOUT, "whoami");
                user = out == null ? null : whoamiUser(out);
                windowsUser = user;
            }
            return user;
        }

        @Override
        public String ownSid() {
            if (!windows) {
                return null;
            }
            String sid = windowsSid;
            if (sid == null) {
                String out = runTool(TOOL_TIMEOUT, "whoami", "/user", "/fo", "csv", "/nh");
                sid = out == null ? null : whoamiSid(out);
                windowsSid = sid;
            }
            return sid;
        }

        @Override
        public Object peerUser(SocketChannel channel) {
            try {
                return windows ? windowsPeer(channel) : unixPeer(channel);
            } catch (IOException | RuntimeException e) {
                return null;
            }
        }

        @Override
        public Object nodePeerUser(SocketChannel channel) {
            // The kernel's credentials of the socket name the user also
            // when the service runs in the node's PID namespace (no pid).
            try {
                return windows ? null : unixPeer(channel);
            } catch (IOException | RuntimeException e) {
                return null;
            }
        }

        /**
         * {@code SO_PEERCRED} (Linux) or {@code LOCAL_PEERCRED} (macOS),
         * which the JDK answers as a principal and no uid. The principal is
         * compared with the owner of the socket connected to, read with its
         * uid: principals of the platform's file system are equal when their
         * uids are. Equal: that uid; else the peer's name, which equals no
         * uid.
         */
        private static Object unixPeer(SocketChannel channel) throws IOException {
            UserPrincipal peer = channel.getOption(jdk.net.ExtendedSocketOptions.SO_PEERCRED).user();
            SocketAddress remote = channel.getRemoteAddress();
            if (peer == null || !(remote instanceof UnixDomainSocketAddress)) {
                return null;
            }
            Map<String, Object> socket = Files.readAttributes(((UnixDomainSocketAddress) remote).getPath(),
                    "unix:owner,uid", LinkOption.NOFOLLOW_LINKS);
            if (peer.equals(socket.get("owner")) && socket.get("uid") instanceof Integer) {
                return socket.get("uid");
            }
            return peer.getName();
        }

        /**
         * The owner of the service's end of a localhost TCP connection:
         * netstat names its PID, tasklist that process's user.
         */
        private static Object windowsPeer(SocketChannel channel) throws IOException {
            SocketAddress local = channel.getLocalAddress();
            SocketAddress remote = channel.getRemoteAddress();
            if (!(local instanceof InetSocketAddress) || !(remote instanceof InetSocketAddress)) {
                return null;
            }
            String table = runTool(TOOL_TIMEOUT, "netstat", "-ano", "-p", "TCP");
            if (table == null) {
                return null;
            }
            long pid = netstatOwner(table, ((InetSocketAddress) remote).getPort(), ((InetSocketAddress) local).getPort());
            if (pid <= 0) {
                return null;
            }
            String tasks = runTool(TOOL_TIMEOUT, "tasklist", "/FI", "PID eq " + pid, "/V", "/FO", "CSV", "/NH");
            return tasks == null ? null : tasklistUser(tasks, pid);
        }
    }
}
