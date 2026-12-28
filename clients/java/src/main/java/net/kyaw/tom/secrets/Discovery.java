// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Function;
import java.util.function.IntSupplier;

/** Finding the service (protocol.md section 3). */
public final class Discovery {
    private Discovery() {}

    /**
     * The runtime directory and its endpoint files: the Unix domain sockets
     * on Linux and macOS, the port and token files on Windows; the names a
     * platform does not use are null.
     *
     * @param directory the runtime directory
     * @param clientSocket {@code client.sock} (Linux, macOS)
     * @param adminSocket {@code admin.sock} (Linux, macOS)
     * @param clientPortFile {@code client.port} (Windows)
     * @param clientTokenFile {@code client.token} (Windows)
     * @param adminPortFile {@code admin.port} (Windows)
     */
    public record Endpoints(
            String directory,
            String clientSocket,
            String adminSocket,
            String clientPortFile,
            String clientTokenFile,
            String adminPortFile) {}

    /** {@code linux}, {@code macos} or {@code windows}, as the rules name this process's. */
    public static String currentOperatingSystem() {
        String name = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (name.startsWith("windows")) {
            return "windows";
        }
        if (name.startsWith("mac")) {
            return "macos";
        }
        return "linux";
    }

    private static String strip(String path, boolean windows) {
        int end = path.length();
        while (end > 0 && (path.charAt(end - 1) == '/' || (windows && path.charAt(end - 1) == '\\'))) {
            end--;
        }
        return end == 0 ? path : path.substring(0, end);
    }

    /**
     * A path itself as discovery reads it, a link not followed: its owner's
     * numeric id, its permission bits and what it is ({@code directory},
     * {@code link}, {@code socket}, {@code file}, {@code other}).
     *
     * @param owner the owner's numeric user id
     * @param mode the permission bits
     * @param type what it is
     */
    public record PathFacts(int owner, int mode, String type) {}

    /** {@code path} itself, read by this OS, or null when it cannot be read. */
    public static PathFacts systemLstat(String path) {
        PeerCheck.FileFacts f = PeerCheck.SYSTEM.lstat(path);
        return f == null ? null : new PathFacts(f.owner(), f.mode(), f.type());
    }

    /**
     * The candidate runtime directories in order (protocol.md 3.1): {@code
     * TSM_RUNTIME_DIR} alone when set (it may list several, separated by
     * {@code :}, {@code ;} on Windows); on Linux {@code $XDG_RUNTIME_DIR/tsm},
     * {@code /run/user/<uid>/tsm} when that folder is a directory of the
     * user's own closed to everyone else, {@code /tmp/tsm-<uid>}; on macOS
     * {@code $TMPDIR/tsm}, {@code /tmp/tsm-<uid>}; on Windows the {@code
     * LOCALAPPDATA} folder (none without {@code LOCALAPPDATA} and {@code
     * USERPROFILE}). A service binds in the first; a client takes the first
     * holding its endpoint, else the first.
     */
    public static List<String> candidates(String operatingSystem, Map<String, String> environment, IntSupplier uid,
            Function<String, PathFacts> lstat) {
        boolean windows = "windows".equals(operatingSystem);
        List<String> out = new ArrayList<>();
        String override = environment.getOrDefault("TSM_RUNTIME_DIR", "");
        if (!override.isEmpty()) {
            for (String entry : override.split(windows ? ";" : ":", -1)) {
                if (!entry.isEmpty()) {
                    out.add(strip(entry, windows));
                }
            }
        } else if (windows) {
            String local = environment.getOrDefault("LOCALAPPDATA", "");
            String profile = environment.getOrDefault("USERPROFILE", "");
            String base;
            if (!local.isEmpty()) {
                base = strip(local, true);
            } else if (!profile.isEmpty()) {
                base = strip(profile, true) + "\\AppData\\Local";
            } else {
                return List.of();
            }
            out.add(base + "\\TomSecretsManager\\run");
        } else {
            int user = uid.getAsInt();
            String value = environment.getOrDefault("macos".equals(operatingSystem) ? "TMPDIR" : "XDG_RUNTIME_DIR", "");
            if (value.startsWith("/")) {
                out.add(strip(value, false) + "/tsm");
            }
            if (!"macos".equals(operatingSystem)) {
                String run = "/run/user/" + user;
                PathFacts facts = lstat.apply(run);
                if (facts != null && "directory".equals(facts.type()) && facts.owner() == user
                        && (facts.mode() & 077) == 0) {
                    out.add(run + "/tsm");
                }
            }
            out.add("/tmp/tsm-" + user);
        }
        return List.copyOf(new LinkedHashSet<>(out));
    }

    /**
     * Where a service of this user binds (3.1): the first of {@link
     * #candidates} for {@code operatingSystem} (others than {@code macos} and
     * {@code windows} are treated as {@code linux}), {@code environment} and
     * the numeric user id. Empty when no runtime directory can be named
     * (Windows without {@code LOCALAPPDATA} and {@code USERPROFILE}): the
     * service is not running.
     */
    public static Optional<Endpoints> discover(String operatingSystem, Map<String, String> environment, IntSupplier uid) {
        return discover(operatingSystem, environment, uid, Discovery::systemLstat, null);
    }

    /**
     * {@link #discover(String, Map, IntSupplier)} with {@code lstat} reading a
     * path itself and {@code lookFor} ({@code client} or {@code admin}): the
     * first candidate holding that endpoint, else the first (null: the first,
     * where a service binds).
     */
    public static Optional<Endpoints> discover(String operatingSystem, Map<String, String> environment, IntSupplier uid,
            Function<String, PathFacts> lstat, String lookFor) {
        boolean windows = "windows".equals(operatingSystem);
        List<String> found = candidates(operatingSystem, environment, uid, lstat);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        String directory = found.get(0);
        if (lookFor != null) {
            String name = (windows ? "\\" : "/") + lookFor + (windows ? ".port" : ".sock");
            for (String d : found) {
                if (Files.exists(Path.of(d + name), LinkOption.NOFOLLOW_LINKS)) {
                    directory = d;
                    break;
                }
            }
        }
        if (windows) {
            return Optional.of(new Endpoints(directory, null, null,
                    directory + "\\client.port", directory + "\\client.token", directory + "\\admin.port"));
        }
        return Optional.of(new Endpoints(directory, directory + "/client.sock", directory + "/admin.sock", null, null, null));
    }

    static String stripLineEnd(String text) {
        if (text.endsWith("\r\n")) {
            return text.substring(0, text.length() - 2);
        }
        if (text.endsWith("\n")) {
            return text.substring(0, text.length() - 1);
        }
        return text;
    }

    /**
     * The port of a port file's text (decimal 1-65535, no sign or leading
     * zero, at most one trailing LF or CR LF), or empty when unreadable.
     */
    public static OptionalInt readPortFile(String text) {
        String body = stripLineEnd(text);
        if (!body.matches("[1-9][0-9]{0,4}")) {
            return OptionalInt.empty();
        }
        int port = Integer.parseInt(body);
        return port <= 65535 ? OptionalInt.of(port) : OptionalInt.empty();
    }

    /**
     * The process's user id, for the {@code /tmp/tsm-<uid>} fallback, from
     * the JDK's {@code jdk.security.auth} module ({@code UnixSystem}); -1
     * where it has none (Windows names no such fallback).
     */
    static int processUid() {
        try {
            return (int) new com.sun.security.auth.module.UnixSystem().getUid();
        } catch (Throwable e) {
            return -1;
        }
    }
}
