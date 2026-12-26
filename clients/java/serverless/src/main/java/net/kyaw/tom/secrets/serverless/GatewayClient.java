// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import net.kyaw.tom.secrets.serverless.Identity.Proof;
import net.kyaw.tom.secrets.serverless.Signatures.ApproverKey;

/**
 * A function's client of a network gateway (protocol.md 6.30, L-B). It
 * opens a session with the proof, takes it only when one of the approvers
 * signed the member statement naming the answering member and that member
 * signed it for the TLS certificate the connection shows, and then reads
 * values. No root is trusted: once a session is open, a new connection must
 * show the certificate the member signed (checked in the handshake, before
 * anything is sent on it). The session is opened again when it ends or the
 * gateway forgot it. Values are kept per process with their versions until a
 * refresh or {@link #clear()}. A request whose connection is refused or
 * drops before an answer is sent again for the retry window (protocol.md
 * 6.31: a gateway member restarting fails no call); the values kept and the
 * session survive it. Thread-safe (calls run one at a time).
 */
public final class GatewayClient implements AutoCloseable {
    private static final int MAX_REFERENCE_BYTES = 1024;
    /**
     * How long a request whose connection is refused or drops is tried again
     * by default (protocol.md 6.31 {@code retryWindowMs}).
     */
    public static final Duration DEFAULT_RETRY_WINDOW = Duration.ofSeconds(10);
    private static final long FIRST_RETRY_WAIT_MS = 100;
    private static final long MAX_RETRY_WAIT_MS = 1000;

    private final URI url;
    private final String group;
    private final List<ApproverKey> approvers;
    private final Proof proof;
    private final Duration timeout;
    private final Duration retryWindow;
    private final Supplier<Instant> clock;
    private final AtomicReference<String> pin = new AtomicReference<>();
    private final Map<String, Value> values = new HashMap<>();
    private HttpClient http;
    private Session session;

    /** A client of the gateway at {@code url} ({@code https://host:port}) serving {@code group}. */
    public GatewayClient(String url, String group, List<ApproverKey> approvers, Proof proof)
            throws ServerlessException {
        this(url, group, approvers, proof, Duration.ofSeconds(30), Instant::now);
    }

    /** A client with its call timeout and clock. */
    public GatewayClient(String url, String group, List<ApproverKey> approvers, Proof proof, Duration timeout,
            Supplier<Instant> clock) throws ServerlessException {
        this(url, group, approvers, proof, timeout, DEFAULT_RETRY_WINDOW, clock);
    }

    /**
     * A client with its call timeout, its retry window and clock. {@code
     * retryWindow}: how long a request whose connection is refused, reset or
     * closed before an answer is sent again, counted from its first failure,
     * waiting 100 ms, then twice as long up to 1 second (protocol.md 6.31
     * {@code retryWindowMs}; an HTTP status is never tried again). Default
     * 10 seconds; {@link Duration#ZERO}: never.
     *
     * @throws IllegalArgumentException for a negative window
     */
    public GatewayClient(String url, String group, List<ApproverKey> approvers, Proof proof, Duration timeout,
            Duration retryWindow, Supplier<Instant> clock) throws ServerlessException {
        if (retryWindow == null || retryWindow.isNegative()) {
            throw new IllegalArgumentException("the retry window is null or negative: " + retryWindow);
        }
        URI u;
        try {
            u = URI.create(url);
        } catch (IllegalArgumentException e) {
            u = null;
        }
        if (u == null || !"https".equals(u.getScheme()) || u.getHost() == null) {
            throw new ServerlessException("malformed", "the gateway is https://host:port, not " + url);
        }
        if (group == null || group.isEmpty() || approvers.isEmpty()) {
            throw new ServerlessException("malformed", "a gateway client needs its group and the approver keys");
        }
        this.url = u;
        this.group = group;
        this.approvers = List.copyOf(approvers);
        this.proof = Objects.requireNonNull(proof);
        this.timeout = timeout;
        this.retryWindow = retryWindow;
        this.clock = clock;
    }

    /**
     * A client from {@code env}: {@code TSM_GATEWAY} ({@code
     * https://host:port}), {@code TSM_GATEWAY_GROUP}, {@code
     * TSM_GROUP_APPROVERS} (the group's approver keys as {@code tsm groups
     * bundle} prints them), the proof from {@link
     * Identity#proofFromEnvironment}.
     */
    public static GatewayClient fromEnvironment(Function<String, String> env) throws ServerlessException {
        String u = env.apply("TSM_GATEWAY");
        String g = env.apply("TSM_GATEWAY_GROUP");
        String keys = env.apply("TSM_GROUP_APPROVERS");
        if (u == null || g == null || keys == null) {
            throw new ServerlessException("malformed", "TSM_GATEWAY (https), TSM_GATEWAY_GROUP and "
                    + "TSM_GROUP_APPROVERS name the gateway, its group and the group's approver keys");
        }
        return new GatewayClient(u, g, Signatures.parseApproverKeys(keys), Identity.proofFromEnvironment(null, env));
    }

    /** {@link #fromEnvironment(Function)} of the process's environment. */
    public static GatewayClient fromEnvironment() throws ServerlessException {
        return fromEnvironment(Identity.PROCESS_ENVIRONMENT);
    }

    /** The group. */
    public String group() {
        return group;
    }

    /** The approver keys the client trusts. */
    public List<ApproverKey> approvers() {
        return approvers;
    }

    /** The open session's subject, or null. */
    public synchronized String subject() {
        return session == null ? null : session.subject();
    }

    static String certificateHash(Certificate certificate) {
        try {
            return Signatures.sha256Hex(certificate.getEncoded());
        } catch (CertificateEncodingException e) {
            return "";
        }
    }

    /** Takes any certificate before a session, only the signed one after. */
    private final class PinningTrustManager extends X509ExtendedTrustManager {
        private void check(X509Certificate[] chain) throws CertificateException {
            String p = pin.get();
            if (p != null && (chain == null || chain.length == 0 || !p.equals(certificateHash(chain[0])))) {
                throw new CertificateException("the gateway's certificate is not the one its member signed");
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            throw new CertificateException("a client certificate is never checked here");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            throw new CertificateException("a client certificate is never checked here");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("a client certificate is never checked here");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private HttpClient http() throws ServerlessException {
        if (http == null) {
            try {
                SSLContext context = SSLContext.getInstance("TLS");
                // Why: the gateway's certificate is self-signed or private; it
                // is checked by its hash, which the member signs.
                context.init(null, new TrustManager[] {new PinningTrustManager()}, new SecureRandom());
                http = HttpClient.newBuilder().sslContext(context).connectTimeout(timeout).build();
            } catch (GeneralSecurityException e) {
                throw new ServerlessException("transport", "no TLS context: " + e.getMessage());
            }
        }
        return http;
    }

    private record Answer(Map<String, Object> body, String tls) {}

    /** A connection to the gateway refused or dropped before an answer: tried again. */
    private static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        Refused(IOException cause) {
            super(cause.getMessage(), cause);
        }
    }

    /**
     * {@link #postOnce}, tried again while the connection is refused or drops
     * until the retry window has passed since the first failure, waiting 100
     * ms, then twice as long up to a second, never past the deadline
     * (protocol.md 6.31).
     */
    private Answer post(String path, Map<String, Object> body, String token) throws ServerlessException {
        long deadline = 0;
        boolean failed = false;
        long wait = FIRST_RETRY_WAIT_MS;
        while (true) {
            try {
                return postOnce(path, body, token);
            } catch (Refused refused) {
                long now = System.nanoTime();
                if (!failed) {
                    failed = true;
                    deadline = now + retryWindow.toNanos();
                }
                long left = deadline - now;
                if (left <= 0) {
                    throw new ServerlessException("transport",
                            "the gateway cannot be reached: " + refused.getMessage());
                }
                try {
                    TimeUnit.NANOSECONDS.sleep(Math.min(TimeUnit.MILLISECONDS.toNanos(wait), left));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new ServerlessException("transport", "interrupted");
                }
                wait = Math.min(wait * 2, MAX_RETRY_WAIT_MS);
            }
        }
    }

    /**
     * Whether {@code e} is a refused, reset or closed connection: not a
     * timeout and not a certificate the check refused.
     */
    private static boolean refused(IOException e) {
        if (e instanceof HttpTimeoutException) {
            return false;
        }
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof CertificateException) {
                return false;
            }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    private Answer postOnce(String path, Map<String, Object> body, String token)
            throws ServerlessException, Refused {
        HttpRequest.Builder b = HttpRequest.newBuilder(url.resolve(path)).timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.write(body), StandardCharsets.UTF_8));
        if (token != null) {
            b.header("Authorization", "Tsm " + token);
        }
        HttpResponse<String> response;
        try {
            response = http().send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            if (refused(e)) {
                throw new Refused(e);
            }
            throw new ServerlessException("transport", "the gateway cannot be reached: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServerlessException("transport", "interrupted");
        }
        String hash = "";
        SSLSession ssl = response.sslSession().orElse(null);
        if (ssl != null) {
            try {
                hash = certificateHash(ssl.getPeerCertificates()[0]);
            } catch (SSLPeerUnverifiedException e) {
                hash = "";
            }
        }
        Object answer;
        try {
            answer = Json.parse(response.body());
        } catch (Json.ParseException e) {
            answer = null;
        }
        if (!(answer instanceof Map)) {
            throw new ServerlessException("transport", "the gateway answered no object (" + response.statusCode() + ")");
        }
        return new Answer((Map<String, Object>) answer, hash);
    }

    private static ServerlessException failure(Map<String, Object> m) {
        Map<String, Object> details = Json.object(m, "details");
        String kind = Json.string(m, "kind");
        String message = Json.string(m, "message");
        return new ServerlessException(kind != null ? kind : "internal",
                message != null && !message.isEmpty() ? message : "the gateway refused",
                details == null ? null : Json.string(details, "reason"));
    }

    private static Value valueOf(Map<String, Object> m) throws ServerlessException {
        String value = Json.string(m, "value");
        Map<String, Object> version = Json.object(m, "version");
        if (value == null || version == null) {
            throw new ServerlessException("transport", "the gateway answered no value");
        }
        boolean binary = "base64".equals(m.get("encoding"));
        byte[] bytes;
        try {
            bytes = binary ? Base64.getDecoder().decode(value) : value.getBytes(StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new ServerlessException("transport", "the gateway answered a value that is no base64");
        }
        return new Value(bytes, !binary, version.get("modified") + " " + version.get("revision"));
    }

    /** Opens a session (again) and answers it after the check. */
    public synchronized Session openSession() throws ServerlessException {
        session = null;
        pin.set(null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        Map<String, Object> request = new TreeMap<>();
        request.put("op", "gateway.auth");
        request.put("proof", proof.make(Session.binding(group, nonce)));
        request.put("nonce", Base64.getEncoder().encodeToString(nonce));
        Answer a = post("/v1/session", request, null);
        if ("error".equals(a.body().get("op"))) {
            throw failure(a.body());
        }
        Session checked;
        try {
            checked = Session.check(a.body(), nonce, group, approvers, a.tls(), clock.get());
        } catch (ServerlessException e) {
            // Connections of a gateway that failed the check are not kept.
            http = null;
            throw e;
        }
        session = checked;
        // The session's own connection showed this certificate (its hash is
        // what was checked), so it is kept; new ones must show it too.
        pin.set(a.tls());
        return checked;
    }

    private synchronized Map<String, Object> call(Map<String, Object> request) throws ServerlessException {
        if (session == null || !session.expires().isAfter(clock.get().plusSeconds(30))) {
            openSession();
        }
        Answer a = post("/v1/client", request, session.token());
        Map<String, Object> details = Json.object(a.body(), "details");
        if ("error".equals(a.body().get("op")) && details != null && "session".equals(details.get("reason"))) {
            // The gateway restarted or forgot it: once more with a new one.
            openSession();
            a = post("/v1/client", request, session.token());
        }
        if (!a.tls().equals(pin.get())) {
            throw new ServerlessException("session", "the answer came over a connection with another certificate",
                    "tls");
        }
        return a.body();
    }

    private static void checkRef(String ref) throws ServerlessException {
        if (ref == null || ref.isEmpty() || ref.getBytes(StandardCharsets.UTF_8).length > MAX_REFERENCE_BYTES) {
            throw new ServerlessException("malformed", "a reference is 1 to " + MAX_REFERENCE_BYTES + " bytes");
        }
    }

    private static String key(String ref, String field) {
        return field == null ? ref : ref + "#" + field;
    }

    private long timeoutMs(boolean wait) {
        return wait ? timeout.toMillis() : 0;
    }

    /** {@link #get(String, String, boolean, boolean)} of the reference's own field, kept, without waiting. */
    public Value get(String ref) throws ServerlessException {
        return get(ref, null, false, false);
    }

    /**
     * The value of {@code ref} ({@code field}, null for the reference's own
     * or Password): the one kept when this process read it before, unless
     * {@code refresh}. {@code wait}: wait for an approval or an unlock on the
     * approver side (a cold start wants false: {@code approval_needed} at
     * once).
     */
    public Value get(String ref, String field, boolean refresh, boolean wait) throws ServerlessException {
        checkRef(ref);
        String k = key(ref, field);
        synchronized (this) {
            if (!refresh && values.containsKey(k)) {
                return values.get(k);
            }
        }
        Map<String, Object> request = new TreeMap<>();
        request.put("op", "get");
        request.put("ref", ref);
        if (field != null) {
            request.put("field", field);
        }
        request.put("wait", wait);
        request.put("timeoutMs", timeoutMs(wait));
        Map<String, Object> answer = call(request);
        if (!"value".equals(answer.get("op"))) {
            throw failure(answer);
        }
        Value v = valueOf(answer);
        synchronized (this) {
            values.put(k, v);
        }
        return v;
    }

    /**
     * One answer of {@link #getMany}: a value or, in its place, an error.
     *
     * @param value the value, or null
     * @param error the error, or null
     */
    public record Result(Value value, ServerlessException error) {}

    /**
     * The values of {@code refs} (each {@code {ref, field}}, the field null
     * for the reference's own) in one request: each a value or, in its
     * place, an error. Values are kept as by {@link #get}.
     */
    public List<Result> getMany(List<String[]> refs, boolean refresh, boolean wait) throws ServerlessException {
        Result[] results = new Result[refs.size()];
        List<Integer> missing = new ArrayList<>();
        synchronized (this) {
            for (int i = 0; i < refs.size(); i++) {
                checkRef(refs.get(i)[0]);
                Value kept = refresh ? null : values.get(key(refs.get(i)[0], field(refs.get(i))));
                if (kept != null) {
                    results[i] = new Result(kept, null);
                } else {
                    missing.add(i);
                }
            }
        }
        if (!missing.isEmpty()) {
            List<Object> items = new ArrayList<>();
            for (int i : missing) {
                Map<String, Object> item = new TreeMap<>();
                item.put("ref", refs.get(i)[0]);
                if (field(refs.get(i)) != null) {
                    item.put("field", field(refs.get(i)));
                }
                items.add(item);
            }
            Map<String, Object> request = new TreeMap<>();
            request.put("op", "getMany");
            request.put("refs", items);
            request.put("wait", wait);
            request.put("timeoutMs", timeoutMs(wait));
            Map<String, Object> answer = call(request);
            if (!"values".equals(answer.get("op"))) {
                throw failure(answer);
            }
            List<?> listed = answer.get("results") instanceof List ? (List<?>) answer.get("results") : List.of();
            for (int j = 0; j < missing.size(); j++) {
                int i = missing.get(j);
                Object raw = j < listed.size() ? listed.get(j) : null;
                if (!(raw instanceof Map)) {
                    results[i] = new Result(null, new ServerlessException("internal", "no answer"));
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> r = (Map<String, Object>) raw;
                if ("value".equals(r.get("op"))) {
                    try {
                        Value v = valueOf(r);
                        synchronized (this) {
                            values.put(key(refs.get(i)[0], field(refs.get(i))), v);
                        }
                        results[i] = new Result(v, null);
                    } catch (ServerlessException e) {
                        results[i] = new Result(null, e);
                    }
                } else {
                    results[i] = new Result(null, failure(r));
                }
            }
        }
        return List.of(results);
    }

    private static String field(String[] ref) {
        return ref.length > 1 ? ref[1] : null;
    }

    /** Forgets the values kept. */
    public synchronized void clear() {
        values.clear();
    }

    /** Drops the connections. */
    @Override
    public synchronized void close() {
        http = null;
    }
}
