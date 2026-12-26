// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

import net.kyaw.tom.secrets.serverless.Signatures.ApproverKey;

/**
 * The module's tests, run without a test framework: {@code java -cp
 * build/ci/test-classes:<bcprov jar> net.kyaw.tom.secrets.serverless.AllTests}
 * from the module's folder, after compiling main and test sources together.
 * Exits 1 when a test fails.
 *
 * <p>They check the module against protocol/vectors/serverless.json (written
 * by tool/vectors_dart from the Dart implementation, which
 * tom_secrets_provider's tests check against the Dart code: the composite
 * signature, the member statement, ten gateway sessions, an aws-sts proof
 * byte for byte, a bundle of each KMS against fake KMS servers), the refused
 * bundle headers of workloads.json, and the client against a fake HTTPS
 * gateway with real keys and tom_secrets_provider's demo certificate. Demo
 * keys and values only.
 */
public final class AllTests {
    private static int passed;
    private static final List<String> failed = new ArrayList<>();

    private AllTests() {}

    interface Body {
        void run() throws Exception;
    }

    private static void test(String name, Body body) {
        try {
            body.run();
            passed++;
            System.out.println("ok   " + name);
        } catch (Throwable e) {
            failed.add(name);
            System.out.println("FAIL " + name + ": " + e);
            e.printStackTrace(System.out);
        }
    }

    static void check(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }

    static void equal(Object got, Object want, String what) {
        if (!java.util.Objects.equals(got, want)) {
            throw new AssertionError(what + ": got " + got + ", want " + want);
        }
    }

    interface Throwing {
        void run() throws Exception;
    }

    static ServerlessException refused(Throwing body, String kind, String reason, String what) {
        try {
            body.run();
        } catch (ServerlessException e) {
            equal(e.kind(), kind, what + " kind");
            if (reason != null) {
                equal(e.reason(), reason, what + " reason");
            }
            return e;
        } catch (Exception e) {
            throw new AssertionError(what + ": " + e);
        }
        throw new AssertionError(what + ": not refused");
    }

    private static final Path VECTORS = Path.of("..", "..", "..", "protocol", "vectors");
    private static final Path FIXTURES =
            Path.of("..", "..", "dart", "tom_secrets_provider", "test", "fixtures");

    @SuppressWarnings("unchecked")
    static Map<String, Object> load(String name) throws Exception {
        return (Map<String, Object>) Json.parse(Files.readString(VECTORS.resolve(name)));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) {
        return (List<Object>) o;
    }

    static byte[] b64(Object s) {
        return Base64.getDecoder().decode((String) s);
    }

    public static void main(String[] args) throws Exception {
        Map<String, Object> v = load("serverless.json");
        vectorTests(v);
        bundleTests(v);
        gatewayTests();
        System.out.println(passed + " passed, " + failed.size() + " failed");
        if (!failed.isEmpty()) {
            System.exit(1);
        }
    }

    // --- the shared vectors ------------------------------------------------

    static void vectorTests(Map<String, Object> v) {
        test("the composite signature verifies; the changed ones do not", () -> {
            Map<String, Object> c = map(v.get("composite"));
            byte[] pk = b64(c.get("publicKey"));
            byte[] msg = HexFormat.of().parseHex((String) c.get("messageHex"));
            byte[] ctx = ((String) c.get("context")).getBytes(StandardCharsets.UTF_8);
            check(Signatures.verifyComposite(pk, msg, b64(c.get("signature")), ctx), "verifies");
            for (Object r : list(c.get("refused"))) {
                check(!Signatures.verifyComposite(pk, msg, b64(map(r).get("signature")), ctx), (String) map(r).get("name"));
            }
            check(!Signatures.verifyComposite(pk, Arrays.copyOfRange(msg, 1, msg.length), b64(c.get("signature")), ctx),
                    "another message");
        });
        test("the approver key id, the statement's signed bytes and its signatures", () -> {
            ApproverKey approver = Signatures.parseApproverKeys("[" + Json.write(v.get("approver")) + "]").get(0);
            equal(approver.keyId(), map(v.get("approver")).get("keyId"), "key id");
            Map<String, Object> g = map(v.get("groupMembers"));
            Map<String, Object> statement = map(g.get("statement"));
            List<String> fields = List.of("group", "version", "members", "approvers", "written", "writer");
            equal(HexFormat.of().formatHex(Signatures.signedBytes((String) g.get("label"), fields, statement)),
                    g.get("signedBytesHex"), "signed bytes");
            check(Signatures.signedByApprover((String) g.get("label"), fields, statement, List.of(approver)), "signed");
            ApproverKey stranger = Signatures.parseApproverKeys("[" + Json.write(v.get("stranger")) + "]").get(0);
            check(!Signatures.signedByApprover((String) g.get("label"), fields, statement, List.of(stranger)),
                    "not the stranger's");
            ApproverKey wrapped = Signatures.parseApproverKeys(
                    "[{\"device\":\"mbp\",\"approverKey\":" + Json.write(v.get("approver")) + "}]").get(0);
            equal(wrapped.keyId(), approver.keyId(), "the {device, approverKey} form");
            refused(() -> Signatures.parseApproverKeys("[]"), "malformed", null, "no keys");
        });
        Map<String, Object> g = map(v.get("gateway"));
        byte[] nonce = b64(g.get("nonce"));
        test("the binding", () -> equal(Session.binding((String) g.get("group"), nonce), g.get("binding"), "binding"));
        for (Object raw : list(g.get("sessions"))) {
            Map<String, Object> c = map(raw);
            test("session: " + c.get("name") + " -> " + c.get("outcome"), () -> {
                List<ApproverKey> approvers =
                        Signatures.parseApproverKeys("[" + Json.write(v.get("approver")) + "]");
                Throwing check = () -> Session.check(map(c.get("answer")), nonce, (String) g.get("group"), approvers,
                        (String) g.get("tls"), Instant.parse((String) g.get("now")));
                if ("ok".equals(c.get("outcome"))) {
                    Session s = Session.check(map(c.get("answer")), nonce, (String) g.get("group"), approvers,
                            (String) g.get("tls"), Instant.parse((String) g.get("now")));
                    equal(s.member(), "web-api-gw1", "member");
                } else {
                    refused(check, "session", (String) c.get("outcome"), "refused");
                }
            });
        }
        test("the aws-sts proof is what tom_core's SigV4 signer writes", () -> {
            Map<String, Object> a = map(v.get("awsProof"));
            String proof = Identity.awsIdentityProof(new Identity.AwsCredentials((String) a.get("accessKeyId"),
                    (String) a.get("secretAccessKey"), (String) a.get("sessionToken")), (String) a.get("serverId"),
                    (String) a.get("region"), Instant.parse((String) a.get("now")), (String) a.get("nonce"));
            Map<String, Object> got = map(Json.parse(new String(Base64.getUrlDecoder().decode(proof),
                    StandardCharsets.UTF_8)));
            equal(got.get("headers"), a.get("headers"), "headers");
            equal(got.get("url"), a.get("url"), "url");
            equal(got.get("body"), a.get("body"), "body");
            Identity.AwsCredentials creds = new Identity.AwsCredentials("A", "S", null);
            Instant now = Instant.now();
            check(!Identity.awsIdentityProof(creds, "x", "us-east-1", now)
                    .equals(Identity.awsIdentityProof(creds, "x", "us-east-1", now)), "a fresh nonce each");
        });
    }

    // --- bundles against fake KMS servers ------------------------------------

    static final class FakeKms implements AutoCloseable {
        final HttpServer server;
        final Map<String, Object> vector;
        volatile String allowed = "function-role";
        final List<String> bindings = new ArrayList<>();

        FakeKms(Map<String, Object> vector) throws IOException {
            this.vector = vector;
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        private static void answer(HttpExchange x, int status, Object body) throws IOException {
            byte[] data = Json.write(body).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Content-Type", "application/json");
            x.sendResponseHeaders(status, data.length);
            try (OutputStream out = x.getResponseBody()) {
                out.write(data);
            }
        }

        private void handle(HttpExchange x) throws IOException {
            byte[] raw;
            try (InputStream in = x.getRequestBody()) {
                raw = in.readAllBytes();
            }
            Map<String, Object> body;
            try {
                body = raw.length == 0 ? Map.of() : map(Json.parse(new String(raw, StandardCharsets.UTF_8)));
            } catch (Json.ParseException e) {
                answer(x, 400, Map.of("error", "json"));
                return;
            }
            String auth = x.getRequestHeaders().getFirst("Authorization");
            auth = auth == null ? "" : auth;
            String path = x.getRequestURI().getPath();
            Map<String, Object> fake = map(vector.get("fake"));
            String binding = (String) vector.get("binding");
            if (path.startsWith("/computeMetadata/") || path.equals("/identity")) {
                answer(x, 200, Map.of("access_token", "function-role", "expires_in", 3600L));
                return;
            }
            switch ((String) vector.get("provider")) {
                case "aws" -> {
                    if (!auth.contains("Credential=" + allowed + "/")
                            || !"TrentService.Decrypt".equals(x.getRequestHeaders().getFirst("X-Amz-Target"))) {
                        answer(x, 400, Map.of("__type", "AccessDeniedException"));
                        return;
                    }
                    String ctx = (String) map(body.get("EncryptionContext")).get("tom-data-key");
                    bindings.add(ctx);
                    if (!binding.equals(ctx)) {
                        answer(x, 400, Map.of("__type", "InvalidCiphertextException"));
                        return;
                    }
                    answer(x, 200, Map.of("Plaintext", fake.get("dataKey")));
                }
                case "gcp" -> {
                    if (!auth.equals("Bearer " + allowed) || !path.endsWith(":decrypt")) {
                        answer(x, 403, Map.of("error", "denied"));
                        return;
                    }
                    String aad = new String(b64(body.get("additionalAuthenticatedData")), StandardCharsets.UTF_8);
                    bindings.add(aad);
                    if (!binding.equals(aad)) {
                        answer(x, 400, Map.of("error", "aad"));
                        return;
                    }
                    answer(x, 200, Map.of("plaintext", fake.get("dataKey")));
                }
                default -> {
                    String query = x.getRequestURI().getQuery();
                    if (!auth.equals("Bearer " + allowed)
                            || !path.equals("/keys/tsm-bundle/" + fake.get("version") + "/unwrapkey")
                            || !fake.get("vaultValue").equals(body.get("value"))
                            || !"api-version=7.4".equals(query)) {
                        answer(x, 403, Map.of("error", "denied"));
                        return;
                    }
                    bindings.add(binding);
                    answer(x, 200, Map.of("kid", "k", "value", fake.get("frame")));
                }
            }
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    static void bundleTests(Map<String, Object> v) {
        for (Object raw : list(v.get("bundles"))) {
            Map<String, Object> vector = map(raw);
            test("bundle " + vector.get("provider") + ": one unwrap; missing, changed, expired, another identity", () -> {
                try (FakeKms kms = new FakeKms(vector)) {
                    Map<String, String> env = new TreeMap<>();
                    env.put("AWS_ACCESS_KEY_ID", "function-role");
                    env.put("AWS_SECRET_ACCESS_KEY", "demo-secret");
                    env.put("AWS_SESSION_TOKEN", "demo-session");
                    env.put("GCE_METADATA_HOST", kms.url().substring("http://".length()));
                    env.put("IDENTITY_ENDPOINT", kms.url() + "/identity");
                    env.put("IDENTITY_HEADER", "demo-header");
                    KmsUnwrapper unwrapper = new KmsUnwrapper().environment(Identity.environmentOf(env))
                            .awsEndpoint(kms.url() + "/").gcpEndpoint(kms.url() + "/").azureEndpoint(kms.url());
                    Instant now = Instant.parse((String) vector.get("now"));
                    byte[] data = b64(vector.get("bundle"));
                    TomSecretsBundle bundle = TomSecretsBundle.open(data, unwrapper, now, false);
                    equal(kms.bindings, List.of(vector.get("binding")), "one unwrap, bound");
                    equal(bundle.subject(), vector.get("subject"), "subject");
                    List<Object> refs = new ArrayList<>();
                    for (Object w : list(vector.get("values"))) {
                        Map<String, Object> want = map(w);
                        refs.add(want.get("ref"));
                        Value got = bundle.value((String) want.get("ref"));
                        equal(got.version(), want.get("version"), "version");
                        if ("base64".equals(want.get("encoding"))) {
                            check(!got.isText(), "binary");
                            equal(Base64.getEncoder().encodeToString(got.bytes()), want.get("value"), "bytes");
                        } else {
                            equal(got.text(), want.get("value"), "text");
                            check(!got.toString().contains(got.text()), "toString hides it");
                        }
                    }
                    equal(new ArrayList<Object>(bundle.refs()), refs, "refs in order");
                    refused(() -> bundle.value("team/Other"), "missing", null, "missing");
                    refused(() -> TomSecretsBundle.open(b64(vector.get("changed")), unwrapper, now, false), "sealed",
                            null, "changed");
                    refused(() -> TomSecretsBundle.open(data, unwrapper,
                            Instant.parse((String) vector.get("afterExpiry")), false), "expired", null, "expired");
                    kms.allowed = "another-role";
                    refused(() -> TomSecretsBundle.open(data, unwrapper, now, false), "kms", null, "another identity");
                }
            });
        }
        test("the header of workloads.json is read; its refused headers are refused", () -> {
            Map<String, Object> w = load("workloads.json");
            Map<String, Object> bundle = map(w.get("bundle"));
            byte[] header = HexFormat.of().parseHex((String) bundle.get("headerHex"));
            TomSecretsBundle.Header h = TomSecretsBundle.readHeader(Arrays.copyOf(header, header.length + 32));
            Map<String, Object> parsed = map(map(bundle.get("parsed")).get("header"));
            equal(h.dataKeyId(), "tsm-bundle:" + parsed.get("id"), "data key id");
            equal(h.provider(), map(parsed.get("kms")).get("provider"), "provider");
            for (Object r : list(w.get("refusedHeaders"))) {
                byte[] bytes = HexFormat.of().parseHex((String) map(r).get("hex"));
                if (!new String(bytes, StandardCharsets.ISO_8859_1).contains("tsm-bundle")) {
                    continue; // sealed state (6.31), another format
                }
                refused(() -> TomSecretsBundle.readHeader(bytes), "format", null, (String) map(r).get("why"));
            }
        });
    }

    // --- the client against a fake gateway -----------------------------------

    static byte[] lps(String s) {
        return Signatures.lps(s);
    }

    /** An approver key: Ed25519 and ML-DSA-65. */
    static final class Approver {
        final KeyPair ed;
        final MLDSAPrivateKeyParameters ml;
        final ApproverKey key;

        Approver() throws Exception {
            ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            MLDSAKeyPairGenerator g = new MLDSAKeyPairGenerator();
            g.init(new MLDSAKeyGenerationParameters(new SecureRandom(), MLDSAParameters.ml_dsa_65));
            AsymmetricCipherKeyPair p = g.generateKeyPair();
            ml = (MLDSAPrivateKeyParameters) p.getPrivate();
            key = new ApproverKey(rawEd25519(ed), ((MLDSAPublicKeyParameters) p.getPublic()).getEncoded());
        }

        String json() {
            return "{\"ed25519\":\"" + Base64.getEncoder().encodeToString(key.ed25519()) + "\",\"mlDsa65\":\""
                    + Base64.getEncoder().encodeToString(key.mlDsa65()) + "\"}";
        }

        Map<String, Object> signStatement(Map<String, Object> statement) throws Exception {
            String label = "tsm-groupmembers-v1";
            byte[] msg = Signatures.signedBytes(label,
                    List.of("group", "version", "members", "approvers", "written", "writer"), statement);
            Map<String, Object> out = new TreeMap<>(statement);
            out.put("signatures", List.of(
                    Map.of("alg", "ed25519", "keyId", key.keyId(), "sig",
                            Base64.getEncoder().encodeToString(ed25519Sign(ed.getPrivate(), msg))),
                    Map.of("alg", "ml-dsa-65", "keyId", key.keyId(), "sig",
                            Base64.getEncoder().encodeToString(mlDsaSign(ml, msg,
                                    label.getBytes(StandardCharsets.UTF_8))))));
            return out;
        }
    }

    static byte[] rawEd25519(KeyPair pair) {
        byte[] spki = pair.getPublic().getEncoded();
        return Arrays.copyOfRange(spki, spki.length - 32, spki.length);
    }

    static byte[] ed25519Sign(PrivateKey key, byte[] message) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(message);
        return s.sign();
    }

    static byte[] mlDsaSign(MLDSAPrivateKeyParameters key, byte[] message, byte[] context) throws Exception {
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, new ParametersWithContext(key, context));
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    /** A composite ML-DSA-65 + Ed25519 identity key. */
    static final class Identity2 {
        final Approver halves = new Approver();

        Identity2() throws Exception {}

        byte[] publicKey() {
            return Signatures.concat(halves.key.mlDsa65(), halves.key.ed25519());
        }

        byte[] sign(byte[] message, byte[] context) throws Exception {
            byte[] label = "COMPSIG-MLDSA65-Ed25519-SHA512".getBytes(StandardCharsets.US_ASCII);
            byte[] m = Signatures.concat("CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII),
                    label, new byte[] {(byte) context.length}, context,
                    MessageDigest.getInstance("SHA-512").digest(message));
            return Signatures.concat(mlDsaSign(halves.ml, m, label), ed25519Sign(halves.ed.getPrivate(), m));
        }
    }

    static final class FakeGateway implements AutoCloseable {
        volatile HttpsServer server;
        final SSLContext context;
        final int port;
        final Identity2 identity = new Identity2();
        final Approver approver = new Approver();
        final String certHash;
        volatile String memberState = "active";
        volatile boolean signOtherTls;
        final Set<String> tokens = java.util.concurrent.ConcurrentHashMap.newKeySet();
        final AtomicInteger sessions = new AtomicInteger();
        final AtomicInteger clientCalls = new AtomicInteger();
        final List<Map<String, Object>> proofs = new java.util.concurrent.CopyOnWriteArrayList<>();
        final Map<String, String[]> values = new TreeMap<>(Map.of(
                "team/Api/Token", new String[] {"demo-api-token", "2026-12-24T10:00:00Z", "r1"},
                "team/Db/Main#UserName", new String[] {"demo-user", "2026-12-20T08:00:00Z", "r2"}));

        FakeGateway() throws Exception {
            String certPem = Files.readString(FIXTURES.resolve("gateway_demo_cert.pem"));
            String keyPem = Files.readString(FIXTURES.resolve("gateway_demo_key.pem"));
            Certificate cert = CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certPem.getBytes(StandardCharsets.US_ASCII)));
            certHash = GatewayClient.certificateHash(cert);
            byte[] der = Base64.getMimeDecoder().decode(keyPem.replaceAll("-----[A-Z ]+-----", ""));
            PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry("gateway", key, new char[0], new Certificate[] {cert});
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(store, new char[0]);
            context = SSLContext.getInstance("TLS");
            context.init(kmf.getKeyManagers(), null, null);
            server = listen(0);
            port = server.getAddress().getPort();
        }

        private HttpsServer listen(int on) throws IOException {
            HttpsServer s = HttpsServer.create(new InetSocketAddress("127.0.0.1", on), 0);
            s.setHttpsConfigurator(new HttpsConfigurator(context));
            s.createContext("/", this::handle);
            s.start();
            return s;
        }

        /** Stops it now and starts it again on its port after {@code downMs}, its sessions forgotten. */
        Thread restart(long downMs) {
            server.stop(0);
            tokens.clear();
            Thread t = new Thread(() -> {
                try {
                    Thread.sleep(downMs);
                    server = listen(port);
                } catch (InterruptedException | IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            t.start();
            return t;
        }

        String url() {
            return "https://127.0.0.1:" + port;
        }

        private void handle(HttpExchange x) throws IOException {
            Map<String, Object> body;
            try (InputStream in = x.getRequestBody()) {
                body = map(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
            } catch (Json.ParseException e) {
                throw new IOException(e);
            }
            int status = 200;
            Object answer;
            try {
                if (x.getRequestURI().getPath().equals("/v1/session")) {
                    answer = session(body);
                } else {
                    clientCalls.incrementAndGet();
                    String auth = x.getRequestHeaders().getFirst("Authorization");
                    if (auth == null || !tokens.contains(auth.replaceFirst("^Tsm ", ""))) {
                        status = 401;
                        answer = Map.of("op", "error", "kind", "denied", "message", "no session", "details",
                                Map.of("reason", "session"));
                    } else if ("get".equals(body.get("op"))) {
                        answer = value(body);
                    } else {
                        List<Object> results = new ArrayList<>();
                        for (Object r : list(body.get("refs"))) {
                            results.add(value(map(r)));
                        }
                        answer = Map.of("op", "values", "id", 1L, "results", results);
                    }
                }
            } catch (Exception e) {
                throw new IOException(e);
            }
            byte[] data = Json.write(answer).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Content-Type", "application/json");
            x.sendResponseHeaders(status, data.length);
            try (OutputStream out = x.getResponseBody()) {
                out.write(data);
            }
        }

        private Map<String, Object> session(Map<String, Object> body) throws Exception {
            sessions.incrementAndGet();
            proofs.add(map(body.get("proof")));
            byte[] nonce = b64(body.get("nonce"));
            byte[] t = new byte[24];
            new SecureRandom().nextBytes(t);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(t);
            tokens.add(token);
            String subject = "aws:111122223333:fn-web-api";
            String signedTls = signOtherTls ? "0".repeat(64) : certHash;
            Map<String, Object> member = new TreeMap<>();
            member.put("device", "gw-1");
            member.put("identity", Signatures.sha256Hex(identity.publicKey()));
            member.put("state", memberState);
            Map<String, Object> statement = new TreeMap<>();
            statement.put("group", "web-api");
            statement.put("version", 2L);
            statement.put("members", List.of(member));
            statement.put("approvers", List.of(approver.key.keyId()));
            statement.put("written", "2026-12-24T10:00:00Z");
            statement.put("writer", "mbp");
            Map<String, Object> out = new TreeMap<>();
            out.put("op", "gateway.session");
            out.put("token", token);
            out.put("expires", Instant.now().plusSeconds(900).truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
                    .toString());
            out.put("subject", subject);
            out.put("identity", Base64.getEncoder().encodeToString(identity.publicKey()));
            out.put("group", approver.signStatement(statement));
            out.put("tls", signedTls);
            out.put("signature", Base64.getEncoder().encodeToString(identity.sign(
                    Signatures.concat(nonce, lps(subject), lps(token), lps(signedTls)),
                    "tsm-gateway-v1".getBytes(StandardCharsets.UTF_8))));
            return out;
        }

        private Map<String, Object> value(Map<String, Object> r) {
            String k = r.get("field") != null ? r.get("ref") + "#" + r.get("field") : (String) r.get("ref");
            String[] v = values.get(k);
            if (v == null) {
                return Map.of("op", "error", "kind", "denied", "message", "no grant", "details",
                        Map.of("reason", "approval_needed"));
            }
            return Map.of("op", "value", "id", 1L, "value", v[0], "encoding", "utf8", "version",
                    Map.of("modified", v[1], "revision", v[2]));
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    static GatewayClient client(FakeGateway g, Approver trusted) throws Exception {
        return new GatewayClient(g.url(), "web-api",
                Signatures.parseApproverKeys("[" + (trusted != null ? trusted : g.approver).json() + "]"),
                binding -> new TreeMap<>(Map.of("kind", "kubernetes", "jwt", "demo." + binding)));
    }

    static void gatewayTests() {
        test("gateway: a session with the function's proof; a value kept with its version, read again on refresh",
                () -> {
                    try (FakeGateway g = new FakeGateway(); GatewayClient c = client(g, null)) {
                        Value v = c.get("team/Api/Token");
                        equal(v.text(), "demo-api-token", "text");
                        equal(v.version(), "2026-12-24T10:00:00Z r1", "version");
                        check(!v.toString().contains("demo-api-token") && !String.valueOf(v).contains("demo-api"),
                                "toString hides it");
                        equal(c.subject(), "aws:111122223333:fn-web-api", "subject");
                        equal(((String) g.proofs.get(0).get("jwt")).length(), "demo.".length() + 64, "binding");
                        c.get("team/Api/Token");
                        equal(g.clientCalls.get(), 1, "kept");
                        c.get("team/Api/Token", null, true, false);
                        equal(g.clientCalls.get(), 2, "refreshed");
                        equal(g.sessions.get(), 1, "one session");
                    }
                });
        test("gateway: getMany answers values and errors in place; a single refused value throws", () -> {
            try (FakeGateway g = new FakeGateway(); GatewayClient c = client(g, null)) {
                List<GatewayClient.Result> r = c.getMany(
                        List.of(new String[] {"team/Db/Main", "UserName"}, new String[] {"team/Other"}), false, false);
                equal(r.get(0).value().text(), "demo-user", "value");
                equal(r.get(1).error().kind(), "denied", "kind");
                equal(r.get(1).error().reason(), "approval_needed", "reason");
                refused(() -> c.get("team/Other"), "denied", "approval_needed", "get");
            }
        });
        for (String why : List.of("group", "tls", "member")) {
            test("gateway: refused by the client (" + why + "), no request after", () -> {
                try (FakeGateway g = new FakeGateway();
                        GatewayClient c = client(g, "group".equals(why) ? new Approver() : null)) {
                    g.signOtherTls = "tls".equals(why);
                    g.memberState = "member".equals(why) ? "removed" : "active";
                    refused(() -> c.get("team/Api/Token"), "session", why, why);
                    equal(g.clientCalls.get(), 0, "no request");
                }
            });
        }
        test("gateway: a session the gateway forgot is opened again", () -> {
            try (FakeGateway g = new FakeGateway(); GatewayClient c = client(g, null)) {
                c.get("team/Api/Token");
                g.tokens.clear();
                equal(c.get("team/Api/Token", null, true, false).text(), "demo-api-token", "text");
                equal(g.sessions.get(), 2, "two sessions");
            }
        });
        test("gateway: a restarting gateway is tried again; the values kept and a new session", () -> {
            try (FakeGateway g = new FakeGateway(); GatewayClient c = client(g, null)) {
                equal(c.get("team/Api/Token").text(), "demo-api-token", "before");
                Thread up = g.restart(600);
                equal(c.get("team/Db/Main", "UserName", false, false).text(), "demo-user", "after");
                up.join();
                equal(c.get("team/Api/Token").text(), "demo-api-token", "kept");
                equal(g.clientCalls.get(), 3, "the forgotten session's call, then the new one's");
                equal(g.sessions.get(), 2, "two sessions");
            }
        });
        test("gateway: no retry window, a refused connection fails at once", () -> {
            try (FakeGateway g = new FakeGateway(); GatewayClient c = new GatewayClient(g.url(), "web-api",
                    Signatures.parseApproverKeys("[" + g.approver.json() + "]"),
                    binding -> new TreeMap<>(Map.of("kind", "kubernetes", "jwt", "demo." + binding)),
                    Duration.ofSeconds(30), Duration.ZERO, Instant::now)) {
                c.get("team/Api/Token");
                Thread up = g.restart(1500);
                long start = System.nanoTime();
                refused(() -> c.get("team/Db/Main", "UserName", false, false), "transport", null, "refused");
                check((System.nanoTime() - start) / 1_000_000 < 1000, "at once");
                up.join();
            }
        });
        test("gateway: from the environment, the approvers as keys or as the bundle's entries", () -> {
            Approver a = new Approver();
            for (String keys : List.of("[" + a.json() + "]", "[{\"device\":\"mbp\",\"approverKey\":" + a.json() + "}]")) {
                GatewayClient c = GatewayClient.fromEnvironment(Identity.environmentOf(Map.of(
                        "TSM_GATEWAY", "https://gateway.internal:8443", "TSM_GATEWAY_GROUP", "web-api",
                        "TSM_GROUP_APPROVERS", keys, "TSM_GATEWAY_PROOF", "kubernetes")));
                equal(c.group(), "web-api", "group");
                equal(c.approvers().get(0).keyId(), a.key.keyId(), "key");
            }
            refused(() -> GatewayClient.fromEnvironment(Identity.environmentOf(Map.of("TSM_GATEWAY",
                    "http://gateway.internal", "TSM_GATEWAY_GROUP", "g", "TSM_GROUP_APPROVERS", "[]"))),
                    "malformed", null, "http and no keys");
        });
    }

}
