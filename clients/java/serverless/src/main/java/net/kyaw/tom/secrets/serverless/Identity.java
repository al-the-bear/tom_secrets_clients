// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The function's cloud identity: its AWS credentials and SigV4, the
 * platform proofs a gateway takes (protocol.md 6.27), and the Google and
 * Azure tokens a KMS call carries. Everything over {@code java.net.http}.
 */
public final class Identity {
    private Identity() {}

    /** The process's environment (an empty variable counts as unset). */
    public static final Function<String, String> PROCESS_ENVIRONMENT = name -> {
        String v = System.getenv(name);
        return v == null || v.isEmpty() ? null : v;
    };

    /** An environment from a map. */
    public static Function<String, String> environmentOf(Map<String, String> values) {
        return name -> {
            String v = values.get(name);
            return v == null || v.isEmpty() ? null : v;
        };
    }

    /**
     * Makes the function's platform proof for a session whose binding is
     * the argument: {@code {kind, request}} for {@code aws-sts}, {@code
     * {kind, jwt}} for the others.
     */
    @FunctionalInterface
    public interface Proof {
        /** The proof for {@code binding}. */
        Map<String, Object> make(String binding) throws ServerlessException;
    }

    /** An HTTP answer that is not 2xx. */
    static final class HttpStatusException extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;

        HttpStatusException(int status, String body, String url) {
            super(url + " answered " + status + ": " + (body.length() > 300 ? body.substring(0, 300) : body));
            this.status = status;
        }
    }

    // HTTP/1.1: over plain HTTP (the metadata servers, an emulator, a private
    // endpoint) the JDK's default asks to upgrade every request to h2c, and a
    // server that honours the upgrade reads no body of a POST.
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    /**
     * Sends a request and answers the body of a 2xx answer; throws {@link
     * HttpStatusException} for another status and a {@link
     * ServerlessException} ({@code transport}) when nothing answers.
     */
    static String send(String method, String url, Map<String, String> headers, byte[] body)
            throws ServerlessException, HttpStatusException {
        String shown = url.contains("?") ? url.substring(0, url.indexOf('?')) : url;
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(b::header);
        HttpResponse<String> response;
        try {
            response = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new ServerlessException("transport", method + " " + shown + ": " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServerlessException("transport", method + " " + shown + ": interrupted");
        }
        if (response.statusCode() / 100 != 2) {
            throw new HttpStatusException(response.statusCode(), response.body(), shown);
        }
        return response.body();
    }

    static String get(String url, Map<String, String> headers) throws ServerlessException {
        try {
            return send("GET", url, headers, null);
        } catch (HttpStatusException e) {
            throw new ServerlessException("transport", e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> jsonObject(String text, String who) throws ServerlessException {
        try {
            Object v = Json.parse(text);
            if (v instanceof Map) {
                return (Map<String, Object>) v;
            }
        } catch (Json.ParseException e) {
            // Falls through to the refusal.
        }
        throw new ServerlessException("transport", who + " answered no JSON object");
    }

    static String query(Map<String, String> parameters) {
        List<String> parts = new ArrayList<>();
        parameters.forEach((k, v) -> parts.add(URLEncoder.encode(k, StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(v, StandardCharsets.UTF_8)));
        return String.join("&", parts);
    }

    // --- AWS -------------------------------------------------------------

    /**
     * AWS access keys, with a session token for temporary ones.
     *
     * @param accessKeyId the access key id
     * @param secretAccessKey the secret access key
     * @param sessionToken the session token, or null
     */
    public record AwsCredentials(String accessKeyId, String secretAccessKey, String sessionToken) {
        /** Never the secret. */
        @Override
        public String toString() {
            return "AwsCredentials(" + accessKeyId + ")";
        }
    }

    /**
     * The function's AWS credentials, found as the AWS SDKs find them:
     * {@code AWS_ACCESS_KEY_ID} / {@code AWS_SECRET_ACCESS_KEY} / {@code
     * AWS_SESSION_TOKEN} (how Lambda gives a function its role); a web
     * identity ({@code AWS_ROLE_ARN} with {@code AWS_WEB_IDENTITY_TOKEN_FILE}:
     * EKS IRSA) exchanged at STS; the container credentials endpoint ({@code
     * AWS_CONTAINER_CREDENTIALS_FULL_URI} or {@code _RELATIVE_URI}, with
     * {@code AWS_CONTAINER_AUTHORIZATION_TOKEN} or its {@code _FILE}); the
     * instance metadata service (IMDSv2).
     */
    public static AwsCredentials awsCredentials(Function<String, String> env) throws ServerlessException {
        String key = env.apply("AWS_ACCESS_KEY_ID");
        String secret = env.apply("AWS_SECRET_ACCESS_KEY");
        if (key != null && secret != null) {
            return new AwsCredentials(key, secret, env.apply("AWS_SESSION_TOKEN"));
        }
        String role = env.apply("AWS_ROLE_ARN");
        String tokenFile = env.apply("AWS_WEB_IDENTITY_TOKEN_FILE");
        if (role != null && tokenFile != null) {
            return awsWebIdentity(env, role, tokenFile);
        }
        String full = env.apply("AWS_CONTAINER_CREDENTIALS_FULL_URI");
        String relative = env.apply("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
        if (full != null || relative != null) {
            String token = env.apply("AWS_CONTAINER_AUTHORIZATION_TOKEN");
            String authFile = env.apply("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE");
            if (authFile != null) {
                token = readTrimmed(authFile);
            }
            return credentialsJson(full != null ? full : "http://169.254.170.2" + relative,
                    token == null ? Map.of() : Map.of("Authorization", token));
        }
        return awsImds();
    }

    private static String readTrimmed(String file) throws ServerlessException {
        try {
            return Files.readString(Path.of(file)).trim();
        } catch (IOException e) {
            throw new ServerlessException("transport", "the file " + file + ": " + e.getMessage());
        }
    }

    private static AwsCredentials credentialsJson(String url, Map<String, String> headers) throws ServerlessException {
        Map<String, Object> m = jsonObject(get(url, headers), "the credentials endpoint");
        String key = Json.string(m, "AccessKeyId");
        String secret = Json.string(m, "SecretAccessKey");
        if (key == null || secret == null) {
            throw new ServerlessException("transport", "the credentials endpoint answered no credentials");
        }
        return new AwsCredentials(key, secret, Json.string(m, "Token"));
    }

    private static AwsCredentials awsImds() throws ServerlessException {
        String base = "http://169.254.169.254/latest/";
        String token;
        try {
            token = send("PUT", base + "api/token", Map.of("X-aws-ec2-metadata-token-ttl-seconds", "300"), null);
        } catch (ServerlessException | HttpStatusException e) {
            throw new ServerlessException("transport",
                    "no AWS credentials in the environment, and the instance metadata service: " + e.getMessage());
        }
        Map<String, String> headers = Map.of("X-aws-ec2-metadata-token", token);
        String role = get(base + "meta-data/iam/security-credentials/", headers).split("\n")[0].trim();
        return credentialsJson(base + "meta-data/iam/security-credentials/" + role, headers);
    }

    private static AwsCredentials awsWebIdentity(Function<String, String> env, String role, String tokenFile)
            throws ServerlessException {
        String region = env.apply("AWS_REGION");
        String endpoint = region != null ? "https://sts." + region + ".amazonaws.com/" : "https://sts.amazonaws.com/";
        Map<String, String> q = new LinkedHashMap<>();
        q.put("Action", "AssumeRoleWithWebIdentity");
        q.put("Version", "2011-06-15");
        q.put("RoleArn", role);
        String session = env.apply("AWS_ROLE_SESSION_NAME");
        q.put("RoleSessionName", session != null ? session : "tsm-serverless");
        q.put("WebIdentityToken", readTrimmed(tokenFile));
        String xml = get(endpoint + "?" + query(q), Map.of());
        String key = tag(xml, "AccessKeyId");
        String secret = tag(xml, "SecretAccessKey");
        if (key == null || secret == null) {
            throw new ServerlessException("transport", "STS answered no credentials for the web identity");
        }
        return new AwsCredentials(key, secret, tag(xml, "SessionToken"));
    }

    private static String tag(String xml, String name) {
        Matcher m = Pattern.compile("<" + name + ">([^<]*)</" + name + ">").matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static byte[] hmac(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HMAC-SHA256 is part of every JDK", e);
        }
    }

    private static String rfc3986(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20").replace("*", "%2A")
                .replace("%7E", "~");
    }

    private static String canonicalQuery(URI uri) {
        String raw = uri.getRawQuery();
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        List<String[]> pairs = new ArrayList<>();
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String k = java.net.URLDecoder.decode(eq < 0 ? part : part.substring(0, eq), StandardCharsets.UTF_8);
            String v = eq < 0 ? "" : java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
            pairs.add(new String[] {rfc3986(k), rfc3986(v)});
        }
        pairs.sort((a, b) -> a[0].equals(b[0]) ? a[1].compareTo(b[1]) : a[0].compareTo(b[0]));
        List<String> out = new ArrayList<>();
        for (String[] p : pairs) {
            out.add(p[0] + "=" + p[1]);
        }
        return String.join("&", out);
    }

    /**
     * Signs a request as AWS Signature Version 4 does and answers every
     * header to send, {@code authorization} and {@code host} included. The
     * signed headers are the given ones (lower-cased), host, x-amz-date,
     * x-amz-content-sha256 and, with a session token, x-amz-security-token:
     * what tom_core's TomAwsV4Signer signs, so a proof made here is the one
     * its verifier reads.
     */
    public static Map<String, String> sigV4(AwsCredentials credentials, String region, String service,
            String method, String url, Map<String, String> headers, byte[] payload, Instant now) {
        URI uri = URI.create(url);
        String amzDate = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(now);
        String date = amzDate.substring(0, 8);
        Map<String, String> all = new TreeMap<>();
        headers.forEach((k, v) -> all.put(k.toLowerCase(java.util.Locale.ROOT), v));
        all.put("host", uri.getPort() < 0 ? uri.getHost() : uri.getHost() + ":" + uri.getPort());
        all.put("x-amz-date", amzDate);
        all.put("x-amz-content-sha256", HexFormat.of().formatHex(Signatures.digest("SHA-256", payload)));
        if (credentials.sessionToken() != null) {
            all.put("x-amz-security-token", credentials.sessionToken());
        }
        StringBuilder canonicalHeaders = new StringBuilder();
        all.forEach((k, v) -> canonicalHeaders.append(k).append(':').append(v.trim().replaceAll(" +", " "))
                .append('\n'));
        String signed = String.join(";", all.keySet());
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        String canonicalRequest = String.join("\n", method, path, canonicalQuery(uri), canonicalHeaders.toString(),
                signed, all.get("x-amz-content-sha256"));
        String scope = date + "/" + region + "/" + service + "/aws4_request";
        String toSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + Signatures.sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] key = hmac(("AWS4" + credentials.secretAccessKey()).getBytes(StandardCharsets.UTF_8), date);
        key = hmac(key, region);
        key = hmac(key, service);
        key = hmac(key, "aws4_request");
        Map<String, String> out = new TreeMap<>(all);
        out.put("authorization", "AWS4-HMAC-SHA256 Credential=" + credentials.accessKeyId() + "/" + scope
                + ", SignedHeaders=" + signed + ", Signature=" + HexFormat.of().formatHex(hmac(key, toSign)));
        return out;
    }

    private static final String STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15";
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * The {@code aws-sts} proof: STS GetCallerIdentity signed with SigV4 by
     * {@code credentials}, with the header x-tom-server-id naming {@code
     * serverId} and a fresh x-tom-nonce, as base64url (no padding) of {@code
     * {method, url, headers, body}}: what the gateway sends to STS to learn
     * the caller's role (tom_core's TomAwsIdentityProof).
     */
    public static String awsIdentityProof(AwsCredentials credentials, String serverId, String region, Instant now) {
        byte[] nonce = new byte[16];
        RANDOM.nextBytes(nonce);
        return awsIdentityProof(credentials, serverId, region, now,
                Base64.getUrlEncoder().withoutPadding().encodeToString(nonce));
    }

    static String awsIdentityProof(AwsCredentials credentials, String serverId, String region, Instant now,
            String nonce) {
        String endpoint = "us-east-1".equals(region) ? "https://sts.amazonaws.com/"
                : "https://sts." + region + ".amazonaws.com/";
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("content-type", "application/x-www-form-urlencoded; charset=utf-8");
        headers.put("x-tom-server-id", serverId);
        headers.put("x-tom-nonce", nonce);
        Map<String, String> signed = sigV4(credentials, region, "sts", "POST", endpoint, headers,
                STS_BODY.getBytes(StandardCharsets.UTF_8), now);
        Map<String, Object> request = new TreeMap<>();
        request.put("method", "POST");
        request.put("url", endpoint);
        request.put("headers", new TreeMap<String, Object>(signed));
        request.put("body", STS_BODY);
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Json.write(request).getBytes(StandardCharsets.UTF_8));
    }

    // --- proofs and tokens -------------------------------------------------

    private static final String DEFAULT_TOKEN_PATH = "/var/run/secrets/tokens/tsm";

    /**
     * The proof of {@code kind} (null: {@code TSM_GATEWAY_PROOF}, else {@code
     * aws-sts} where AWS credentials, a Lambda function or a role ARN are,
     * {@code kubernetes} where the projected token is, else {@code gcp}):
     * {@code aws-sts} signs GetCallerIdentity for {@code
     * TSM_GATEWAY_AWS_REGION} (default {@code us-east-1}); {@code gcp} is the
     * metadata server's identity token for the audience {@code
     * tsm-enroll:<binding>}; {@code azure} the managed identity's token for
     * {@code api://tsm-enroll}; {@code kubernetes} the projected token at
     * {@code TSM_GATEWAY_TOKEN_PATH}.
     */
    public static Proof proofFromEnvironment(String kind, Function<String, String> env) {
        String tokenPath = env.apply("TSM_GATEWAY_TOKEN_PATH") != null ? env.apply("TSM_GATEWAY_TOKEN_PATH")
                : DEFAULT_TOKEN_PATH;
        String chosen = kind != null ? kind : env.apply("TSM_GATEWAY_PROOF");
        if (chosen == null) {
            if (env.apply("AWS_ACCESS_KEY_ID") != null || env.apply("AWS_LAMBDA_FUNCTION_NAME") != null
                    || env.apply("AWS_ROLE_ARN") != null) {
                chosen = "aws-sts";
            } else if (Files.exists(Path.of(tokenPath))) {
                chosen = "kubernetes";
            } else {
                chosen = "gcp";
            }
        }
        String finalKind = chosen;
        return binding -> {
            Map<String, Object> proof = new TreeMap<>();
            proof.put("kind", finalKind);
            switch (finalKind) {
                case "aws-sts" -> {
                    String region = env.apply("TSM_GATEWAY_AWS_REGION");
                    proof.put("request", awsIdentityProof(awsCredentials(env), binding,
                            region != null ? region : "us-east-1", Instant.now()));
                }
                case "gcp" -> {
                    String host = env.apply("GCE_METADATA_HOST") != null ? env.apply("GCE_METADATA_HOST")
                            : "metadata.google.internal";
                    Map<String, String> q = new LinkedHashMap<>();
                    q.put("audience", "tsm-enroll:" + binding);
                    q.put("format", "full");
                    proof.put("jwt", get("http://" + host
                            + "/computeMetadata/v1/instance/service-accounts/default/identity?" + query(q),
                            Map.of("Metadata-Flavor", "Google")).trim());
                }
                case "azure" -> proof.put("jwt", azureManagedIdentityToken(env, "api://tsm-enroll"));
                case "kubernetes" -> proof.put("jwt", readTrimmed(tokenPath));
                default -> throw new ServerlessException("malformed",
                        "TSM_GATEWAY_PROOF is aws-sts, gcp, azure or kubernetes, not " + finalKind);
            }
            return proof;
        };
    }

    private static String accessToken(String text, String who) throws ServerlessException {
        String token = Json.string(jsonObject(text, who), "access_token");
        if (token == null || token.isEmpty()) {
            throw new ServerlessException("transport", who + " answered no token");
        }
        return token;
    }

    /**
     * A token for {@code resource} from the managed identity: App Service,
     * Functions and Container Apps through {@code IDENTITY_ENDPOINT} / {@code
     * IDENTITY_HEADER}, a VM through the instance metadata endpoint; {@code
     * AZURE_CLIENT_ID} picks a user-assigned identity.
     */
    static String azureManagedIdentityToken(Function<String, String> env, String resource)
            throws ServerlessException {
        String endpoint = env.apply("IDENTITY_ENDPOINT");
        String header = env.apply("IDENTITY_HEADER");
        boolean appService = endpoint != null && header != null;
        Map<String, String> q = new LinkedHashMap<>();
        q.put("resource", resource);
        q.put("api-version", appService ? "2019-08-01" : "2018-02-01");
        if (env.apply("AZURE_CLIENT_ID") != null) {
            q.put("client_id", env.apply("AZURE_CLIENT_ID"));
        }
        String base = appService ? endpoint : "http://169.254.169.254/metadata/identity/oauth2/token";
        return accessToken(get(base + "?" + query(q),
                appService ? Map.of("X-IDENTITY-HEADER", header) : Map.of("Metadata", "true")),
                "the managed identity");
    }

    /**
     * A token for {@code resource}: workload identity ({@code
     * AZURE_FEDERATED_TOKEN_FILE} with {@code AZURE_CLIENT_ID} and {@code
     * AZURE_TENANT_ID}, exchanged at {@code AZURE_AUTHORITY_HOST}, default
     * login.microsoftonline.com) where it is set up, else the managed
     * identity.
     */
    static String azureToken(Function<String, String> env, String resource) throws ServerlessException {
        String file = env.apply("AZURE_FEDERATED_TOKEN_FILE");
        String clientId = env.apply("AZURE_CLIENT_ID");
        String tenant = env.apply("AZURE_TENANT_ID");
        if (file == null || clientId == null || tenant == null) {
            return azureManagedIdentityToken(env, resource);
        }
        String authority = env.apply("AZURE_AUTHORITY_HOST") != null
                ? env.apply("AZURE_AUTHORITY_HOST").replaceAll("/$", "") : "https://login.microsoftonline.com";
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        form.put("client_id", clientId);
        form.put("scope", resource + "/.default");
        form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        form.put("client_assertion", readTrimmed(file));
        try {
            return accessToken(send("POST", authority + "/" + tenant + "/oauth2/v2.0/token",
                    Map.of("Content-Type", "application/x-www-form-urlencoded"),
                    query(form).getBytes(StandardCharsets.UTF_8)), "Microsoft Entra");
        } catch (HttpStatusException e) {
            throw new ServerlessException("transport", e.getMessage());
        }
    }

    /** The access token of the service account the workload runs as, from the metadata server. */
    static String googleAccessToken(Function<String, String> env) throws ServerlessException {
        String host = env.apply("GCE_METADATA_HOST") != null ? env.apply("GCE_METADATA_HOST")
                : "metadata.google.internal";
        return accessToken(get("http://" + host + "/computeMetadata/v1/instance/service-accounts/default/token",
                Map.of("Metadata-Flavor", "Google")), "the metadata server");
    }
}
