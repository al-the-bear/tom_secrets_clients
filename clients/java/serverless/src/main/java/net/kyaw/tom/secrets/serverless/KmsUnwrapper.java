// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import net.kyaw.tom.secrets.serverless.TomSecretsBundle.Header;

/**
 * Unwraps bundle data keys at the cloud KMS the header names (tom_core's
 * key-encryption keys, which {@code tsm bundle} wraps with), with the
 * process's cloud identity: AWS KMS {@code Decrypt} signed with SigV4 and the
 * encryption context {@code {"tom-data-key": "tsm-bundle:<id>"}} (the region
 * from the key ARN, else {@code AWS_REGION}; {@code AWS_ENDPOINT_URL_KMS}
 * names another endpoint); Google Cloud KMS {@code :decrypt} with the
 * binding as additional authenticated data and the metadata server's token;
 * Azure Key Vault {@code unwrapkey} of the key version the wrapped key
 * names, the vault answering the frame len(id) || id || data key whose id
 * must be the binding (workload identity or the managed identity).
 */
public final class KmsUnwrapper implements TomSecretsBundle.Unwrapper {
    private static final Pattern AWS_KEY_REGION = Pattern.compile("^arn:aws[^:]*:kms:([^:]+):");

    private Function<String, String> env = Identity.PROCESS_ENVIRONMENT;
    private String awsEndpoint;
    private String gcpEndpoint;
    private String azureEndpoint;
    private String azureAlgorithm = "RSA-OAEP-256";
    private Supplier<Instant> clock = Instant::now;

    /** An unwrapper with the process's environment and the providers' endpoints. */
    public KmsUnwrapper() {}

    /** The environment it reads. */
    public KmsUnwrapper environment(Function<String, String> environment) {
        this.env = environment;
        return this;
    }

    /** Replaces https://kms.&lt;region&gt;.amazonaws.com/. */
    public KmsUnwrapper awsEndpoint(String endpoint) {
        this.awsEndpoint = endpoint;
        return this;
    }

    /** Replaces https://cloudkms.googleapis.com/. */
    public KmsUnwrapper gcpEndpoint(String endpoint) {
        this.gcpEndpoint = endpoint;
        return this;
    }

    /** Replaces the scheme and host of an Azure key's vault (a private endpoint, a test). */
    public KmsUnwrapper azureEndpoint(String endpoint) {
        this.azureEndpoint = endpoint;
        return this;
    }

    /** The Azure unwrap algorithm (default RSA-OAEP-256). */
    public KmsUnwrapper azureAlgorithm(String algorithm) {
        this.azureAlgorithm = algorithm;
        return this;
    }

    /** The clock SigV4 signs with. */
    public KmsUnwrapper clock(Supplier<Instant> now) {
        this.clock = now;
        return this;
    }

    @Override
    public byte[] unwrap(Header header) throws Exception {
        switch (header.provider()) {
            case "aws":
                return aws(header);
            case "gcp":
                return gcp(header);
            default:
                return azure(header);
        }
    }

    private static byte[] field(String text, String name, String who) throws ServerlessException {
        String value = Json.string(Identity.jsonObject(text, who), name);
        if (value == null || value.isEmpty()) {
            throw new ServerlessException("kms", who + " answered no " + name);
        }
        return "value".equals(name) ? Base64.getUrlDecoder().decode(value.replace("=", ""))
                : Base64.getDecoder().decode(value);
    }

    private byte[] aws(Header h) throws Exception {
        Matcher m = AWS_KEY_REGION.matcher(h.key());
        String region = m.find() ? m.group(1) : env.apply("AWS_REGION");
        if (region == null) {
            region = env.apply("AWS_DEFAULT_REGION");
        }
        if (region == null) {
            throw new ServerlessException("kms", "the AWS region is needed: a key ARN names it, else set AWS_REGION");
        }
        String url = awsEndpoint;
        if (url == null) {
            url = env.apply("AWS_ENDPOINT_URL_KMS");
        }
        if (url == null) {
            url = env.apply("AWS_ENDPOINT_URL");
        }
        if (url == null) {
            url = "https://kms." + region + ".amazonaws.com/";
        }
        if (URI.create(url).getRawPath() == null || URI.create(url).getRawPath().isEmpty()) {
            url += "/";
        }
        Map<String, Object> body = new TreeMap<>();
        body.put("KeyId", h.key());
        body.put("CiphertextBlob", Base64.getEncoder().encodeToString(h.wrappedKey()));
        body.put("EncryptionContext", new TreeMap<>(Map.of("tom-data-key", h.dataKeyId())));
        byte[] payload = Json.write(body).getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("content-type", "application/x-amz-json-1.1");
        headers.put("x-amz-target", "TrentService.Decrypt");
        Map<String, String> signed = new TreeMap<>(Identity.sigV4(Identity.awsCredentials(env), region, "kms", "POST",
                url, headers, payload, clock.get()));
        // The client sets host itself (and refuses to be given it).
        signed.remove("host");
        return field(Identity.send("POST", url, signed, payload), "Plaintext", "AWS KMS");
    }

    private byte[] gcp(Header h) throws Exception {
        String endpoint = (gcpEndpoint != null ? gcpEndpoint : "https://cloudkms.googleapis.com/").replaceAll("/$", "");
        String token = Identity.googleAccessToken(env);
        Map<String, Object> body = new TreeMap<>();
        body.put("ciphertext", Base64.getEncoder().encodeToString(h.wrappedKey()));
        body.put("additionalAuthenticatedData",
                Base64.getEncoder().encodeToString(h.dataKeyId().getBytes(StandardCharsets.UTF_8)));
        return field(Identity.send("POST", endpoint + "/v1/" + h.key() + ":decrypt",
                Map.of("Authorization", "Bearer " + token, "Content-Type", "application/json"),
                Json.write(body).getBytes(StandardCharsets.UTF_8)), "plaintext", "Cloud KMS");
    }

    private byte[] azure(Header h) throws Exception {
        URI key = URI.create(h.key());
        String[] segments = key.getPath().replaceAll("^/|/$", "").split("/");
        if (segments.length < 2 || !"keys".equals(segments[0])) {
            throw new ServerlessException("kms", "an Azure key is https://<vault>/keys/<name>[/<version>]");
        }
        byte[] wrapped = h.wrappedKey();
        int n = wrapped.length == 0 ? 0 : wrapped[0] & 0xff;
        if (n == 0 || wrapped.length <= 1 + n) {
            throw new ServerlessException("kms", "the wrapped key names no Key Vault key version");
        }
        String version = new String(wrapped, 1, n, StandardCharsets.UTF_8);
        URI base = azureEndpoint != null ? URI.create(azureEndpoint) : key;
        String token = Identity.azureToken(env, "https://vault.azure.net");
        Map<String, Object> body = new TreeMap<>();
        body.put("alg", azureAlgorithm);
        body.put("value", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Arrays.copyOfRange(wrapped, 1 + n, wrapped.length)));
        byte[] frame = field(Identity.send("POST",
                base.getScheme() + "://" + base.getRawAuthority() + "/keys/" + segments[1] + "/" + version
                        + "/unwrapkey?api-version=7.4",
                Map.of("Authorization", "Bearer " + token, "Content-Type", "application/json"),
                Json.write(body).getBytes(StandardCharsets.UTF_8)), "value", "Key Vault");
        return unframeAzure(frame, h.dataKeyId(), 32);
    }

    /**
     * The data key a Key Vault frame holds for {@code keyId}: the id's
     * length in one byte, the id, the key (padded to a multiple of eight);
     * an error when the frame records another id.
     */
    public static byte[] unframeAzure(byte[] frame, String keyId, int keyLength) throws ServerlessException {
        if (frame.length == 0 || frame.length < 1 + (frame[0] & 0xff) + keyLength) {
            throw new ServerlessException("kms", "a short frame");
        }
        int n = frame[0] & 0xff;
        if (!keyId.equals(new String(frame, 1, n, StandardCharsets.UTF_8))) {
            throw new ServerlessException("kms", "the wrapped key was not wrapped for the data key " + keyId);
        }
        return Arrays.copyOfRange(frame, 1 + n, 1 + n + keyLength);
    }
}
