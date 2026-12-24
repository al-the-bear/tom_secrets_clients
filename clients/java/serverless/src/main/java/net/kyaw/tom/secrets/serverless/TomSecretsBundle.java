// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * An opened KMS-sealed deploy bundle (protocol.md 6.30, L-C): its values by
 * reference, who it was sealed for, when it was sealed and when it
 * expires.
 */
public final class TomSecretsBundle {
    /** The format a bundle's header names. */
    public static final String FORMAT = "tsm-bundle";

    private static final int MAX_HEADER = 4096;
    private static final Set<String> HEADER_MEMBERS =
            Set.of("created", "expires", "format", "id", "kms", "nonce", "version", "wrappedKey");
    private static final Pattern TIMESTAMP = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$");

    /**
     * A bundle's header as read.
     *
     * @param id the bundle's id
     * @param provider {@code aws}, {@code gcp} or {@code azure}
     * @param key the KMS key at the provider
     * @param created when it was sealed
     * @param expires when it expires
     * @param nonce the AES-GCM nonce, 12 bytes
     * @param wrappedKey the wrapped data key
     * @param aad the header line, the sealing's associated data
     * @param cipherOffset where the ciphertext starts
     * @param createdText {@code created} as written
     */
    public record Header(String id, String provider, String key, Instant created, Instant expires, byte[] nonce,
            byte[] wrappedKey, byte[] aad, int cipherOffset, String createdText) {
        /** What the data key is bound to at the KMS: {@code tsm-bundle:<id>}. */
        public String dataKeyId() {
            return "tsm-bundle:" + id;
        }
    }

    /** Unwraps a bundle's data key at the KMS key its header names, bound to its {@link Header#dataKeyId()}. */
    @FunctionalInterface
    public interface Unwrapper {
        /** The data key. */
        byte[] unwrap(Header header) throws Exception;
    }

    private final Header header;
    private final String subject;
    private final Map<String, Value> values;

    private TomSecretsBundle(Header header, String subject, Map<String, Value> values) {
        this.header = header;
        this.subject = subject;
        this.values = values;
    }

    /** The header. */
    public Header header() {
        return header;
    }

    /** Who it was sealed for. */
    public String subject() {
        return subject;
    }

    /** The references in the order they were sealed. */
    public List<String> refs() {
        return List.copyOf(values.keySet());
    }

    /**
     * The value sealed under {@code ref} (exactly as {@code tsm bundle} was
     * given it, {@code <tsm reference>[#<field>]}); kind {@code missing}
     * when it holds none.
     */
    public Value value(String ref) throws ServerlessException {
        Value v = values.get(ref);
        if (v == null) {
            throw new ServerlessException("missing",
                    "the bundle holds no value at \"" + ref + "\": seal it with that reference");
        }
        return v;
    }

    private static ServerlessException bad(String why) {
        return new ServerlessException("format", "not a tsm bundle: " + why);
    }

    /**
     * The header {@code data} begins with, refusing (kind {@code format})
     * what 6.30 refuses: no header line within 4 KiB, not JSON, another
     * format, members missing or extra, another version, a provider other
     * than aws, gcp or azure, a nonce not 12 bytes, a time not {@code
     * YYYY-MM-DDTHH:MM:SSZ}, a header not in canonical form, no ciphertext.
     */
    @SuppressWarnings("unchecked")
    public static Header readHeader(byte[] data) throws ServerlessException {
        int end = -1;
        for (int i = 0; i < data.length && i <= MAX_HEADER; i++) {
            if (data[i] == '\n') {
                end = i;
                break;
            }
        }
        if (end < 0) {
            throw bad("no header line");
        }
        byte[] line = Arrays.copyOf(data, end + 1);
        Object parsed;
        try {
            parsed = Json.parse(new String(line, StandardCharsets.UTF_8));
        } catch (Json.ParseException e) {
            throw bad("the header is not JSON");
        }
        if (!(parsed instanceof Map) || !FORMAT.equals(((Map<?, ?>) parsed).get("format"))) {
            throw bad("the header names another format");
        }
        Map<String, Object> h = (Map<String, Object>) parsed;
        if (!h.keySet().equals(HEADER_MEMBERS) || !Long.valueOf(1).equals(h.get("version"))) {
            throw bad("the header's members or version");
        }
        Map<String, Object> kms = Json.object(h, "kms");
        String provider = kms == null ? null : Json.string(kms, "provider");
        String key = kms == null ? null : Json.string(kms, "key");
        if (kms == null || kms.size() != 2 || key == null || key.isEmpty()
                || !List.of("aws", "gcp", "azure").contains(provider)) {
            throw bad("the KMS key");
        }
        byte[] nonce = Signatures.fromBase64(h.get("nonce"));
        byte[] wrapped = Signatures.fromBase64(h.get("wrappedKey"));
        if (nonce == null || wrapped == null || nonce.length != 12) {
            throw bad("the nonce or wrapped key");
        }
        Instant[] times = new Instant[2];
        String[] names = {"created", "expires"};
        for (int i = 0; i < 2; i++) {
            String t = Json.string(h, names[i]);
            if (t == null || !TIMESTAMP.matcher(t).matches()) {
                throw bad(names[i]);
            }
            try {
                times[i] = Instant.parse(t);
            } catch (DateTimeParseException e) {
                throw bad(names[i]);
            }
        }
        String id = Json.string(h, "id");
        if (id == null || id.isEmpty()) {
            throw bad("id");
        }
        if (!Arrays.equals((Json.write(h) + "\n").getBytes(StandardCharsets.UTF_8), line)) {
            throw bad("the header is not in canonical form");
        }
        if (data.length < end + 1 + 16) {
            throw bad("no ciphertext");
        }
        return new Header(id, provider, key, times[0], times[1], nonce, wrapped, line, end + 1,
                Json.string(h, "created"));
    }

    /** {@link #open(byte[], Unwrapper, Instant, boolean)} with the KMS the header names and now. */
    public static TomSecretsBundle open(byte[] data) throws ServerlessException {
        return open(data, null, null, false);
    }

    /**
     * Opens the bundle {@code data}: its data key unwrapped by the KMS key
     * its header names (one call; {@code unwrapper} null: {@link
     * KmsUnwrapper} with the process's cloud identity), the plaintext opened
     * with AES-256-GCM under it with the header line as associated data. An
     * expired bundle is refused unless {@code allowExpired} ({@code now} null:
     * now). Failures are a {@link ServerlessException} of kind {@code
     * format}, {@code expired}, {@code kms} or {@code sealed}.
     */
    @SuppressWarnings("unchecked")
    public static TomSecretsBundle open(byte[] data, Unwrapper unwrapper, Instant now, boolean allowExpired)
            throws ServerlessException {
        Header h = readHeader(data);
        Instant at = now != null ? now : Instant.now();
        if (!allowExpired && !h.expires().isAfter(at)) {
            throw new ServerlessException("expired",
                    "the bundle expired at " + h.expires() + ": deploy a new one (tsm bundle)");
        }
        byte[] dataKey;
        try {
            dataKey = (unwrapper != null ? unwrapper : new KmsUnwrapper()).unwrap(h);
        } catch (Exception e) {
            throw new ServerlessException("kms", "the KMS key " + h.provider() + ":" + h.key()
                    + " did not unwrap the bundle's data key (" + e.getMessage() + "): this function's identity "
                    + "may not decrypt with it, or the key is disabled");
        }
        byte[] plain;
        try {
            if (dataKey == null || dataKey.length != 32) {
                throw new ServerlessException("kms", "the KMS answered no 32-byte data key");
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, h.nonce()));
            cipher.updateAAD(h.aad());
            plain = cipher.doFinal(data, h.cipherOffset(), data.length - h.cipherOffset());
        } catch (AEADBadTagException e) {
            throw new ServerlessException("sealed", "the bundle does not open under its data key: it was changed, "
                    + "or its header belongs to another bundle");
        } catch (GeneralSecurityException e) {
            throw new ServerlessException("sealed", "the bundle does not open: " + e.getMessage());
        } finally {
            if (dataKey != null) {
                Arrays.fill(dataKey, (byte) 0);
            }
        }
        Object body;
        try {
            body = Json.parse(new String(plain, StandardCharsets.UTF_8));
        } catch (Json.ParseException e) {
            throw new ServerlessException("format", "the bundle's plaintext is not JSON");
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
        if (!(body instanceof Map)) {
            throw new ServerlessException("format", "the bundle's plaintext is not {created, subject, values}");
        }
        Map<String, Object> b = (Map<String, Object>) body;
        String subject = Json.string(b, "subject");
        if (subject == null || !(b.get("values") instanceof List) || !h.createdText().equals(b.get("created"))) {
            throw new ServerlessException("format", "the bundle's plaintext is not {created, subject, values}");
        }
        Map<String, Value> values = new LinkedHashMap<>();
        for (Object raw : (List<?>) b.get("values")) {
            if (!(raw instanceof Map)) {
                throw new ServerlessException("format", "a value of the bundle is not {ref, value, version[, encoding]}");
            }
            Map<String, Object> v = (Map<String, Object>) raw;
            String ref = Json.string(v, "ref");
            String value = Json.string(v, "value");
            String version = Json.string(v, "version");
            Object encoding = v.get("encoding");
            if (ref == null || value == null || version == null || (encoding != null && !"base64".equals(encoding))) {
                throw new ServerlessException("format", "a value of the bundle is not {ref, value, version[, encoding]}");
            }
            boolean binary = "base64".equals(encoding);
            byte[] bytes = binary ? Signatures.fromBase64(value) : value.getBytes(StandardCharsets.UTF_8);
            if (bytes == null) {
                throw new ServerlessException("format", "a binary value of the bundle is no base64");
            }
            values.put(ref, new Value(bytes, !binary, version));
        }
        return new TomSecretsBundle(h, subject, values);
    }

    /**
     * {@link #open(byte[])} of the file at {@code path} (null: {@code
     * TSM_BUNDLE}, else {@code secrets.tsmb}).
     */
    public static TomSecretsBundle openFile(String path) throws ServerlessException {
        String file = path != null ? path : Identity.PROCESS_ENVIRONMENT.apply("TSM_BUNDLE");
        if (file == null) {
            file = "secrets.tsmb";
        }
        try {
            return open(Files.readAllBytes(Path.of(file)));
        } catch (IOException e) {
            throw new ServerlessException("format", "the bundle " + file + ": " + e.getMessage());
        }
    }
}
