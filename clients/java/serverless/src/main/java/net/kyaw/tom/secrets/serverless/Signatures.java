// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * The signature checks of protocol.md 6.30 and 9.2–9.4: the composite
 * ML-DSA-65 + Ed25519 signature of a gateway member (RFC 10073, the service
 * identity's algorithm) and the approver signatures of a member statement.
 *
 * <p>ML-DSA-65 is Bouncy Castle's (MIT): every signature checked here
 * carries a context string (the composite's label, the approver object's
 * label), and the JDK's ML-DSA (Java 24 and later) takes no context. Ed25519
 * and SHA-2 are the JDK's.
 */
public final class Signatures {
    private Signatures() {}

    static final int ML_DSA_65_PUBLIC_KEY = 1952;
    static final int ML_DSA_65_SIGNATURE = 3309;
    static final int ED25519_PUBLIC_KEY = 32;
    static final int ED25519_SIGNATURE = 64;
    private static final byte[] COMPOSITE_PREFIX =
            "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMPOSITE_LABEL =
            "COMPSIG-MLDSA65-Ed25519-SHA512".getBytes(StandardCharsets.US_ASCII);
    /** The SubjectPublicKeyInfo of an Ed25519 key, before the key's 32 bytes. */
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final Pattern BASE64 = Pattern.compile("^[A-Za-z0-9+/]*={0,2}$");

    // --- encodings -----------------------------------------------------

    /** protocol.md 9.1's length prefix: the length as 4 bytes big-endian, then the bytes. */
    static byte[] lp(byte[] data) {
        return ByteBuffer.allocate(4 + data.length).putInt(data.length).put(data).array();
    }

    /** {@code lp} of a string's UTF-8. */
    static byte[] lps(String text) {
        return lp(text.getBytes(StandardCharsets.UTF_8));
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    static byte[] digest(String algorithm, byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(algorithm + " is part of every JDK", e);
        }
    }

    static String sha256Hex(byte[] data) {
        return HexFormat.of().formatHex(digest("SHA-256", data));
    }

    /** Strict standard base64: null when {@code text} is not. */
    static byte[] fromBase64(Object text) {
        if (!(text instanceof String) || ((String) text).length() % 4 != 0 || !BASE64.matcher((String) text).matches()) {
            return null;
        }
        try {
            return Base64.getDecoder().decode((String) text);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // --- primitives ----------------------------------------------------

    static boolean ed25519Verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey.length != ED25519_PUBLIC_KEY || signature.length != ED25519_SIGNATURE) {
            return false;
        }
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(concat(ED25519_SPKI_PREFIX, publicKey)));
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    static boolean mlDsa65Verify(byte[] publicKey, byte[] message, byte[] signature, byte[] context) {
        if (publicKey.length != ML_DSA_65_PUBLIC_KEY || signature.length != ML_DSA_65_SIGNATURE) {
            return false;
        }
        try {
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, new ParametersWithContext(
                    new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey), context));
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Whether {@code signature} is a valid composite ML-DSA-65 + Ed25519
     * signature of {@code message} under {@code publicKey} (ML-DSA-65's key,
     * then Ed25519's) and the application {@code context}: both halves must
     * verify. Malformed input is an invalid signature.
     */
    public static boolean verifyComposite(byte[] publicKey, byte[] message, byte[] signature, byte[] context) {
        if (publicKey.length != ML_DSA_65_PUBLIC_KEY + ED25519_PUBLIC_KEY
                || signature.length != ML_DSA_65_SIGNATURE + ED25519_SIGNATURE
                || context.length > 255) {
            return false;
        }
        byte[] m = concat(COMPOSITE_PREFIX, COMPOSITE_LABEL, new byte[] {(byte) context.length}, context,
                digest("SHA-512", message));
        byte[] mlPk = java.util.Arrays.copyOfRange(publicKey, 0, ML_DSA_65_PUBLIC_KEY);
        byte[] edPk = java.util.Arrays.copyOfRange(publicKey, ML_DSA_65_PUBLIC_KEY, publicKey.length);
        byte[] mlSig = java.util.Arrays.copyOfRange(signature, 0, ML_DSA_65_SIGNATURE);
        byte[] edSig = java.util.Arrays.copyOfRange(signature, ML_DSA_65_SIGNATURE, signature.length);
        return mlDsa65Verify(mlPk, m, mlSig, COMPOSITE_LABEL) && ed25519Verify(edPk, m, edSig);
    }

    // --- approver keys and signed objects -------------------------------

    /**
     * The public half of a group approver's key (protocol.md 9.2): Ed25519
     * and ML-DSA-65 used together.
     *
     * @param ed25519 the Ed25519 public key, 32 bytes
     * @param mlDsa65 the ML-DSA-65 public key, 1952 bytes
     */
    public record ApproverKey(byte[] ed25519, byte[] mlDsa65) {
        /** A key, its halves copied. */
        public ApproverKey {
            ed25519 = ed25519.clone();
            mlDsa65 = mlDsa65.clone();
        }

        /**
         * The key's id: the first 16 bytes of SHA-256(lp(label) ||
         * lp(ed25519) || lp(ml-dsa-65)) in lower-case hex.
         */
        public String keyId() {
            byte[] d = digest("SHA-256", concat(lps("tsm-approver-key-v1"), lp(ed25519), lp(mlDsa65)));
            return HexFormat.of().formatHex(d, 0, 16);
        }

        @Override
        public byte[] ed25519() {
            return ed25519.clone();
        }

        @Override
        public byte[] mlDsa65() {
            return mlDsa65.clone();
        }
    }

    /**
     * The group's approver keys as {@code tsm groups bundle} prints them
     * ({@code TSM_GROUP_APPROVERS}): a JSON array whose items are each
     * {@code {ed25519, mlDsa65}} (base64) or {@code {device, approverKey}}.
     */
    public static List<ApproverKey> parseApproverKeys(String json) throws ServerlessException {
        Object items;
        try {
            items = Json.parse(json);
        } catch (Json.ParseException e) {
            throw new ServerlessException("malformed", "the approver keys are a JSON array of keys");
        }
        if (!(items instanceof List)) {
            throw new ServerlessException("malformed", "the approver keys are a JSON array of keys");
        }
        List<ApproverKey> keys = new ArrayList<>();
        for (Object item : (List<?>) items) {
            Object m = item;
            if (m instanceof Map && ((Map<?, ?>) m).get("approverKey") instanceof Map) {
                m = ((Map<?, ?>) m).get("approverKey");
            }
            byte[] ed = m instanceof Map ? fromBase64(((Map<?, ?>) m).get("ed25519")) : null;
            byte[] ml = m instanceof Map ? fromBase64(((Map<?, ?>) m).get("mlDsa65")) : null;
            if (ed == null || ml == null || ed.length != ED25519_PUBLIC_KEY || ml.length != ML_DSA_65_PUBLIC_KEY) {
                throw new ServerlessException("malformed", "an approver key is {ed25519, mlDsa65} in base64");
            }
            keys.add(new ApproverKey(ed, ml));
        }
        if (keys.isEmpty()) {
            throw new ServerlessException("malformed", "no approver key to trust");
        }
        return keys;
    }

    /**
     * The text a member of a signed workload document is signed as: a string
     * as is, an object or array as canonical JSON, a whole number in
     * decimal, a bool as true/false, absent as the empty string.
     */
    static String memberText(Object value) {
        if (value == null) {
            return "";
        }
        if (value instanceof String) {
            return (String) value;
        }
        if (value instanceof Boolean || value instanceof Long || value instanceof Integer) {
            return value.toString();
        }
        return Json.write(value);
    }

    /** protocol.md 9.3's signed bytes: lp(label), then lp(member text) of each field in order. */
    public static byte[] signedBytes(String label, List<String> fields, Map<String, Object> object) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(lps(label));
        for (String f : fields) {
            out.writeBytes(lps(memberText(object.get(f))));
        }
        return out.toByteArray();
    }

    /**
     * Whether one key of {@code trusted} signed {@code object} under {@code
     * label} with both Ed25519 and ML-DSA-65 (9.4: both required, items of
     * the same key id, ML-DSA-65 with the label as its context).
     */
    public static boolean signedByApprover(String label, List<String> fields, Map<String, Object> object,
            List<ApproverKey> trusted) {
        byte[] message = signedBytes(label, fields, object);
        Object items = object.get("signatures");
        List<?> list = items instanceof List ? (List<?>) items : List.of();
        byte[] context = label.getBytes(StandardCharsets.UTF_8);
        for (ApproverKey key : trusted) {
            String id = key.keyId();
            boolean ed = false;
            boolean ml = false;
            for (Object raw : list) {
                if (!(raw instanceof Map) || !id.equals(((Map<?, ?>) raw).get("keyId"))) {
                    continue;
                }
                Map<?, ?> item = (Map<?, ?>) raw;
                byte[] sig = fromBase64(item.get("sig"));
                if (sig == null) {
                    continue;
                }
                if ("ed25519".equals(item.get("alg"))) {
                    ed = ed || ed25519Verify(key.ed25519, message, sig);
                } else if ("ml-dsa-65".equals(item.get("alg"))) {
                    ml = ml || mlDsa65Verify(key.mlDsa65, message, sig, context);
                }
            }
            if (ed && ml) {
                return true;
            }
        }
        return false;
    }
}
