// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;

import net.kyaw.tom.secrets.serverless.Signatures.ApproverKey;

/**
 * A gateway session the function's check took (protocol.md 6.30).
 *
 * @param token the session's token
 * @param expires when it ends
 * @param subject the function as the gateway named it
 * @param member the device name of the group member that answered
 * @param tls the SHA-256 (hex) of the certificate the member signed it for
 */
public record Session(String token, Instant expires, String subject, String member, String tls) {
    /** The context a member signs a gateway session under. */
    public static final String GATEWAY_CONTEXT = "tsm-gateway-v1";

    /** How long a gateway session lasts, in seconds. */
    public static final long LIFETIME_SECONDS = 15 * 60;

    private static final String GROUP_MEMBERS_LABEL = "tsm-groupmembers-v1";
    private static final List<String> GROUP_MEMBERS_FIELDS =
            List.of("group", "version", "members", "approvers", "written", "writer");

    /**
     * What a function's platform proof is bound to for a session: SHA-256
     * of lp("tsm-gateway-v1") || lp(group) || nonce, in hex.
     */
    public static String binding(String group, byte[] nonce) {
        return Signatures.sha256Hex(Signatures.concat(Signatures.lps(GATEWAY_CONTEXT), Signatures.lps(group), nonce));
    }

    /** What the member signs: nonce || lp(subject) || lp(token) || lp(tls). */
    public static byte[] sessionBytes(byte[] nonce, String subject, String token, String tls) {
        return Signatures.concat(nonce, Signatures.lps(subject), Signatures.lps(token), Signatures.lps(tls));
    }

    /**
     * Checks a {@code gateway.session} answer as protocol.md 6.30 says: the
     * member statement is of {@code group} and signed by one of {@code
     * approvers}, it names the answering identity as an active member, that
     * identity signed the session for {@code nonce} and the certificate it
     * names, that certificate is the connection's ({@code tls}, the SHA-256
     * hex of its DER), and the session has not expired. A refusal is a
     * {@link ServerlessException} of kind {@code session} with the reason
     * {@code format}, {@code group}, {@code member}, {@code signature},
     * {@code tls} or {@code expired}.
     */
    @SuppressWarnings("unchecked")
    public static Session check(Map<String, Object> answer, byte[] nonce, String group, List<ApproverKey> approvers,
            String tls, Instant now) throws ServerlessException {
        Object token = answer.get("token");
        Object subject = answer.get("subject");
        Object expires = answer.get("expires");
        Object identity = answer.get("identity");
        Object signedTls = answer.get("tls");
        Object statement = answer.get("group");
        Object signature = answer.get("signature");
        if (!"gateway.session".equals(answer.get("op")) || !(token instanceof String) || !(subject instanceof String)
                || !(expires instanceof String) || !(identity instanceof String) || !(signedTls instanceof String)
                || !(statement instanceof Map) || !(signature instanceof String)) {
            throw refuse("format", "not a gateway.session");
        }
        Instant until;
        try {
            until = OffsetDateTime.parse((String) expires).toInstant();
        } catch (DateTimeParseException e) {
            throw refuse("format", "no expiry");
        }
        if (!until.isAfter(now)) {
            throw refuse("expired", "the session expired at " + expires);
        }
        byte[] identityKey = Signatures.fromBase64(identity);
        byte[] sig = Signatures.fromBase64(signature);
        if (identityKey == null || sig == null) {
            throw refuse("format", "the identity or signature is no base64");
        }
        Map<String, Object> members = (Map<String, Object>) statement;
        if (!group.equals(members.get("group"))
                || !Signatures.signedByApprover(GROUP_MEMBERS_LABEL, GROUP_MEMBERS_FIELDS, members, approvers)) {
            throw refuse("group",
                    "the member statement is not signed by an approver of " + group + " this function trusts");
        }
        String fingerprint = Signatures.sha256Hex(identityKey);
        Map<?, ?> member = null;
        if (members.get("members") instanceof List) {
            for (Object m : (List<?>) members.get("members")) {
                if (m instanceof Map && fingerprint.equals(((Map<?, ?>) m).get("identity"))
                        && "active".equals(((Map<?, ?>) m).get("state"))) {
                    member = (Map<?, ?>) m;
                    break;
                }
            }
        }
        if (member == null) {
            throw refuse("member", "the gateway is not an active member of " + group);
        }
        if (!Signatures.verifyComposite(identityKey,
                sessionBytes(nonce, (String) subject, (String) token, (String) signedTls), sig,
                GATEWAY_CONTEXT.getBytes(StandardCharsets.UTF_8))) {
            throw refuse("signature", "the session is not signed by the member");
        }
        if (!signedTls.equals(tls)) {
            throw refuse("tls", "the connection's certificate is not the one the member signed");
        }
        Object device = member.get("device");
        return new Session((String) token, until, (String) subject, device == null ? "?" : device.toString(), tls);
    }

    private static ServerlessException refuse(String reason, String message) {
        return new ServerlessException("session", message, reason);
    }
}
