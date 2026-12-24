// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

/**
 * A failure of a gateway call or a bundle. {@link #kind()} is the protocol's
 * error kind ({@code denied}, {@code unavailable}, {@code rate_limited},
 * {@code malformed}, {@code not_found}, ...) or one of this module's:
 * {@code session} (the gateway's session was refused by the function's
 * check; {@link #reason()} says why: {@code format}, {@code group}, {@code
 * member}, {@code signature}, {@code tls}, {@code expired}), {@code
 * transport}, and for bundles {@code format}, {@code expired}, {@code kms},
 * {@code sealed}, {@code missing}, {@code invalid}.
 */
public final class ServerlessException extends Exception {
    private static final long serialVersionUID = 1L;

    private final String kind;
    private final String reason;

    /** A failure of {@code kind} with no reason. */
    public ServerlessException(String kind, String message) {
        this(kind, message, null);
    }

    /** A failure of {@code kind} for {@code reason} (may be null). */
    public ServerlessException(String kind, String message, String reason) {
        super(reason == null ? kind + ": " + message : kind + " (" + reason + "): " + message);
        this.kind = kind;
        this.reason = reason;
    }

    /** The kind. */
    public String kind() {
        return kind;
    }

    /** The reason, or null. */
    public String reason() {
        return reason;
    }
}
