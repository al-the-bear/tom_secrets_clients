// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets.serverless;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * A value read through the gateway or from a bundle: its bytes, whether it
 * is text, and the entry's version ({@code <modified> <revision>}). {@link
 * #toString()} never shows the value.
 */
public final class Value {
    private final byte[] bytes;
    private final boolean text;
    private final String version;

    Value(byte[] bytes, boolean text, String version) {
        this.bytes = bytes.clone();
        this.text = text;
        this.version = version;
    }

    /** Whether it is text. */
    public boolean isText() {
        return text;
    }

    /** The entry's version. */
    public String version() {
        return version;
    }

    /** The value as text (a binary value as its bytes read as UTF-8). */
    public String text() {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /** A copy of the value's bytes. */
    public byte[] bytes() {
        return bytes.clone();
    }

    /** Overwrites the value's bytes. */
    public void dispose() {
        Arrays.fill(bytes, (byte) 0);
    }

    /** Never the value. */
    @Override
    public String toString() {
        return "Value(@" + version + ")";
    }
}
