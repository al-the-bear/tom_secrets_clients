// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import java.time.Instant;

/**
 * The entry a value was read from: its store and KDBX UUID, where the
 * service read it ({@code github}, {@code file} or {@code cache}), and the
 * last successful fetch of the store.
 *
 * @param store the store
 * @param uuid the entry's KDBX UUID
 * @param source {@code github}, {@code file} or {@code cache}
 * @param fetchedAt the last successful fetch of the store
 * @param realm the realm it was read in (protocol.md 4.8), or null when the
 *     service named none
 */
public record SecretEntry(String store, String uuid, String source, Instant fetchedAt, String realm) {
    /**
     * An entry without a realm.
     *
     * @param store the store
     * @param uuid the entry's KDBX UUID
     * @param source {@code github}, {@code file} or {@code cache}
     * @param fetchedAt the last successful fetch of the store
     */
    public SecretEntry(String store, String uuid, String source, Instant fetchedAt) {
        this(store, uuid, source, fetchedAt, null);
    }
}
