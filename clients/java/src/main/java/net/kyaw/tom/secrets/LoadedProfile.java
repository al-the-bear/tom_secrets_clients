// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * <b>[D]</b> An environment profile loaded with its values (protocol.md 5.9):
 * one result per variable of {@link #plan()}, in its order. {@link #close}
 * overwrites the values.
 */
public final class LoadedProfile implements AutoCloseable {
    private final EnvPlan plan;
    private final List<SecretResult> results;

    LoadedProfile(EnvPlan plan, List<SecretResult> results) {
        this.plan = plan;
        this.results = List.copyOf(results);
    }

    /** The plan the values were read for. */
    public EnvPlan plan() {
        return plan;
    }

    /** The values (or errors), one per variable. */
    public List<SecretResult> results() {
        return results;
    }

    /** The first error, or null when every variable has its value. */
    public SecretsException firstError() {
        for (SecretResult r : results) {
            if (r.error() != null) {
                return r.error();
            }
        }
        return null;
    }

    /**
     * The text values of the variables delivered by {@code env}, by name:
     * what to add to a child process's environment ({@code
     * processBuilder.environment().putAll(...)}).
     *
     * @throws SecretsException the first error, or {@code MALFORMED} for a
     *     binary value
     */
    public Map<String, String> environment() throws SecretsException {
        Map<String, String> env = new TreeMap<>();
        for (int i = 0; i < plan.variables().size(); i++) {
            EnvPlan.Variable v = plan.variables().get(i);
            if (!v.delivery().equals("env")) {
                continue;
            }
            SecretResult r = i < results.size() ? results.get(i) : null;
            if (r == null || r.error() != null) {
                throw r == null
                        ? new SecretsException(SecretsException.Kind.MALFORMED, v.name() + " has no value", Map.of())
                        : r.error();
            }
            if (r.value().encoding().equals("base64")) {
                throw new SecretsException(SecretsException.Kind.MALFORMED,
                        v.name() + " is binary and cannot be an environment variable", Map.of());
            }
            env.put(v.name(), r.value().text());
        }
        return env;
    }

    /** Overwrites every value. */
    @Override
    public void close() {
        for (SecretResult r : results) {
            if (r.value() != null) {
                r.value().close();
            }
        }
    }
}
