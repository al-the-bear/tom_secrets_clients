// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package net.kyaw.tom.secrets;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * <b>[D]</b> The plan of an environment profile under its dimensions, as
 * {@code profile.resolve} answers it (protocol.md 5.9): never a value.
 *
 * @param profile the profile's reference as resolved
 * @param dimensions the dimensions every variable is read under (given and
 *     defaults)
 * @param description the profile's description
 * @param variables the variables, the includes' first
 * @param digest SHA-256 of the plan: what a {@code tsm-env} grant names
 */
public record EnvPlan(
        String profile,
        Map<String, String> dimensions,
        String description,
        List<Variable> variables,
        String digest) {

    /**
     * One variable of a plan.
     *
     * @param name the environment variable's name
     * @param reference the reference its value is read from
     * @param delivery how it reaches the command: {@code env}, {@code file}
     *     or {@code pipe}
     * @param profile the profile that names it (the profile or an include)
     * @param bound the dimension values of the overlay its reference
     *     resolved to
     */
    public record Variable(
            String name, String reference, String delivery, String profile, Map<String, String> bound) {}

    /** The plan of a {@code profile.plan} message. */
    static EnvPlan fromMessage(Map<String, Object> m) {
        List<Variable> variables = new ArrayList<>();
        if (m.get("variables") instanceof List<?> list) {
            for (Object x : list) {
                Map<?, ?> v = x instanceof Map<?, ?> map ? map : Map.of();
                String delivery = text(v.get("delivery"));
                if (!delivery.equals("file") && !delivery.equals("pipe")) {
                    delivery = "env";
                }
                variables.add(new Variable(text(v.get("name")), text(v.get("reference")), delivery,
                        text(v.get("profile")), strings(v.get("bound"))));
            }
        }
        return new EnvPlan(text(m.get("profile")), strings(m.get("dimensions")), text(m.get("description")),
                List.copyOf(variables), text(m.get("digest")));
    }

    /** The {@code profile} member of a {@code getMany} reading this plan's values. */
    Map<String, Object> request() {
        Map<String, Object> r = new TreeMap<>();
        r.put("ref", profile);
        r.put("dims", new TreeMap<String, Object>(dimensions));
        r.put("digest", digest);
        return r;
    }

    private static String text(Object o) {
        return o instanceof String s ? s : "";
    }

    private static Map<String, String> strings(Object o) {
        Map<String, String> out = new TreeMap<>();
        if (o instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (e.getKey() instanceof String k && e.getValue() instanceof String v) {
                    out.put(k, v);
                }
            }
        }
        return java.util.Collections.unmodifiableMap(out);
    }
}
