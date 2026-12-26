// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import net.kyaw.tom.secrets.Json;
import net.kyaw.tom.secrets.serverless.GatewayClient;
import net.kyaw.tom.secrets.serverless.Identity;
import net.kyaw.tom.secrets.serverless.KmsUnwrapper;
import net.kyaw.tom.secrets.serverless.ServerlessException;
import net.kyaw.tom.secrets.serverless.Signatures;
import net.kyaw.tom.secrets.serverless.TomSecretsBundle;
import net.kyaw.tom.secrets.serverless.Value;

/**
 * The conformance runner of the Java function library
 * ({@code net.kyaw.tom:tom-secrets-serverless}, protocol.md 6.30).
 *
 * <p>Reads one case of the gateway table per line on standard input,
 * {@code {"case": name, "runtimeDir": dir, "action": {...}, "gateway": {...}}},
 * runs its action against the fake gateway and KMS the driver started, and
 * writes one canonical result line per case on standard output,
 * {@code {"case": name, "result": {...}}}. conformance/README.md defines the
 * actions and the result shapes. It reads its JSON with the base client's
 * {@code Json}, compiled from the repository beside the library.
 */
public final class Runner {
    private Runner() {}

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) {
                continue;
            }
            Map<String, Object> request = (Map<String, Object>) Json.parse(line);
            Map<String, Object> action = (Map<String, Object>) request.get("action");
            Map<String, Object> gateway = (Map<String, Object>) request.get("gateway");
            Object result;
            switch (String.valueOf(action.get("do"))) {
                case "gateway":
                    result = gateway(action, gateway);
                    break;
                case "bundle":
                    result = bundle(action, gateway, (String) request.get("runtimeDir"));
                    break;
                default:
                    result = failure("unsupported", null);
            }
            Map<String, Object> answer = new TreeMap<>();
            answer.put("case", request.get("case"));
            answer.put("result", result);
            out.println(Json.write(answer));
        }
    }

    private static Map<String, Object> failure(String kind, String reason) {
        Map<String, Object> error = new TreeMap<>();
        error.put("kind", kind);
        if (reason != null) {
            error.put("reason", reason);
        }
        Map<String, Object> result = new TreeMap<>();
        result.put("error", error);
        return result;
    }

    private static Map<String, Object> value(Value v) {
        Map<String, Object> result = new TreeMap<>();
        result.put("text", v.text());
        result.put("version", v.version());
        return result;
    }

    /** The calls in order on one client, with a Kubernetes proof whose token carries the session's binding. */
    @SuppressWarnings("unchecked")
    private static Object gateway(Map<String, Object> action, Map<String, Object> gateway) throws ServerlessException {
        Identity.Proof proof = binding -> {
            Map<String, Object> p = new TreeMap<>();
            p.put("kind", "kubernetes");
            p.put("jwt", "demo." + binding);
            return p;
        };
        // The case's retry window (protocol.md 6.31); absent: the library's default.
        Object options = action.get("client");
        Object retryWindowMs = options instanceof Map ? ((Map<String, Object>) options).get("retryWindowMs") : null;
        GatewayClient client = new GatewayClient((String) gateway.get("url"), (String) gateway.get("group"),
                Signatures.parseApproverKeys(Json.write(gateway.get("approvers"))), proof, Duration.ofSeconds(30),
                retryWindowMs instanceof Long ? Duration.ofMillis((Long) retryWindowMs)
                        : GatewayClient.DEFAULT_RETRY_WINDOW,
                Instant::now);
        List<Object> results = new ArrayList<>();
        try {
            for (Object raw : (List<Object>) action.get("calls")) {
                Map<String, Object> call = (Map<String, Object>) raw;
                boolean refresh = Boolean.TRUE.equals(call.get("refresh"));
                try {
                    if (call.containsKey("get")) {
                        results.add(value(client.get((String) call.get("get"), (String) call.get("field"), refresh,
                                false)));
                    } else {
                        List<String[]> refs = new ArrayList<>();
                        for (Object r : (List<Object>) call.get("getMany")) {
                            Map<String, Object> ref = (Map<String, Object>) r;
                            refs.add(new String[] {(String) ref.get("ref"), (String) ref.get("field")});
                        }
                        List<Object> values = new ArrayList<>();
                        for (GatewayClient.Result answer : client.getMany(refs, refresh, false)) {
                            values.add(answer.error() != null
                                    ? failure(answer.error().kind(), answer.error().reason())
                                    : value(answer.value()));
                        }
                        Map<String, Object> many = new TreeMap<>();
                        many.put("values", values);
                        results.add(many);
                    }
                } catch (ServerlessException e) {
                    results.add(failure(e.kind(), e.reason()));
                }
            }
        } finally {
            client.close();
        }
        Map<String, Object> result = new TreeMap<>();
        result.put("results", results);
        return result;
    }

    /** The bundle in the runtime directory, its data key unwrapped at the fake KMS with the function's environment. */
    @SuppressWarnings("unchecked")
    private static Object bundle(Map<String, Object> action, Map<String, Object> gateway, String runtimeDir)
            throws IOException {
        Map<String, Object> kms = (Map<String, Object>) gateway.get("kms");
        Map<String, String> environment = new TreeMap<>();
        ((Map<String, Object>) gateway.get("environment")).forEach((k, v) -> environment.put(k, (String) v));
        KmsUnwrapper unwrapper = new KmsUnwrapper()
                .environment(Identity.environmentOf(environment))
                .awsEndpoint((String) kms.get("aws"))
                .gcpEndpoint((String) kms.get("gcp"))
                .azureEndpoint((String) kms.get("azure"));
        byte[] data = Files.readAllBytes(Path.of(runtimeDir, (String) action.get("file")));
        try {
            TomSecretsBundle bundle = TomSecretsBundle.open(data, unwrapper, Instant.now(), false);
            List<Object> values = new ArrayList<>();
            for (Object ref : (List<Object>) action.get("refs")) {
                values.add(value(bundle.value((String) ref)));
            }
            Map<String, Object> result = new TreeMap<>();
            result.put("subject", bundle.subject());
            result.put("values", values);
            return result;
        } catch (ServerlessException e) {
            return failure(e.kind(), e.reason());
        }
    }
}
