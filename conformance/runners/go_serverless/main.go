// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The conformance runner of the Go function library (module
// github.com/al-the-bear/tom_secrets_clients/clients/go/serverless,
// protocol.md 6.30).
//
// It reads one case of the gateway table per line on standard input,
//
//	{"case": name, "runtimeDir": dir, "action": {...}, "gateway": {...}}
//
// runs its action against the fake gateway and KMS the driver started, and
// writes one canonical result line per case on standard output,
//
//	{"case": name, "result": {...}}
//
// conformance/README.md defines the actions and the result shapes.
//
// It has no go.mod: runner.json builds it inside the library's module, so
// it imports the library as it is in the repository.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	serverless "github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"
)

type request struct {
	Case       string         `json:"case"`
	RuntimeDir string         `json:"runtimeDir"`
	Action     map[string]any `json:"action"`
	Gateway    struct {
		URL         string            `json:"url"`
		Group       string            `json:"group"`
		Approvers   json.RawMessage   `json:"approvers"`
		KMS         map[string]string `json:"kms"`
		Environment map[string]string `json:"environment"`
	} `json:"gateway"`
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	out := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		if len(in.Bytes()) == 0 {
			continue
		}
		var r request
		var result any
		if err := json.Unmarshal(in.Bytes(), &r); err != nil {
			result = failure("malformed", err.Error())
		} else {
			switch r.Action["do"] {
			case "gateway":
				result = gateway(&r)
			case "bundle":
				result = bundle(&r)
			default:
				result = failure("unsupported", "")
			}
		}
		// encoding/json writes map keys sorted and compact: canonical.
		line, _ := json.Marshal(map[string]any{"case": r.Case, "result": result})
		out.Write(line)
		out.WriteByte('\n')
		out.Flush()
	}
}

func failure(kind, reason string) map[string]any {
	e := map[string]any{"kind": kind}
	if reason != "" {
		e["reason"] = reason
	}
	return map[string]any{"error": e}
}

func errorResult(err error) map[string]any {
	var e *serverless.Error
	if errors.As(err, &e) {
		return failure(e.Kind, e.Reason)
	}
	return failure("internal", "")
}

func value(v *serverless.Value) map[string]any {
	return map[string]any{"text": v.Text(), "version": v.Version}
}

// gateway runs the calls in order on one client from the environment a
// function would have, with a Kubernetes proof whose token carries the
// session's binding.
func gateway(r *request) any {
	env := map[string]string{
		"TSM_GATEWAY":         r.Gateway.URL,
		"TSM_GATEWAY_GROUP":   r.Gateway.Group,
		"TSM_GROUP_APPROVERS": string(r.Gateway.Approvers),
		"TSM_GATEWAY_PROOF":   "kubernetes",
	}
	client, err := serverless.GatewayClientFromEnvironment(func(k string) string { return env[k] })
	if err != nil {
		return errorResult(err)
	}
	defer client.Close()
	// The action's client.retryWindowMs, else the library's default.
	if options, ok := r.Action["client"].(map[string]any); ok {
		if ms, ok := options["retryWindowMs"].(float64); ok {
			client.RetryWindow = time.Duration(ms) * time.Millisecond
		}
	}
	client.Proof = func(_ context.Context, binding string) (map[string]any, error) {
		return map[string]any{"kind": "kubernetes", "jwt": "demo." + binding}, nil
	}
	ctx := context.Background()
	results := []any{}
	calls, _ := r.Action["calls"].([]any)
	for _, raw := range calls {
		c, _ := raw.(map[string]any)
		refresh, _ := c["refresh"].(bool)
		if ref, ok := c["get"].(string); ok {
			field, _ := c["field"].(string)
			v, err := client.Get(ctx, ref, serverless.GetOptions{Field: field, Refresh: refresh})
			if err != nil {
				results = append(results, errorResult(err))
			} else {
				results = append(results, value(v))
			}
			continue
		}
		var refs []serverless.Ref
		list, _ := c["getMany"].([]any)
		for _, raw := range list {
			m, _ := raw.(map[string]any)
			ref, _ := m["ref"].(string)
			field, _ := m["field"].(string)
			refs = append(refs, serverless.Ref{Ref: ref, Field: field})
		}
		answers, err := client.GetMany(ctx, refs, serverless.GetOptions{Refresh: refresh})
		if err != nil {
			results = append(results, errorResult(err))
			continue
		}
		values := []any{}
		for _, a := range answers {
			if a.Err != nil {
				values = append(values, errorResult(a.Err))
			} else {
				values = append(values, value(a.Value))
			}
		}
		results = append(results, map[string]any{"values": values})
	}
	return map[string]any{"results": results}
}

// bundle opens the bundle in the runtime directory, its data key unwrapped
// at the fake KMS with the function's environment.
func bundle(r *request) any {
	env := r.Gateway.Environment
	unwrapper := &serverless.KMSUnwrapper{
		Env:           func(k string) string { return env[k] },
		AWSEndpoint:   r.Gateway.KMS["aws"],
		GCPEndpoint:   r.Gateway.KMS["gcp"],
		AzureEndpoint: r.Gateway.KMS["azure"],
	}
	file, _ := r.Action["file"].(string)
	b, err := serverless.OpenBundleFile(context.Background(),
		filepath.Join(r.RuntimeDir, file), serverless.OpenOptions{Unwrapper: unwrapper})
	if err != nil {
		return errorResult(err)
	}
	values := []any{}
	refs, _ := r.Action["refs"].([]any)
	for _, raw := range refs {
		ref, _ := raw.(string)
		v, err := b.Value(ref)
		if err != nil {
			values = append(values, errorResult(err))
		} else {
			values = append(values, value(v))
		}
	}
	return map[string]any{"subject": b.Subject, "values": values}
}
