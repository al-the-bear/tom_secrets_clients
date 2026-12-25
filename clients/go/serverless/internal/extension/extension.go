// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Package extension is the AWS Lambda extension tsm-lambda-extension: it
// registers with the Lambda Extensions API, reads the function's secrets
// once at INIT (from the group's network gateway or a deploy bundle), and
// serves them to the function on 127.0.0.1 until SHUTDOWN.
package extension

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"
)

// Name is the extension's name: the file name under /opt/extensions.
const Name = "tsm-lambda-extension"

// DefaultPort is the port it serves on unless TSM_LAMBDA_PORT names one.
const DefaultPort = "2774"

// TokenHeader carries the token a function proves itself with.
const TokenHeader = "X-Tsm-Token"

// Config is what the extension reads from the function's environment.
type Config struct {
	// Refs are TSM_LAMBDA_REFERENCES: the references the function reads,
	// `<tsm reference>[#<field>]`, comma-separated or a JSON array.
	Refs []string
	// Bundle is TSM_BUNDLE: a deploy bundle (relative to LAMBDA_TASK_ROOT);
	// empty: the gateway (TSM_GATEWAY, TSM_GATEWAY_GROUP,
	// TSM_GROUP_APPROVERS).
	Bundle string
	// Port is TSM_LAMBDA_PORT (default 2774).
	Port string
	// Token is TSM_LAMBDA_TOKEN, else AWS_SESSION_TOKEN (which Lambda gives
	// the function and its extensions alike): a request without it in
	// X-Tsm-Token is refused.
	Token string
	// RuntimeAPI is AWS_LAMBDA_RUNTIME_API.
	RuntimeAPI string
}

// ConfigFromEnvironment reads the configuration; an error names what is
// missing.
func ConfigFromEnvironment(env func(string) string) (Config, error) {
	c := Config{Port: env("TSM_LAMBDA_PORT"), Token: env("TSM_LAMBDA_TOKEN"), RuntimeAPI: env("AWS_LAMBDA_RUNTIME_API")}
	if c.Port == "" {
		c.Port = DefaultPort
	}
	if c.Token == "" {
		c.Token = env("AWS_SESSION_TOKEN")
	}
	if c.Token == "" {
		return c, errors.New("no token to serve under: set TSM_LAMBDA_TOKEN (or run where AWS_SESSION_TOKEN is set)")
	}
	refs := strings.TrimSpace(env("TSM_LAMBDA_REFERENCES"))
	if strings.HasPrefix(refs, "[") {
		if err := json.Unmarshal([]byte(refs), &c.Refs); err != nil {
			return c, fmt.Errorf("TSM_LAMBDA_REFERENCES is not a JSON array of strings: %v", err)
		}
	} else {
		for _, r := range strings.Split(refs, ",") {
			if r = strings.TrimSpace(r); r != "" {
				c.Refs = append(c.Refs, r)
			}
		}
	}
	if len(c.Refs) == 0 {
		return c, errors.New("TSM_LAMBDA_REFERENCES names no reference")
	}
	if b := env("TSM_BUNDLE"); b != "" {
		// Why: Lambda runs on Linux; its task root is a POSIX path wherever
		// the extension is built or tested.
		if !path.IsAbs(b) {
			root := env("LAMBDA_TASK_ROOT")
			if root == "" {
				root = "/var/task"
			}
			b = path.Join(root, b)
		}
		c.Bundle = b
	}
	return c, nil
}

// splitRef splits `<ref>#<field>` (the field after the last #).
func splitRef(r string) serverless.Ref {
	if i := strings.LastIndex(r, "#"); i > 0 {
		return serverless.Ref{Ref: r[:i], Field: r[i+1:]}
	}
	return serverless.Ref{Ref: r}
}

// Source reads the values.
type Source interface {
	// Fetch reads every reference (one request where it can).
	Fetch(ctx context.Context, refs []string) (map[string]*serverless.Value, error)
	// Refresh reads one reference again; a bundle cannot (its values were
	// fixed at deploy) and answers the one it holds.
	Refresh(ctx context.Context, ref string) (*serverless.Value, error)
}

// GatewaySource reads through a gateway client.
type GatewaySource struct{ Client *serverless.GatewayClient }

// Fetch reads refs in one getMany; any refusal fails the whole fetch.
func (s GatewaySource) Fetch(ctx context.Context, refs []string) (map[string]*serverless.Value, error) {
	list := make([]serverless.Ref, len(refs))
	for i, r := range refs {
		list[i] = splitRef(r)
	}
	results, err := s.Client.GetMany(ctx, list, serverless.GetOptions{})
	if err != nil {
		return nil, err
	}
	out := map[string]*serverless.Value{}
	for i, r := range results {
		if r.Err != nil {
			return nil, fmt.Errorf("%s: %w", refs[i], r.Err)
		}
		out[refs[i]] = r.Value
	}
	return out, nil
}

// Refresh reads ref again.
func (s GatewaySource) Refresh(ctx context.Context, ref string) (*serverless.Value, error) {
	r := splitRef(ref)
	return s.Client.Get(ctx, r.Ref, serverless.GetOptions{Field: r.Field, Refresh: true})
}

// BundleSource reads a deploy bundle, opened once.
type BundleSource struct {
	Path string
	Opts serverless.OpenOptions
	b    *serverless.Bundle
}

// Fetch opens the bundle and takes refs from it; one it lacks fails it.
func (s *BundleSource) Fetch(ctx context.Context, refs []string) (map[string]*serverless.Value, error) {
	b, err := serverless.OpenBundleFile(ctx, s.Path, s.Opts)
	if err != nil {
		return nil, err
	}
	s.b = b
	out := map[string]*serverless.Value{}
	for _, r := range refs {
		v, err := b.Value(r)
		if err != nil {
			return nil, err
		}
		out[r] = v
	}
	return out, nil
}

// Refresh answers the value the bundle holds.
func (s *BundleSource) Refresh(_ context.Context, ref string) (*serverless.Value, error) {
	return s.b.Value(ref)
}

// Extension is one run of the extension.
type Extension struct {
	Config Config
	Source Source
	// Started is when the process started (for the ready line).
	Started time.Time
	// Log receives the extension's lines (default stderr).
	Log io.Writer
	// HTTP sends the Extensions API's requests (default no timeout: next
	// blocks until the next event).
	HTTP *http.Client

	mu       sync.Mutex
	ready    chan struct{}
	values   map[string]*serverless.Value
	fetchErr error
	id       string
	server   *http.Server
	// ReadyAfter is how long INIT took until the values were held.
	ReadyAfter time.Duration
}

func (e *Extension) logf(format string, args ...any) {
	w := e.Log
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, Name+": "+format+"\n", args...)
}

func (e *Extension) client() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return &http.Client{}
}

func (e *Extension) api(path string) string {
	return "http://" + e.Config.RuntimeAPI + "/2020-01-01/extension" + path
}

// Run registers, serves on 127.0.0.1, fetches the values, and follows the
// events until SHUTDOWN (or ctx ends). A fetch that fails is reported as an
// init error, which fails the function's INIT.
func (e *Extension) Run(ctx context.Context) error {
	if e.Started.IsZero() {
		e.Started = time.Now()
	}
	e.ready = make(chan struct{})
	if err := e.register(ctx); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+e.Config.Port)
	if err != nil {
		e.initError(ctx, "Extension.TsmListen", err)
		return err
	}
	e.server = &http.Server{Handler: http.HandlerFunc(e.serve), ReadHeaderTimeout: 5 * time.Second}
	go e.server.Serve(listener)
	defer e.server.Close()

	fetchStarted := time.Now()
	values, err := e.Source.Fetch(ctx, e.Config.Refs)
	fetched := time.Since(fetchStarted)
	e.mu.Lock()
	e.values, e.fetchErr = values, err
	e.ReadyAfter = time.Since(e.Started)
	e.mu.Unlock()
	close(e.ready)
	if err != nil {
		e.logf("the secrets were not read: %v", err)
		e.initError(ctx, "Extension.TsmUnavailable", err)
		return err
	}
	e.logf("ready: %d values in %.1f ms (read in %.1f ms), serving on 127.0.0.1:%s", len(values),
		ms(e.ReadyAfter), ms(fetched), e.Config.Port)
	for {
		event, err := e.next(ctx)
		if err != nil {
			return err
		}
		if event == "SHUTDOWN" {
			return nil
		}
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func (e *Extension) register(ctx context.Context) error {
	body, _ := json.Marshal(map[string]any{"events": []string{"INVOKE", "SHUTDOWN"}})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.api("/register"), bytes.NewReader(body))
	req.Header.Set("Lambda-Extension-Name", Name)
	resp, err := e.client().Do(req)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("register: %s", resp.Status)
	}
	e.id = resp.Header.Get("Lambda-Extension-Identifier")
	return nil
}

func (e *Extension) next(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.api("/event/next"), nil)
	req.Header.Set("Lambda-Extension-Identifier", e.id)
	resp, err := e.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("next event: %w", err)
	}
	defer resp.Body.Close()
	var event struct {
		EventType string `json:"eventType"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&event); err != nil {
		return "", fmt.Errorf("next event: %w", err)
	}
	return event.EventType, nil
}

func (e *Extension) initError(ctx context.Context, kind string, cause error) {
	body, _ := json.Marshal(map[string]any{"errorMessage": cause.Error(), "errorType": kind})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.api("/init/error"), bytes.NewReader(body))
	req.Header.Set("Lambda-Extension-Identifier", e.id)
	req.Header.Set("Lambda-Extension-Function-Error-Type", kind)
	if resp, err := e.client().Do(req); err == nil {
		resp.Body.Close()
	}
}

// valueJSON is how a value is served: never logged.
func valueJSON(ref string, v *serverless.Value) map[string]any {
	m := map[string]any{"ref": ref, "version": v.Version}
	if v.IsText {
		m["value"], m["encoding"] = v.Text(), "utf8"
	} else {
		m["value"], m["encoding"] = base64.StdEncoding.EncodeToString(v.Bytes()), "base64"
	}
	return m
}

// serve answers the function:
//
//	GET /health                          {"ready": bool}, no token
//	GET /v1/value?ref=<ref>[&refresh=1]  {ref, value, encoding, version}
//	GET /v1/values                       {"values": [...]}
//
// The value requests need the token in X-Tsm-Token and wait for INIT's
// fetch; only the references of TSM_LAMBDA_REFERENCES are served.
func (e *Extension) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Method != http.MethodGet {
		reply(http.StatusMethodNotAllowed, map[string]any{"error": "GET only"})
		return
	}
	if r.URL.Path == "/health" {
		select {
		case <-e.ready:
			e.mu.Lock()
			ok := e.fetchErr == nil
			e.mu.Unlock()
			reply(http.StatusOK, map[string]any{"ready": ok})
		default:
			reply(http.StatusOK, map[string]any{"ready": false})
		}
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(TokenHeader)), []byte(e.Config.Token)) != 1 {
		reply(http.StatusForbidden, map[string]any{"error": "the token in " + TokenHeader + " is missing or wrong"})
		return
	}
	select {
	case <-e.ready:
	case <-r.Context().Done():
		return
	}
	e.mu.Lock()
	fetchErr := e.fetchErr
	values := make(map[string]*serverless.Value, len(e.values))
	for k, v := range e.values {
		values[k] = v
	}
	e.mu.Unlock()
	if fetchErr != nil {
		reply(http.StatusServiceUnavailable, map[string]any{"error": fetchErr.Error()})
		return
	}
	switch r.URL.Path {
	case "/v1/values":
		list := make([]any, 0, len(e.Config.Refs))
		for _, ref := range e.Config.Refs {
			list = append(list, valueJSON(ref, values[ref]))
		}
		reply(http.StatusOK, map[string]any{"values": list})
	case "/v1/value":
		ref := r.URL.Query().Get("ref")
		v, ok := values[ref]
		if !ok {
			reply(http.StatusNotFound, map[string]any{"error": "not one of TSM_LAMBDA_REFERENCES: " + ref})
			return
		}
		if q := r.URL.Query().Get("refresh"); q == "1" || q == "true" {
			fresh, err := e.Source.Refresh(r.Context(), ref)
			if err != nil {
				reply(http.StatusBadGateway, map[string]any{"error": err.Error()})
				return
			}
			e.mu.Lock()
			e.values[ref] = fresh
			e.mu.Unlock()
			v = fresh
		}
		reply(http.StatusOK, valueJSON(ref, v))
	default:
		reply(http.StatusNotFound, map[string]any{"error": "no such path"})
	}
}
