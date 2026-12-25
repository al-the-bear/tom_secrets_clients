// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package extension

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"
	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless/internal/fakegateway"
)

// fakeRuntime is the Lambda Extensions API: it registers the extension,
// hands out the events queued in events (blocking on an empty queue), and
// records an init error.
type fakeRuntime struct {
	mu        sync.Mutex
	name      string
	events    chan string
	initError string
}

func (f *fakeRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/2020-01-01/extension/register":
		f.mu.Lock()
		f.name = r.Header.Get("Lambda-Extension-Name")
		f.mu.Unlock()
		w.Header().Set("Lambda-Extension-Identifier", "ext-1")
		io.WriteString(w, `{}`)
	case "/2020-01-01/extension/event/next":
		if r.Header.Get("Lambda-Extension-Identifier") != "ext-1" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case e := <-f.events:
			fmt.Fprintf(w, `{"eventType":%q}`, e)
		case <-r.Context().Done():
		}
	case "/2020-01-01/extension/init/error":
		f.mu.Lock()
		f.initError = r.Header.Get("Lambda-Extension-Function-Error-Type")
		f.mu.Unlock()
		io.WriteString(w, `{}`)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func get(t *testing.T, port, path, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+path, nil)
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestExtensionServesTheGatewaysValues(t *testing.T) {
	g, err := fakegateway.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.SetValue("team/Api/Token", fakegateway.Value{Text: "demo-api-token", Modified: "2026-12-24T10:00:00Z", Revision: "r1"})
	g.SetValue("team/Db/Main#UserName", fakegateway.Value{Text: "demo-user", Modified: "2026-12-20T08:00:00Z", Revision: "r2"})
	runtime := &fakeRuntime{events: make(chan string, 4)}
	api := httptest.NewServer(runtime)
	defer api.Close()
	keys, _ := json.Marshal([]any{g.Approver.JSON()})
	port := freePort(t)
	env := map[string]string{
		"TSM_LAMBDA_REFERENCES":  `["team/Api/Token","team/Db/Main#UserName"]`,
		"TSM_LAMBDA_PORT":        port,
		"AWS_SESSION_TOKEN":      "demo-session-token",
		"AWS_LAMBDA_RUNTIME_API": strings.TrimPrefix(api.URL, "http://"),
		"TSM_GATEWAY":            fmt.Sprintf("https://127.0.0.1:%d", g.Port()),
		"TSM_GATEWAY_GROUP":      "web-api",
		"TSM_GROUP_APPROVERS":    string(keys),
		"TSM_GATEWAY_PROOF":      "aws-sts",
		"AWS_ACCESS_KEY_ID":      "AKIADEMOFUNCTION0001",
		"AWS_SECRET_ACCESS_KEY":  "demo-secret",
	}
	lookup := func(k string) string { return env[k] }
	config, err := ConfigFromEnvironment(lookup)
	if err != nil {
		t.Fatal(err)
	}
	client, err := serverless.GatewayClientFromEnvironment(lookup)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	e := &Extension{Config: config, Source: GatewaySource{Client: client}, Log: &log}
	done := make(chan error, 1)
	go func() { done <- e.Run(context.Background()) }()

	// The function waits for the values; then reads them.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if resp, err := http.Get("http://127.0.0.1:" + port + "/health"); err == nil {
			var m map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&m)
			resp.Body.Close()
			if m["ready"] == true {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("not ready: %s", log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	runtime.mu.Lock()
	name := runtime.name
	runtime.mu.Unlock()
	if name != Name {
		t.Fatalf("registered as %q", name)
	}
	status, m := get(t, port, "/v1/value?ref=team/Api/Token", "demo-session-token")
	if status != 200 || m["value"] != "demo-api-token" || m["version"] != "2026-12-24T10:00:00Z r1" {
		t.Fatalf("%d %v", status, m)
	}
	status, m = get(t, port, "/v1/value?ref=team/Db/Main%23UserName", "demo-session-token")
	if status != 200 || m["value"] != "demo-user" {
		t.Fatalf("%d %v", status, m)
	}
	if status, _ := get(t, port, "/v1/values", "demo-session-token"); status != 200 {
		t.Fatal("values")
	}
	if status, _ := get(t, port, "/v1/value?ref=team/Api/Token", "wrong"); status != 403 {
		t.Fatalf("a wrong token: %d", status)
	}
	if status, _ := get(t, port, "/v1/value?ref=team/Other", "demo-session-token"); status != 404 {
		t.Fatalf("an unlisted reference: %d", status)
	}
	// The proof was an aws-sts proof bound to the session.
	if proof := g.ProofsSeen()[0]; proof["kind"] != "aws-sts" || proof["request"] == "" {
		t.Fatalf("proof %v", proof)
	}
	// One getMany at INIT, one get on refresh.
	if _, calls := g.Counts(); calls != 1 {
		t.Fatalf("%d calls at INIT", calls)
	}
	g.SetValue("team/Api/Token", fakegateway.Value{Text: "demo-api-token-2", Modified: "2026-12-24T11:00:00Z", Revision: "r3"})
	if _, m := get(t, port, "/v1/value?ref=team/Api/Token&refresh=1", "demo-session-token"); m["value"] != "demo-api-token-2" {
		t.Fatalf("refresh %v", m)
	}
	if strings.Contains(log.String(), "demo-api-token") {
		t.Fatal("the log shows a value")
	}
	runtime.events <- "INVOKE"
	runtime.events <- "SHUTDOWN"
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no end after SHUTDOWN")
	}
}

func TestExtensionReportsAnInitError(t *testing.T) {
	g, err := fakegateway.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	runtime := &fakeRuntime{events: make(chan string, 1)}
	api := httptest.NewServer(runtime)
	defer api.Close()
	keys, _ := json.Marshal([]any{g.Approver.JSON()})
	env := map[string]string{
		"TSM_LAMBDA_REFERENCES": "team/Ungranted", "TSM_LAMBDA_PORT": freePort(t),
		"TSM_LAMBDA_TOKEN": "t", "AWS_LAMBDA_RUNTIME_API": strings.TrimPrefix(api.URL, "http://"),
		"TSM_GATEWAY": fmt.Sprintf("https://127.0.0.1:%d", g.Port()), "TSM_GATEWAY_GROUP": "web-api",
		"TSM_GROUP_APPROVERS": string(keys), "TSM_GATEWAY_PROOF": "kubernetes",
		"TSM_GATEWAY_TOKEN_PATH": os.DevNull,
	}
	lookup := func(k string) string { return env[k] }
	config, _ := ConfigFromEnvironment(lookup)
	client, _ := serverless.GatewayClientFromEnvironment(lookup)
	e := &Extension{Config: config, Source: GatewaySource{Client: client}, Log: io.Discard}
	if err := e.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "approval_needed") {
		t.Fatalf("%v", err)
	}
	if runtime.initError != "Extension.TsmUnavailable" {
		t.Fatalf("init error %q", runtime.initError)
	}
}

func TestConfig(t *testing.T) {
	c, err := ConfigFromEnvironment(func(k string) string {
		return map[string]string{"TSM_LAMBDA_REFERENCES": " a/B, c/D#F ", "TSM_LAMBDA_TOKEN": "t", "TSM_BUNDLE": "secrets.tsmb"}[k]
	})
	if err != nil || len(c.Refs) != 2 || c.Refs[1] != "c/D#F" || c.Port != DefaultPort || c.Bundle != "/var/task/secrets.tsmb" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, env := range []map[string]string{
		{"TSM_LAMBDA_TOKEN": "t"},
		{"TSM_LAMBDA_REFERENCES": "a/B"},
	} {
		if _, err := ConfigFromEnvironment(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("taken: %v", env)
		}
	}
}
