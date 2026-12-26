// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"
	"github.com/al-the-bear/tom_secrets_clients/clients/go/serverless/internal/fakegateway"
)

// start runs a fake gateway (HTTPS, a real identity key, a real approver
// signature) and a client trusting trusted (default the gateway's
// approver).
func start(t *testing.T, trusted *fakegateway.Approver) (*serverless.GatewayClient, *fakegateway.Gateway) {
	t.Helper()
	g, err := fakegateway.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.SetValue("team/Api/Token", fakegateway.Value{Text: "demo-api-token", Modified: "2026-12-24T10:00:00Z", Revision: "r1"})
	g.SetValue("team/Db/Main#UserName", fakegateway.Value{Text: "demo-user", Modified: "2026-12-20T08:00:00Z", Revision: "r2"})
	if trusted == nil {
		trusted = g.Approver
	}
	keys, _ := json.Marshal([]any{trusted.JSON()})
	approvers, err := serverless.ParseApproverKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(_ context.Context, binding string) (map[string]any, error) {
		return map[string]any{"kind": "kubernetes", "jwt": "demo." + binding}, nil
	}
	c, err := serverless.NewGatewayClient(fmt.Sprintf("https://127.0.0.1:%d", g.Port()), "web-api", approvers, proof)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, g
}

func TestGatewaySessionValueKeptRefreshed(t *testing.T) {
	c, g := start(t, nil)
	ctx := context.Background()
	v, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Text() != "demo-api-token" || v.Version != "2026-12-24T10:00:00Z r1" || !v.IsText {
		t.Fatalf("value %q @%s", v.Text(), v.Version)
	}
	for _, shown := range []string{v.String(), fmt.Sprintf("%v %+v %#v %s", v, v, v, v)} {
		if strings.Contains(shown, "demo-api-token") {
			t.Fatalf("printing shows the value: %s", shown)
		}
	}
	if c.Subject() != "aws:111122223333:fn-web-api" {
		t.Fatalf("subject %q", c.Subject())
	}
	if jwt := g.ProofsSeen()[0]["jwt"].(string); len(jwt) != len("demo.")+64 {
		t.Fatalf("the proof's binding %q", jwt)
	}
	if _, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, calls := g.Counts(); calls != 1 {
		t.Fatalf("kept: %d calls", calls)
	}
	if _, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{Refresh: true}); err != nil {
		t.Fatal(err)
	}
	if sessions, calls := g.Counts(); calls != 2 || sessions != 1 {
		t.Fatalf("%d sessions, %d calls", sessions, calls)
	}
}

func TestGatewayGetManyValuesAndErrors(t *testing.T) {
	c, _ := start(t, nil)
	results, err := c.GetMany(context.Background(), []serverless.Ref{
		{Ref: "team/Db/Main", Field: "UserName"}, {Ref: "team/Other"},
	}, serverless.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Err != nil || results[0].Value.Text() != "demo-user" {
		t.Fatalf("first %v", results[0])
	}
	var e *serverless.Error
	if !errors.As(results[1].Err, &e) || e.Kind != "denied" || e.Reason != "approval_needed" {
		t.Fatalf("second %v", results[1].Err)
	}
	if _, err := c.Get(context.Background(), "team/Other", serverless.GetOptions{}); !errors.As(err, &e) || e.Reason != "approval_needed" {
		t.Fatalf("get %v", err)
	}
}

func TestGatewayRefusedByTheClient(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		setUp        func(*fakegateway.Gateway)
		stranger     bool
	}{
		{"a statement no trusted approver signed", "group", func(*fakegateway.Gateway) {}, true},
		{"a session signed for another certificate", "tls", func(g *fakegateway.Gateway) { g.SetSignOtherTLS(true) }, false},
		{"a removed member", "member", func(g *fakegateway.Gateway) { g.SetMemberState("removed") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var trusted *fakegateway.Approver
			if tc.stranger {
				trusted = fakegateway.NewApprover()
			}
			c, g := start(t, trusted)
			tc.setUp(g)
			_, err := c.Get(context.Background(), "team/Api/Token", serverless.GetOptions{})
			var e *serverless.Error
			if !errors.As(err, &e) || e.Kind != "session" || e.Reason != tc.reason {
				t.Fatalf("want session %s, got %v", tc.reason, err)
			}
			if _, calls := g.Counts(); calls != 0 {
				t.Fatal("a request after a refusal")
			}
		})
	}
}

func TestGatewayForgottenSessionOpenedAgain(t *testing.T) {
	c, g := start(t, nil)
	ctx := context.Background()
	if _, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	g.Forget()
	v, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{Refresh: true})
	if err != nil || v.Text() != "demo-api-token" {
		t.Fatalf("%v", err)
	}
	if sessions, _ := g.Counts(); sessions != 2 {
		t.Fatalf("%d sessions", sessions)
	}
}

func TestGatewayClientFromEnvironment(t *testing.T) {
	a := fakegateway.NewApprover()
	for _, keys := range []any{
		[]any{a.JSON()},
		[]any{map[string]any{"device": "mbp", "approverKey": a.JSON()}},
	} {
		data, _ := json.Marshal(keys)
		env := map[string]string{
			"TSM_GATEWAY": "https://gateway.internal:8443", "TSM_GATEWAY_GROUP": "web-api",
			"TSM_GROUP_APPROVERS": string(data), "TSM_GATEWAY_PROOF": "kubernetes",
		}
		c, err := serverless.GatewayClientFromEnvironment(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		if c.Group != "web-api" || c.Approvers[0].KeyID() != a.KeyID() {
			t.Fatal("from the environment")
		}
	}
	if _, err := serverless.GatewayClientFromEnvironment(func(k string) string {
		return map[string]string{"TSM_GATEWAY": "http://gateway.internal", "TSM_GATEWAY_GROUP": "g", "TSM_GROUP_APPROVERS": "[]"}[k]
	}); err == nil {
		t.Fatal("http:// or no keys taken")
	}
}

func TestGatewayRestartTriedAgain(t *testing.T) {
	c, g := start(t, nil)
	ctx := context.Background()
	if _, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	g.Restart(400 * time.Millisecond)
	// Kept through the restart: no request.
	if v, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{}); err != nil || v.Text() != "demo-api-token" {
		t.Fatalf("kept: %v", err)
	}
	started := time.Now()
	v, err := c.Get(ctx, "team/Db/Main", serverless.GetOptions{Field: "UserName"})
	if err != nil || v.Text() != "demo-user" {
		t.Fatalf("after the restart: %v", err)
	}
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond {
		t.Fatalf("answered after %v", elapsed)
	}
	// The restarted gateway forgot the session: opened again.
	if sessions, calls := g.Counts(); sessions != 2 || calls != 3 {
		t.Fatalf("%d sessions, %d calls", sessions, calls)
	}
}

func TestGatewayRetryWindowEnds(t *testing.T) {
	c, g := start(t, nil)
	ctx := context.Background()
	if _, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	g.Restart(time.Hour)
	c.RetryWindow = 300 * time.Millisecond
	started := time.Now()
	_, err := c.Get(ctx, "team/Api/Token", serverless.GetOptions{Refresh: true})
	var e *serverless.Error
	if !errors.As(err, &e) || e.Kind != "transport" {
		t.Fatalf("%v", err)
	}
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("transport after %v", elapsed)
	}
	// A cancelled context ends the waits at once.
	c.RetryWindow = serverless.DefaultRetryWindow
	cancelled, cancel := context.WithCancel(ctx)
	time.AfterFunc(100*time.Millisecond, cancel)
	started = time.Now()
	if _, err := c.Get(cancelled, "team/Api/Token", serverless.GetOptions{Refresh: true}); !errors.As(err, &e) || e.Kind != "transport" {
		t.Fatalf("%v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("cancelled after %v", elapsed)
	}
}
