// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The vectors tool/vectors_dart writes from the Dart implementation
// (protocol/vectors/serverless.json); tom_secrets_provider's tests check
// the same file against the Dart code.
func loadVectors(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../protocol/vectors/serverless.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := decodeJSON(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func b64(t *testing.T, s any) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCompositeVector(t *testing.T) {
	c := loadVectors(t)["composite"].(map[string]any)
	pk := b64(t, c["publicKey"])
	msg, _ := hex.DecodeString(c["messageHex"].(string))
	ctx := []byte(c["context"].(string))
	if !VerifyComposite(pk, msg, b64(t, c["signature"]), ctx) {
		t.Fatal("the composite signature does not verify")
	}
	for _, r := range c["refused"].([]any) {
		r := r.(map[string]any)
		if VerifyComposite(pk, msg, b64(t, r["signature"]), ctx) {
			t.Errorf("%s: verifies", r["name"])
		}
	}
	if VerifyComposite(pk, msg[1:], b64(t, c["signature"]), ctx) {
		t.Error("another message verifies")
	}
}

func approverOf(t *testing.T, m any) ApproverKey {
	t.Helper()
	data, _ := json.Marshal([]any{m})
	keys, err := ParseApproverKeys(data)
	if err != nil {
		t.Fatal(err)
	}
	return keys[0]
}

func TestApproverAndStatementVectors(t *testing.T) {
	v := loadVectors(t)
	approver := approverOf(t, v["approver"])
	if got := approver.KeyID(); got != v["approver"].(map[string]any)["keyId"] {
		t.Fatalf("key id %s", got)
	}
	g := v["groupMembers"].(map[string]any)
	statement := g["statement"].(map[string]any)
	bytes, err := signedBytes(groupMembersLabel, groupMembersFields, statement)
	if err != nil || hex.EncodeToString(bytes) != g["signedBytesHex"] {
		t.Fatalf("signed bytes differ: %v", err)
	}
	if !signedByApprover(groupMembersLabel, groupMembersFields, statement, []ApproverKey{approver}) {
		t.Fatal("the statement is not taken as the approver's")
	}
	stranger := approverOf(t, v["stranger"])
	if signedByApprover(groupMembersLabel, groupMembersFields, statement, []ApproverKey{stranger}) {
		t.Fatal("the statement is taken as the stranger's")
	}
	// The wrapped form of TSM_GROUP_APPROVERS reads the same key.
	wrapped, _ := json.Marshal([]any{map[string]any{"device": "mbp", "approverKey": v["approver"]}})
	keys, err := ParseApproverKeys(wrapped)
	if err != nil || keys[0].KeyID() != approver.KeyID() {
		t.Fatal("the {device, approverKey} form")
	}
}

func TestGatewaySessionVectors(t *testing.T) {
	v := loadVectors(t)
	g := v["gateway"].(map[string]any)
	nonce := b64(t, g["nonce"])
	if Binding(g["group"].(string), nonce) != g["binding"] {
		t.Fatal("the binding differs")
	}
	now, _ := time.Parse(time.RFC3339, g["now"].(string))
	approvers := []ApproverKey{approverOf(t, v["approver"])}
	for _, raw := range g["sessions"].([]any) {
		c := raw.(map[string]any)
		t.Run(c["name"].(string), func(t *testing.T) {
			s, err := CheckSession(c["answer"].(map[string]any), nonce, g["group"].(string), approvers, g["tls"].(string), now)
			if c["outcome"] == "ok" {
				if err != nil || s.Member != "web-api-gw1" || s.Subject == "" {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) || e.Kind != "session" || e.Reason != c["outcome"] {
				t.Fatalf("want %v, got %v", c["outcome"], err)
			}
		})
	}
}

func TestAWSProofVector(t *testing.T) {
	a := loadVectors(t)["awsProof"].(map[string]any)
	now, _ := time.Parse(time.RFC3339, a["now"].(string))
	proof := awsIdentityProof(AWSCredentials{
		AccessKeyID:     a["accessKeyId"].(string),
		SecretAccessKey: a["secretAccessKey"].(string),
		SessionToken:    a["sessionToken"].(string),
	}, a["serverId"].(string), a["region"].(string), a["nonce"].(string), now)
	data, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := decodeJSON(data, &got); err != nil {
		t.Fatal(err)
	}
	want := a["headers"].(map[string]any)
	headers := got["headers"].(map[string]any)
	if len(headers) != len(want) {
		t.Fatalf("headers %v, want %v", headers, want)
	}
	for k, w := range want {
		if headers[k] != w {
			t.Errorf("%s = %v, want %v", k, headers[k], w)
		}
	}
	if got["url"] != a["url"] || got["body"] != a["body"] || got["method"] != "POST" {
		t.Errorf("request %v", got)
	}
	// A fresh proof carries a fresh nonce.
	p1 := AWSIdentityProof(AWSCredentials{AccessKeyID: "A", SecretAccessKey: "S"}, "x", "us-east-1", now)
	p2 := AWSIdentityProof(AWSCredentials{AccessKeyID: "A", SecretAccessKey: "S"}, "x", "us-east-1", now)
	if p1 == p2 {
		t.Error("two proofs of one second are the same")
	}
}

// fakeKMS answers each provider's unwrap for the bundle vector it is given,
// only for the credential allowed and the binding of the vector.
type fakeKMS struct {
	t        *testing.T
	vector   map[string]any
	allowed  string
	identity string // the token the identity endpoints hand out
	bindings []string
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	auth := r.Header.Get("Authorization")
	fake := f.vector["fake"].(map[string]any)
	binding := f.vector["binding"].(string)
	deny := func(status int) { w.WriteHeader(status); io.WriteString(w, `{"error":"denied"}`) }
	switch {
	case strings.HasPrefix(r.URL.Path, "/computeMetadata/"):
		io.WriteString(w, `{"access_token":"`+f.identity+`","expires_in":3600}`)
	case r.URL.Path == "/identity":
		io.WriteString(w, `{"access_token":"`+f.identity+`","expires_in":"3600"}`)
	case f.vector["provider"] == "aws":
		if !strings.Contains(auth, "Credential="+f.allowed+"/") || r.Header.Get("X-Amz-Target") != "TrentService.Decrypt" {
			deny(400)
			return
		}
		ec := req["EncryptionContext"].(map[string]any)["tom-data-key"].(string)
		f.bindings = append(f.bindings, ec)
		if ec != binding {
			deny(400)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Plaintext": fake["dataKey"]})
	case f.vector["provider"] == "gcp":
		if auth != "Bearer "+f.allowed || !strings.HasSuffix(r.URL.Path, ":decrypt") {
			deny(403)
			return
		}
		aad, _ := base64.StdEncoding.DecodeString(req["additionalAuthenticatedData"].(string))
		f.bindings = append(f.bindings, string(aad))
		if string(aad) != binding {
			deny(400)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"plaintext": fake["dataKey"]})
	default:
		version := fake["version"].(string)
		if auth != "Bearer "+f.allowed || r.URL.Path != "/keys/tsm-bundle/"+version+"/unwrapkey" ||
			req["value"] != fake["vaultValue"] || r.URL.Query().Get("api-version") != "7.4" {
			deny(403)
			return
		}
		f.bindings = append(f.bindings, binding)
		json.NewEncoder(w).Encode(map[string]any{"kid": "k", "value": fake["frame"]})
	}
}

func TestBundleVectors(t *testing.T) {
	for _, raw := range loadVectors(t)["bundles"].([]any) {
		v := raw.(map[string]any)
		t.Run(v["provider"].(string), func(t *testing.T) {
			kms := &fakeKMS{t: t, vector: v, allowed: "function-role", identity: "function-role"}
			server := httptest.NewServer(kms)
			defer server.Close()
			env := map[string]string{
				"AWS_ACCESS_KEY_ID":     "function-role",
				"AWS_SECRET_ACCESS_KEY": "demo-secret",
				"AWS_SESSION_TOKEN":     "demo-session",
				"GCE_METADATA_HOST":     strings.TrimPrefix(server.URL, "http://"),
				"IDENTITY_ENDPOINT":     server.URL + "/identity",
				"IDENTITY_HEADER":       "demo-header",
			}
			unwrapper := &KMSUnwrapper{
				Env:           func(k string) string { return env[k] },
				AWSEndpoint:   server.URL + "/",
				GCPEndpoint:   server.URL + "/",
				AzureEndpoint: server.URL,
			}
			now, _ := time.Parse(time.RFC3339, v["now"].(string))
			b, err := OpenBundle(context.Background(), b64(t, v["bundle"]), OpenOptions{Unwrapper: unwrapper, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if len(kms.bindings) != 1 || kms.bindings[0] != v["binding"] {
				t.Fatalf("unwraps %v", kms.bindings)
			}
			if b.Subject != v["subject"] {
				t.Fatalf("subject %q", b.Subject)
			}
			for _, raw := range v["values"].([]any) {
				want := raw.(map[string]any)
				got, err := b.Value(want["ref"].(string))
				if err != nil {
					t.Fatal(err)
				}
				if got.Version != want["version"] {
					t.Errorf("version %s", got.Version)
				}
				if want["encoding"] == "base64" {
					if got.IsText || base64.StdEncoding.EncodeToString(got.Bytes()) != want["value"] {
						t.Error("the binary value")
					}
				} else if !got.IsText || got.Text() != want["value"] {
					t.Error("the text value")
				}
				if strings.Contains(got.String(), got.Text()) {
					t.Error("String shows the value")
				}
			}
			if _, err := b.Value("team/Other"); !isKind(err, "missing") {
				t.Errorf("missing: %v", err)
			}
			if _, err := OpenBundle(context.Background(), b64(t, v["changed"]), OpenOptions{Unwrapper: unwrapper, Now: now}); !isKind(err, "sealed") {
				t.Errorf("changed: %v", err)
			}
			after, _ := time.Parse(time.RFC3339, v["afterExpiry"].(string))
			if _, err := OpenBundle(context.Background(), b64(t, v["bundle"]), OpenOptions{Unwrapper: unwrapper, Now: after}); !isKind(err, "expired") {
				t.Errorf("expired: %v", err)
			}
			// Another identity: the KMS refuses it.
			kms.allowed = "another-role"
			if _, err := OpenBundle(context.Background(), b64(t, v["bundle"]), OpenOptions{Unwrapper: unwrapper, Now: now}); !isKind(err, "kms") {
				t.Errorf("another identity: %v", err)
			}
		})
	}
}

func isKind(err error, kind string) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == kind
}

func TestRefusedHeaders(t *testing.T) {
	data, err := os.ReadFile("../../../protocol/vectors/workloads.json")
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	if err := decodeJSON(data, &w); err != nil {
		t.Fatal(err)
	}
	bundle := w["bundle"].(map[string]any)
	header, _ := hex.DecodeString(bundle["headerHex"].(string))
	h, err := ReadBundleHeader(append(header, make([]byte, 32)...))
	if err != nil {
		t.Fatal(err)
	}
	if h.DataKeyID() != "tsm-bundle:"+bundle["parsed"].(map[string]any)["header"].(map[string]any)["id"].(string) {
		t.Error("the data key id")
	}
	for _, raw := range w["refusedHeaders"].([]any) {
		r := raw.(map[string]any)
		b, _ := hex.DecodeString(r["hex"].(string))
		if !strings.Contains(string(b), "tsm-bundle") {
			continue // sealed state (6.31), another format
		}
		if _, err := ReadBundleHeader(b); !isKind(err, "format") {
			t.Errorf("%v: %v", r["why"], err)
		}
	}
}
