// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Package fakegateway is a network gateway for tests (protocol.md 6.30):
// HTTPS with a throwaway self-signed certificate, a real composite identity
// key, a member statement signed by a real approver key, and a few demo
// values. Demo keys and values only; never deployed.
package fakegateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Approver is an approver key pair: Ed25519 and ML-DSA-65.
type Approver struct {
	edPriv ed25519.PrivateKey
	mlPriv *mldsa65.PrivateKey
	EdPub  []byte
	MLPub  []byte
}

// NewApprover is a fresh approver key.
func NewApprover() *Approver {
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	mlPub, mlPriv, _ := mldsa65.GenerateKey(rand.Reader)
	b, _ := mlPub.MarshalBinary()
	return &Approver{edPriv: edPriv, mlPriv: mlPriv, EdPub: edPub, MLPub: b}
}

// JSON is the public key as TSM_GROUP_APPROVERS lists it.
func (a *Approver) JSON() map[string]string {
	return map[string]string{
		"ed25519": base64.StdEncoding.EncodeToString(a.EdPub),
		"mlDsa65": base64.StdEncoding.EncodeToString(a.MLPub),
	}
}

func lp(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

// KeyID is the approver key's id.
func (a *Approver) KeyID() string {
	var b bytes.Buffer
	b.Write(lp([]byte("tsm-approver-key-v1")))
	b.Write(lp(a.EdPub))
	b.Write(lp(a.MLPub))
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:16])
}

// SignStatement signs a member statement tsm-groupmembers-v1 (its members
// group, version as a decimal, members and approvers as canonical JSON,
// written, writer).
func (a *Approver) SignStatement(group string, version int, members []map[string]string, written, writer string) map[string]any {
	const label = "tsm-groupmembers-v1"
	membersJSON := canonical(members)
	approvers := []string{a.KeyID()}
	approversJSON, _ := json.Marshal(approvers)
	var msg bytes.Buffer
	msg.Write(lp([]byte(label)))
	for _, s := range []string{group, itoa(version), membersJSON, string(approversJSON), written, writer} {
		msg.Write(lp([]byte(s)))
	}
	sig := make([]byte, mldsa65.SignatureSize)
	_ = mldsa65.SignTo(a.mlPriv, msg.Bytes(), []byte(label), true, sig)
	anyMembers := make([]any, len(members))
	for i, m := range members {
		mm := map[string]any{}
		for k, v := range m {
			mm[k] = v
		}
		anyMembers[i] = mm
	}
	return map[string]any{
		"group": group, "version": version, "members": anyMembers, "approvers": approvers,
		"written": written, "writer": writer,
		"signatures": []any{
			map[string]any{"alg": "ed25519", "keyId": a.KeyID(), "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(a.edPriv, msg.Bytes()))},
			map[string]any{"alg": "ml-dsa-65", "keyId": a.KeyID(), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
}

func itoa(i int) string { return big.NewInt(int64(i)).String() }

// canonical is the canonical JSON of a list of string maps (members sorted,
// no whitespace; the values here need no escaping beyond Go's).
func canonical(members []map[string]string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for j, k := range keys {
			if j > 0 {
				b.WriteByte(',')
			}
			kk, _ := json.Marshal(k)
			vv, _ := json.Marshal(m[k])
			b.Write(kk)
			b.WriteByte(':')
			b.Write(vv)
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')
	return b.String()
}

// Identity is a composite ML-DSA-65 + Ed25519 identity key.
type Identity struct {
	mlPriv *mldsa65.PrivateKey
	edPriv ed25519.PrivateKey
	Public []byte
}

// NewIdentity is a fresh identity key.
func NewIdentity() *Identity {
	mlPub, mlPriv, _ := mldsa65.GenerateKey(rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ml, _ := mlPub.MarshalBinary()
	return &Identity{mlPriv: mlPriv, edPriv: edPriv, Public: append(ml, edPub...)}
}

// Fingerprint is the SHA-256 hex of the public key, as a member statement
// names it.
func (k *Identity) Fingerprint() string {
	sum := sha256.Sum256(k.Public)
	return hex.EncodeToString(sum[:])
}

// Sign makes a composite signature of message under context.
func (k *Identity) Sign(message, context []byte) []byte {
	const label = "COMPSIG-MLDSA65-Ed25519-SHA512"
	digest := sha512.Sum512(message)
	m := append([]byte("CompositeAlgorithmSignatures2025"+label), byte(len(context)))
	m = append(append(m, context...), digest[:]...)
	sig := make([]byte, mldsa65.SignatureSize)
	_ = mldsa65.SignTo(k.mlPriv, m, []byte(label), true, sig)
	return append(sig, ed25519.Sign(k.edPriv, m)...)
}

// Value is a value the gateway serves.
type Value struct {
	Text     string
	Modified string
	Revision string
}

// Gateway is the fake gateway.
type Gateway struct {
	Server   *http.Server
	Listener net.Listener
	Identity *Identity
	Approver *Approver
	Group    string
	Subject  string
	// TLS is the SHA-256 hex of the served certificate.
	TLS string

	mu sync.Mutex
	// Values by `ref` or `ref#field`.
	Values map[string]Value
	// MemberState is the member's state in the statement (default active).
	MemberState string
	// SignOtherTLS signs sessions for another certificate.
	SignOtherTLS bool
	// Proofs are the proofs the sessions were opened with.
	Proofs []map[string]any
	// Sessions and ClientCalls count the requests.
	Sessions, ClientCalls int
	tokens                map[string]bool
	tlsConfig             *tls.Config
	port                  int
	closed                bool
}

// Start starts a gateway listening on address (e.g. 127.0.0.1:0 or
// 0.0.0.0:0 for a container to reach).
func Start(address string) (*Gateway, error) {
	cert, der, err := selfSigned()
	if err != nil {
		return nil, err
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	l, err := tls.Listen("tcp", address, config)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	g := &Gateway{
		Listener: l, Identity: NewIdentity(), Approver: NewApprover(), Group: "web-api",
		Subject: "aws:111122223333:fn-web-api", TLS: hex.EncodeToString(sum[:]),
		Values: map[string]Value{}, MemberState: "active", tokens: map[string]bool{},
		tlsConfig: config, port: l.Addr().(*net.TCPAddr).Port,
	}
	g.Server = &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	go g.Server.Serve(l)
	return g, nil
}

// Port is the port it listens on.
func (g *Gateway) Port() int { return g.port }

// Close stops it.
func (g *Gateway) Close() {
	g.mu.Lock()
	server := g.Server
	g.closed = true
	g.mu.Unlock()
	server.Close()
}

// Restart stops listening at once (the port refuses, every connection is
// closed), forgets every session and listens again on the same port with
// the same certificate after down: a member restarted in a rolling update
// (protocol.md 6.31). It returns at once.
func (g *Gateway) Restart(down time.Duration) {
	g.mu.Lock()
	server := g.Server
	g.tokens = map[string]bool{}
	g.mu.Unlock()
	server.Close()
	time.AfterFunc(down, func() {
		l, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", g.port), g.tlsConfig)
		if err != nil {
			return
		}
		next := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			l.Close()
			return
		}
		g.Server, g.Listener = next, l
		g.mu.Unlock()
		go next.Serve(l)
	})
}

// Forget forgets every session (a restart).
func (g *Gateway) Forget() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokens = map[string]bool{}
}

// Counts answers the sessions and client calls so far.
func (g *Gateway) Counts() (sessions, calls int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.Sessions, g.ClientCalls
}

func selfSigned() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake gateway"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost", "host.docker.internal"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der, nil
}

func lps(s string) []byte { return lp([]byte(s)) }

// ServeHTTP answers /v1/session and /v1/client.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	switch r.URL.Path {
	case "/v1/session":
		g.Sessions++
		proof, _ := req["proof"].(map[string]any)
		g.Proofs = append(g.Proofs, proof)
		nonce, _ := base64.StdEncoding.DecodeString(req["nonce"].(string))
		token := make([]byte, 24)
		_, _ = rand.Read(token)
		t := base64.RawURLEncoding.EncodeToString(token)
		g.tokens[t] = true
		signedTLS := g.TLS
		if g.SignOtherTLS {
			signedTLS = strings.Repeat("0", 64)
		}
		var msg bytes.Buffer
		msg.Write(nonce)
		msg.Write(lps(g.Subject))
		msg.Write(lps(t))
		msg.Write(lps(signedTLS))
		enc.Encode(map[string]any{
			"op": "gateway.session", "token": t,
			"expires":  time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			"subject":  g.Subject,
			"identity": base64.StdEncoding.EncodeToString(g.Identity.Public),
			"group": g.Approver.SignStatement(g.Group, 2, []map[string]string{
				{"device": "gw-1", "identity": g.Identity.Fingerprint(), "state": g.MemberState},
			}, "2026-12-24T10:00:00Z", "mbp"),
			"tls":       signedTLS,
			"signature": base64.StdEncoding.EncodeToString(g.Identity.Sign(msg.Bytes(), []byte("tsm-gateway-v1"))),
		})
	case "/v1/client":
		g.ClientCalls++
		if !g.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Tsm ")] {
			w.WriteHeader(http.StatusUnauthorized)
			enc.Encode(map[string]any{"op": "error", "kind": "denied", "message": "no session", "details": map[string]any{"reason": "session"}})
			return
		}
		if req["op"] == "get" {
			enc.Encode(g.value(req))
			return
		}
		refs, _ := req["refs"].([]any)
		results := make([]any, len(refs))
		for i, r := range refs {
			results[i] = g.value(r.(map[string]any))
		}
		enc.Encode(map[string]any{"op": "values", "id": 1, "results": results})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (g *Gateway) value(req map[string]any) map[string]any {
	key, _ := req["ref"].(string)
	if f, ok := req["field"].(string); ok {
		key += "#" + f
	}
	v, ok := g.Values[key]
	if !ok {
		return map[string]any{"op": "error", "kind": "denied", "message": "no grant", "details": map[string]any{"reason": "approval_needed"}}
	}
	return map[string]any{"op": "value", "id": 1, "value": v.Text, "encoding": "utf8",
		"version": map[string]any{"modified": v.Modified, "revision": v.Revision}}
}

// SetValue sets a value it serves.
func (g *Gateway) SetValue(key string, v Value) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Values[key] = v
}

// SetMemberState sets the member's state in the statement.
func (g *Gateway) SetMemberState(state string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.MemberState = state
}

// SetSignOtherTLS makes it sign sessions for another certificate.
func (g *Gateway) SetSignOtherTLS(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.SignOtherTLS = on
}

// ProofsSeen is a copy of the proofs the sessions were opened with.
func (g *Gateway) ProofsSeen() []map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]any(nil), g.Proofs...)
}
