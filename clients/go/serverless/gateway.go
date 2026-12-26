// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// DefaultRetryWindow is the RetryWindow NewGatewayClient gives a client
// (protocol.md 6.31 retryWindowMs).
const DefaultRetryWindow = 10 * time.Second

// Value is a value read through the gateway or from a bundle: its bytes,
// whether it is text, and the entry's version (`<modified> <revision>`).
// Printing it never shows the value.
type Value struct {
	bytes   []byte
	IsText  bool
	Version string
}

// Text is the value as text (a binary value as its bytes read as UTF-8).
func (v *Value) Text() string { return string(v.bytes) }

// Bytes is a copy of the value's bytes.
func (v *Value) Bytes() []byte { return append([]byte(nil), v.bytes...) }

// String never shows the value.
func (v *Value) String() string { return "serverless.Value(@" + v.Version + ")" }

// GoString never shows the value.
func (v *Value) GoString() string { return v.String() }

// Format never shows the value, in any verb.
func (v *Value) Format(f fmt.State, _ rune) { io.WriteString(f, v.String()) }

// MarshalJSON never shows the value.
func (v *Value) MarshalJSON() ([]byte, error) { return json.Marshal(v.String()) }

// Ref is one reference of a GetMany: the tsm reference and, when it names
// one, the field (default the reference's own or Password).
type Ref struct {
	Ref   string
	Field string
}

func (r Ref) key() string {
	if r.Field == "" {
		return r.Ref
	}
	return r.Ref + "#" + r.Field
}

// Result is one answer of a GetMany: a value or, in its place, an error.
type Result struct {
	Value *Value
	Err   error
}

// GatewayClient is a function's client of a network gateway (protocol.md
// 6.30, L-B). It opens a session with Proof, takes it only when one of
// Approvers signed the member statement naming the answering member and
// that member signed it for the TLS certificate the connection shows, and
// then reads values; the connection takes no other certificate from then
// on. The session is opened again when it ends or the gateway forgot it.
// A request whose connection is refused, reset or closed before an answer
// is tried again within RetryWindow (a gateway member restarted in a
// rolling update fails no call); the session and the values kept survive
// it. Values are kept per process with their versions until a refresh or
// Clear. Safe for concurrent use.
type GatewayClient struct {
	URL       *url.URL
	Group     string
	Approvers []ApproverKey
	Proof     Proof
	// Timeout bounds one call (default 30 s).
	Timeout time.Duration
	// RetryWindow is how long a request whose connection is refused, reset
	// or closed before an answer is tried again, counted from its first
	// failure (protocol.md 6.31 retryWindowMs; never for an HTTP status).
	// The waits start at 100 ms and double up to a second; a cancelled
	// context ends them at once. NewGatewayClient (and so
	// GatewayClientFromEnvironment) sets [DefaultRetryWindow], 10 seconds;
	// 0 never tries again.
	RetryWindow time.Duration
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu      sync.Mutex
	session *Session
	// pin is the certificate hash new connections must show; empty before
	// a session (read by the TLS check, which runs while mu is held).
	pin    atomic.Pointer[string]
	http   *http.Client
	values map[string]*Value
}

// NewGatewayClient is a client of the gateway at gateway (https://host:port)
// serving group.
func NewGatewayClient(gateway, group string, approvers []ApproverKey, proof Proof) (*GatewayClient, error) {
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errorf("malformed", "", "the gateway is https://host:port, not %q", gateway)
	}
	if group == "" || len(approvers) == 0 || proof == nil {
		return nil, errorf("malformed", "", "a gateway client needs its group, the approver keys and a proof")
	}
	return &GatewayClient{URL: u, Group: group, Approvers: approvers, Proof: proof, RetryWindow: DefaultRetryWindow}, nil
}

// GatewayClientFromEnvironment is a client from env (nil: the process's):
// TSM_GATEWAY (https://host:port), TSM_GATEWAY_GROUP, TSM_GROUP_APPROVERS
// (the group's approver keys as `tsm groups bundle` prints them), the proof
// from ProofFromEnvironment.
func GatewayClientFromEnvironment(env func(string) string) (*GatewayClient, error) {
	if env == nil {
		env = os.Getenv
	}
	gateway, group, keys := env("TSM_GATEWAY"), env("TSM_GATEWAY_GROUP"), env("TSM_GROUP_APPROVERS")
	if gateway == "" || group == "" || keys == "" {
		return nil, errorf("malformed", "", "TSM_GATEWAY (https), TSM_GATEWAY_GROUP and TSM_GROUP_APPROVERS name the gateway, its group and the group's approver keys")
	}
	approvers, err := ParseApproverKeys([]byte(keys))
	if err != nil {
		return nil, err
	}
	return NewGatewayClient(gateway, group, approvers, ProofFromEnvironment("", env, nil))
}

func (c *GatewayClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *GatewayClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

func (c *GatewayClient) pinned() string {
	if p := c.pin.Load(); p != nil {
		return *p
	}
	return ""
}

// client is the HTTP client: no root is trusted; every certificate comes to
// the check, where once a session is open a new connection must show the
// one the member signed. The session's own connection showed it (its hash
// is what was checked), so it is kept. Called with mu held.
func (c *GatewayClient) client() *http.Client {
	if c.http != nil {
		return c.http
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Why: the gateway's certificate is self-signed or private; it
			// is checked by its hash, which the member signs.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				pinned := c.pinned()
				if pinned == "" {
					return nil
				}
				if len(cs.PeerCertificates) == 0 || certificateHash(cs.PeerCertificates[0].Raw) != pinned {
					return errors.New("the gateway's certificate is not the one its member signed")
				}
				return nil
			},
		},
	}
	c.http = &http.Client{Transport: transport, Timeout: c.timeout()}
	return c.http
}

func certificateHash(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

const (
	firstRetryWait = 100 * time.Millisecond
	maxRetryWait   = time.Second
)

// post is postOnce, tried again while the connection is refused, reset or
// closed before an answer (never for an HTTP status) until RetryWindow has
// passed since the first failure, waiting 100 ms, then twice as long each
// time up to a second, never past the window's end; after the last wait it
// is tried once more (protocol.md 6.31). A cancelled or expired ctx ends
// the waits at once. The session and the values kept are left as they are.
func (c *GatewayClient) post(ctx context.Context, client *http.Client, path string, body map[string]any, token string) (map[string]any, string, error) {
	var deadline time.Time
	wait := firstRetryWait
	for {
		answer, hash, err := c.postOnce(ctx, client, path, body, token)
		var d *droppedError
		if !errors.As(err, &d) {
			return answer, hash, err
		}
		failed := errorf("transport", "", "the gateway cannot be reached: %v", d.cause)
		now := time.Now()
		if deadline.IsZero() {
			deadline = now.Add(c.RetryWindow)
		}
		left := deadline.Sub(now)
		if left <= 0 || ctx.Err() != nil {
			return nil, "", failed
		}
		timer := time.NewTimer(min(wait, left))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, "", failed
		case <-timer.C:
		}
		wait = min(2*wait, maxRetryWait)
	}
}

// droppedError is a POST whose connection was refused, reset or closed
// before an answer: tried again.
type droppedError struct{ cause error }

func (e *droppedError) Error() string { return e.cause.Error() }

// dropped says whether err is a connection refused, reset or closed before
// an answer: not a timeout, a cancelled context, a name that does not
// resolve or a certificate the check refused.
func dropped(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(err.Error(), "server closed idle connection")
}

func (c *GatewayClient) postOnce(ctx context.Context, client *http.Client, path string, body map[string]any, token string) (map[string]any, string, error) {
	data, _ := json.Marshal(body)
	target := *c.URL
	target.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(data))
	if err != nil {
		return nil, "", errorf("transport", "", "%v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Tsm "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		if dropped(err) {
			return nil, "", &droppedError{err}
		}
		return nil, "", errorf("transport", "", "the gateway cannot be reached: %v", err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		if dropped(err) {
			return nil, "", &droppedError{err}
		}
		return nil, "", errorf("transport", "", "the gateway's answer: %v", err)
	}
	var answer map[string]any
	if decodeJSON(text, &answer) != nil || answer == nil {
		return nil, "", errorf("transport", "", "the gateway answered no object (%d)", resp.StatusCode)
	}
	hash := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		hash = certificateHash(resp.TLS.PeerCertificates[0].Raw)
	}
	return answer, hash, nil
}

func failure(m map[string]any) *Error {
	kind, _ := m["kind"].(string)
	if kind == "" {
		kind = "internal"
	}
	message, _ := m["message"].(string)
	if message == "" {
		message = "the gateway refused"
	}
	reason := ""
	if d, ok := m["details"].(map[string]any); ok {
		reason, _ = d["reason"].(string)
	}
	return &Error{Kind: kind, Reason: reason, Message: message}
}

// OpenSession opens a session (again) and answers it after the check.
func (c *GatewayClient) OpenSession(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.openSession(ctx)
}

func (c *GatewayClient) openSession(ctx context.Context) (*Session, error) {
	c.session = nil
	c.pin.Store(nil)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errorf("internal", "", "no random nonce: %v", err)
	}
	proof, err := c.Proof(ctx, Binding(c.Group, nonce))
	if err != nil {
		return nil, err
	}
	answer, tlsHash, err := c.post(ctx, c.client(), "/v1/session", map[string]any{
		"op": "gateway.auth", "proof": proof, "nonce": base64.StdEncoding.EncodeToString(nonce),
	}, "")
	if err != nil {
		return nil, err
	}
	if answer["op"] == "error" {
		return nil, failure(answer)
	}
	session, err := CheckSession(answer, nonce, c.Group, c.Approvers, tlsHash, c.now())
	if err != nil {
		// Connections of a gateway that failed the check are not kept.
		c.http.CloseIdleConnections()
		return nil, err
	}
	c.session = session
	c.pin.Store(&tlsHash)
	return session, nil
}

// Subject is the open session's subject, or empty.
func (c *GatewayClient) Subject() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return ""
	}
	return c.session.Subject
}

func (c *GatewayClient) call(ctx context.Context, request map[string]any) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || !c.session.Expires.After(c.now().Add(30*time.Second)) {
		if _, err := c.openSession(ctx); err != nil {
			return nil, err
		}
	}
	answer, tlsHash, err := c.post(ctx, c.client(), "/v1/client", request, c.session.Token)
	if err == nil && answer["op"] == "error" {
		if d, ok := answer["details"].(map[string]any); ok && d["reason"] == "session" {
			// The gateway restarted or forgot it: once more with a new one.
			if _, err := c.openSession(ctx); err != nil {
				return nil, err
			}
			answer, tlsHash, err = c.post(ctx, c.client(), "/v1/client", request, c.session.Token)
		}
	}
	if err != nil {
		return nil, err
	}
	if tlsHash != c.pinned() {
		return nil, &Error{Kind: "session", Reason: "tls", Message: "the answer came over a connection with another certificate"}
	}
	return answer, nil
}

func valueOf(m map[string]any) (*Value, error) {
	value, ok := m["value"].(string)
	version, ok2 := m["version"].(map[string]any)
	if !ok || !ok2 {
		return nil, errorf("transport", "", "the gateway answered no value")
	}
	v := &Value{IsText: m["encoding"] != "base64", Version: fmt.Sprintf("%v %v", version["modified"], version["revision"])}
	if v.IsText {
		v.bytes = []byte(value)
	} else {
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, errorf("transport", "", "the gateway answered a value that is no base64")
		}
		v.bytes = b
	}
	return v, nil
}

// GetOptions are the options of Get and GetMany.
type GetOptions struct {
	// Field names the field (Get only; default the reference's or
	// Password).
	Field string
	// Refresh reads the value again instead of the one kept.
	Refresh bool
	// Wait waits for an approval or an unlock on the approver side; false
	// answers approval_needed at once (what a function starting cold
	// wants).
	Wait bool
}

func (c *GatewayClient) kept(key string) *Value {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.values[key]
}

func (c *GatewayClient) keep(key string, v *Value) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.values == nil {
		c.values = map[string]*Value{}
	}
	c.values[key] = v
}

func (c *GatewayClient) timeoutMs(wait bool) int64 {
	if !wait {
		return 0
	}
	return c.timeout().Milliseconds()
}

// Get reads the value of ref: the one kept when this process read it
// before, unless opts.Refresh.
func (c *GatewayClient) Get(ctx context.Context, ref string, opts GetOptions) (*Value, error) {
	key := Ref{ref, opts.Field}.key()
	if !opts.Refresh {
		if v := c.kept(key); v != nil {
			return v, nil
		}
	}
	request := map[string]any{"op": "get", "ref": ref, "wait": opts.Wait, "timeoutMs": c.timeoutMs(opts.Wait)}
	if opts.Field != "" {
		request["field"] = opts.Field
	}
	answer, err := c.call(ctx, request)
	if err != nil {
		return nil, err
	}
	if answer["op"] != "value" {
		return nil, failure(answer)
	}
	v, err := valueOf(answer)
	if err != nil {
		return nil, err
	}
	c.keep(key, v)
	return v, nil
}

// GetMany reads refs in one request: each answer a value or, in its place,
// an error. Values are kept as by Get.
func (c *GatewayClient) GetMany(ctx context.Context, refs []Ref, opts GetOptions) ([]Result, error) {
	results := make([]Result, len(refs))
	var missing []int
	for i, r := range refs {
		if v := c.kept(r.key()); v != nil && !opts.Refresh {
			results[i].Value = v
		} else {
			missing = append(missing, i)
		}
	}
	if len(missing) == 0 {
		return results, nil
	}
	items := make([]any, len(missing))
	for j, i := range missing {
		item := map[string]any{"ref": refs[i].Ref}
		if refs[i].Field != "" {
			item["field"] = refs[i].Field
		}
		items[j] = item
	}
	answer, err := c.call(ctx, map[string]any{"op": "getMany", "refs": items, "wait": opts.Wait, "timeoutMs": c.timeoutMs(opts.Wait)})
	if err != nil {
		return nil, err
	}
	if answer["op"] != "values" {
		return nil, failure(answer)
	}
	list, _ := answer["results"].([]any)
	for j, i := range missing {
		if j >= len(list) {
			results[i].Err = errorf("internal", "", "no answer")
			continue
		}
		r, _ := list[j].(map[string]any)
		if r != nil && r["op"] == "value" {
			v, err := valueOf(r)
			if err == nil {
				c.keep(refs[i].key(), v)
			}
			results[i] = Result{Value: v, Err: err}
		} else if r != nil {
			results[i].Err = failure(r)
		} else {
			results[i].Err = errorf("internal", "", "no answer")
		}
	}
	return results, nil
}

// Clear forgets the values kept.
func (c *GatewayClient) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.values = nil
}

// Close closes the connections.
func (c *GatewayClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.http != nil {
		c.http.CloseIdleConnections()
		c.http = nil
	}
}
