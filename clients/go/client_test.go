// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

// The client against a small service in the test, on a Unix socket: hello
// and welcome, get with progress and a rate limit, getMany, getFile over
// binary frames, a cancelled context, a dropped connection, the retry
// across a restart, values that never print. The full behaviour is the conformance suite's
// (conformance/README.md).

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeService struct {
	t        *testing.T
	dir      string
	listener net.Listener
	features []string

	mu        sync.Mutex
	hellos    []object
	limited   int
	restarted int
	conns     []net.Conn
}

func newFakeService(t *testing.T, features ...string) *fakeService {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Windows endpoint is TCP")
	}
	// The system's temporary folder: a Unix socket's path is short.
	dir, err := os.MkdirTemp("", "tsm-test-")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeService{t: t, dir: dir, features: features}
	s.listen()
	t.Cleanup(func() {
		s.mu.Lock()
		s.listener.Close()
		s.mu.Unlock()
		s.dropAll()
		os.RemoveAll(dir)
	})
	return s
}

// listen opens client.sock and accepts on it.
func (s *fakeService) listen() {
	// The socket is the user's alone, as the service makes it (protocol.md
	// 3.2), whatever the umask, before a client can see it: bound under
	// another name, its mode set, then renamed into place (a client retrying
	// across a restart would otherwise meet it open to others for a moment
	// and refuse it as service_untrusted).
	path := filepath.Join(s.dir, "client.sock")
	listener, err := net.Listen("unix", path+".new")
	if err != nil {
		s.t.Error(err)
		return
	}
	if err := os.Chmod(path+".new", 0o600); err != nil {
		s.t.Error(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		s.t.Error(err)
	}
	s.mu.Lock()
	s.listener = listener
	s.mu.Unlock()
	go s.accept(listener)
}

// stop closes the listener and every connection; client.sock is gone
// until listen.
func (s *fakeService) stop() {
	s.mu.Lock()
	s.listener.Close()
	s.mu.Unlock()
	s.dropAll()
	os.Remove(filepath.Join(s.dir, "client.sock"))
}

func (s *fakeService) hellosSeen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hellos)
}

func (s *fakeService) client(options ...Option) *Client {
	options = append([]Option{WithClientName("unit-test"),
		WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": s.dir})}, options...)
	c := New(options...)
	s.t.Cleanup(func() { c.Close() })
	return c
}

func (s *fakeService) dropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

func (s *fakeService) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, conn)
		s.mu.Unlock()
		go s.serve(conn)
	}
}

func (s *fakeService) serve(conn net.Conn) {
	var writeMu sync.Mutex
	send := func(frameType byte, payload []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		conn.Write(encodeFrame(frameType, payload))
	}
	sendJSON := func(m object) {
		payload, _ := json.Marshal(m)
		send(frameJSON, payload)
	}
	reader := frameReader{maxPayload: MaxRequestPayload}
	buffer := make([]byte, 65536)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return
		}
		frames, err := reader.add(buffer[:n])
		if err != nil {
			conn.Close()
			return
		}
		for _, f := range frames {
			m, err := decodePayload(f.payload)
			if err != nil {
				conn.Close()
				return
			}
			go s.answer(m, sendJSON, send)
		}
	}
}

func valueMessage(id any, value string) object {
	return object{
		"op": "value", "id": id, "value": value,
		"entry":   object{"store": "demo", "uuid": "8f1c0f0e000040008000000000000002", "source": "file", "fetchedAt": "2026-11-19T10:00:00Z"},
		"bound":   object{"env": "prod"},
		"version": object{"modified": "2026-11-19T09:00:00.250+01:00", "revision": "r1"},
	}
}

func (s *fakeService) answer(m message, sendJSON func(object), send func(byte, []byte)) {
	id := m["id"]
	switch m["op"] {
	case "hello":
		s.mu.Lock()
		s.hellos = append(s.hellos, m)
		s.mu.Unlock()
		sendJSON(object{"op": "welcome", "protocol": 1, "service": object{"version": "0.0.0-test"},
			"features": s.features, "host": "testhost", "platform": "macos"})
	case "get":
		switch ref := m["ref"].(string); ref {
		case "missing.entry":
			sendJSON(object{"op": "error", "id": id, "kind": "not_found", "message": "no entry",
				"details": object{"reason": "no_entry"}})
		case "slow.entry":
			sendJSON(object{"op": "progress", "id": id, "pending": "approval", "approvalCode": "123-456"})
			time.Sleep(20 * time.Millisecond)
			sendJSON(valueMessage(id, "slow-secret"))
		case "limited.entry":
			s.mu.Lock()
			s.limited++
			first := s.limited == 1
			s.mu.Unlock()
			if first {
				sendJSON(object{"op": "error", "id": id, "kind": "rate_limited", "message": "slow down",
					"details": object{"retryAfterMs": 10}})
				return
			}
			sendJSON(valueMessage(id, "limited-secret"))
		case "hang.entry":
			// never answered
		case "drop.entry":
			s.dropAll()
		case "restart.entry":
			// The first one: the service restarts, down for 300 ms.
			s.mu.Lock()
			s.restarted++
			first := s.restarted == 1
			s.mu.Unlock()
			if !first {
				sendJSON(valueMessage(id, "secret-of-"+ref))
				return
			}
			s.stop()
			time.AfterFunc(300*time.Millisecond, s.listen)
		default:
			v := valueMessage(id, "secret-of-"+ref)
			if field, ok := m["field"].(string); ok {
				v["value"] = "secret-of-" + ref + "#" + field
			}
			sendJSON(v)
		}
	case "getMany":
		results := []any{}
		for _, raw := range m["refs"].([]any) {
			ref := raw.(map[string]any)["ref"].(string)
			if ref == "missing.entry" {
				results = append(results, object{"op": "error", "kind": "not_found", "message": "no entry"})
			} else {
				v := valueMessage(nil, "secret-of-"+ref)
				delete(v, "id")
				results = append(results, v)
			}
		}
		sendJSON(object{"op": "values", "id": id, "results": results})
	case "getFile":
		content := []byte("-----BEGIN DEMO KEY-----\nnot a real key\n-----END DEMO KEY-----\n")
		number, _ := intOf(id)
		sendJSON(object{"op": "file", "id": id, "name": "demo.pem", "size": len(content)})
		for start := 0; start < len(content); start += 16 {
			chunk := make([]byte, 8, 8+16)
			binary.BigEndian.PutUint64(chunk, uint64(number))
			chunk = append(chunk, content[start:min(start+16, len(content))]...)
			send(frameBinary, chunk)
		}
		sum := sha256.Sum256(content)
		sendJSON(object{"op": "end", "id": id, "sha256": hex.EncodeToString(sum[:])})
	}
}

func TestGetAndHello(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	ctx := context.Background()
	v, err := c.Get(ctx, "db.main", WithField("UserName"))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := v.Text()
	if text != "secret-of-db.main#UserName" || v.Entry.Source != "file" || v.Bound["env"] != "prod" {
		t.Errorf("%q %+v %v", text, v.Entry, v.Bound)
	}
	if want := time.Date(2026, 11, 19, 8, 0, 0, 250e6, time.UTC); !v.Version.Modified.Equal(want) {
		t.Errorf("modified %v", v.Version.Modified)
	}
	if w := c.Welcome(); w == nil || w.Host != "testhost" || w.ServiceVersion != "0.0.0-test" {
		t.Errorf("welcome %+v", w)
	}
	s.mu.Lock()
	hello := s.hellos[0]
	s.mu.Unlock()
	client := hello["client"].(map[string]any)
	if client["name"] != "unit-test" || client["language"] != "go" || client["version"] != ClientVersion {
		t.Errorf("hello %v", hello)
	}
	if fmt.Sprint(hello["features"]) != "[binary getFile realms profiles]" {
		t.Errorf("features %v", hello["features"])
	}
}

func TestConcurrentGets(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ref := fmt.Sprintf("k%d.entry", i)
			v, err := c.Get(context.Background(), ref)
			if err != nil {
				errs <- err
				return
			}
			if text, _ := v.Text(); text != "secret-of-"+ref {
				errs <- fmt.Errorf("%s got %q", ref, text)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hellos) != 1 {
		t.Errorf("%d connections, want 1", len(s.hellos))
	}
}

func TestProgressAndRateLimit(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	var progress []Progress
	v, err := c.Get(context.Background(), "slow.entry", WithProgress(func(p Progress) { progress = append(progress, p) }))
	if err != nil {
		t.Fatal(err)
	}
	if len(progress) != 1 || progress[0] != (Progress{"approval", "123-456"}) {
		t.Errorf("progress %v", progress)
	}
	v.Close()
	if _, err := c.Get(context.Background(), "limited.entry"); KindOf(err) != KindRateLimited {
		t.Errorf("without WaitOnRateLimit: %v", err)
	}
	v, err = c.Get(context.Background(), "limited.entry", WaitOnRateLimit())
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := v.Text(); text != "limited-secret" {
		t.Errorf("%q", text)
	}
}

func TestErrors(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	_, err := c.Get(context.Background(), "missing.entry")
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindNotFound || e.Reason() != "no_entry" {
		t.Errorf("%v", err)
	}
	// Refused locally, without a round trip.
	_, err = c.Get(context.Background(), "Bad Key")
	if KindOf(err) != KindMalformed {
		t.Errorf("%v", err)
	}
	_, err = c.Get(context.Background(), "fleet/Db/Main#UserName", WithField("Password"))
	if !errors.As(err, &e) || e.Reason() != "field_twice" {
		t.Errorf("%v", err)
	}
	_, err = c.Get(context.Background(), "db.main", WithDimensions(map[string]string{"env": strings.Repeat("x", MaxRequestPayload)}))
	if !errors.As(err, &e) || e.Reason() != "frame" {
		t.Errorf("%v", err)
	}
}

func TestGetMany(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	results, err := c.GetMany(context.Background(), []Request{{Ref: "a.entry"}, {Ref: "missing.entry"}})
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := results[0].Value.Text(); text != "secret-of-a.entry" || KindOf(results[1].Err) != KindNotFound {
		t.Errorf("%v", results)
	}
	if _, err := c.GetMany(context.Background(), nil); err == nil || KindOf(err) != "" {
		t.Errorf("no references: %v", err)
	}
	if _, err := c.GetMany(context.Background(), []Request{{Ref: "a.entry"}}, WithField("x")); err == nil {
		t.Error("WithField on GetMany taken")
	}
}

func TestGetFile(t *testing.T) {
	s := newFakeService(t, "binary", "getFile")
	c := s.client()
	f, err := c.GetFile(context.Background(), "fleet/Ssh/Deploy#demo.pem")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := f.Bytes()
	if f.Name != "demo.pem" || !strings.Contains(string(data), "not a real key") {
		t.Errorf("%s %q", f.Name, data)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %s", f, f, f), "real key") {
		t.Error("the file's bytes printed")
	}
	f.Close()
	if _, err := f.Bytes(); !errors.Is(err, ErrClosed) {
		t.Errorf("%v", err)
	}
	for _, b := range data {
		if b != 0 {
			t.Fatal("Close left the bytes")
		}
	}

	plain := newFakeService(t)
	_, err = plain.client().GetFile(context.Background(), "fleet/Ssh/Deploy#demo.pem")
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindUnsupported || fmt.Sprint(e.Details["features"]) != "[binary getFile]" {
		t.Errorf("%v %v", err, e)
	}
}

func TestCancelledContext(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := c.Get(ctx, "hang.entry"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	// The connection stays usable.
	if _, err := c.Get(context.Background(), "after.entry"); err != nil {
		t.Error(err)
	}
}

func TestDroppedConnection(t *testing.T) {
	s := newFakeService(t)
	c := s.client(WithRetryWindow(0))
	if _, err := c.Get(context.Background(), "drop.entry"); KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
	// The next call connects again.
	if _, err := c.Get(context.Background(), "again.entry"); err != nil {
		t.Error(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hellos) != 2 {
		t.Errorf("%d hellos", len(s.hellos))
	}
}

func TestNotRunning(t *testing.T) {
	dir := t.TempDir()
	// The user's alone (protocol.md 3.3), so only the missing socket counts.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Linux's layout where its files can be measured; on Windows its own
	// (there lstat measures nothing, which the file check refuses).
	layout := "linux"
	if runtime.GOOS == "windows" {
		layout = "windows"
	}
	c := New(WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": dir}), WithOperatingSystem(layout),
		WithRetryWindow(0))
	if _, err := Connect(context.Background(), WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": dir}),
		WithRetryWindow(0)); KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
	if _, err := c.Get(context.Background(), "db.main"); KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
	empty := New(WithOperatingSystem("windows"), WithEnvironment(map[string]string{}), WithRetryWindow(0))
	if err := empty.Open(context.Background()); KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
}

func TestRetryAcrossRestart(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	// Two requests wait when the service restarts: both are sent again on
	// the one new connection.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, ref := range []string{"restart.entry", "hang.entry"} {
		wg.Add(1)
		go func(i int, ref string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, errs[i] = c.Get(ctx, ref)
		}(i, ref)
	}
	wg.Wait()
	if errs[0] != nil {
		t.Errorf("restart.entry: %v", errs[0])
	}
	// hang.entry is never answered: it was sent again and timed out there.
	if !errors.Is(errs[1], context.DeadlineExceeded) {
		t.Errorf("hang.entry: %v", errs[1])
	}
	if n := s.hellosSeen(); n != 2 {
		t.Errorf("%d hellos", n)
	}
}

func TestRetryServiceDownForAWhile(t *testing.T) {
	s := newFakeService(t)
	s.stop()
	time.AfterFunc(400*time.Millisecond, s.listen)
	c := s.client()
	started := time.Now()
	v, err := c.Get(context.Background(), "late.entry")
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if elapsed := time.Since(started); elapsed < 400*time.Millisecond {
		t.Errorf("answered after %v", elapsed)
	}
}

func TestRetryWindowEnds(t *testing.T) {
	s := newFakeService(t)
	s.stop()
	c := s.client(WithRetryWindow(300 * time.Millisecond))
	started := time.Now()
	err := c.Open(context.Background())
	elapsed := time.Since(started)
	if KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
	if elapsed < 300*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("not_running after %v", elapsed)
	}
}

func TestRetryEndsWithContextAndClose(t *testing.T) {
	s := newFakeService(t)
	s.stop()
	c := s.client()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	if _, err := c.Get(ctx, "db.main"); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("cancelled after %v", elapsed)
	}
	time.AfterFunc(100*time.Millisecond, func() { c.Close() })
	started = time.Now()
	if _, err := c.Get(context.Background(), "db.main"); KindOf(err) != KindNotRunning {
		t.Errorf("%v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("closed after %v", elapsed)
	}
}

func TestRetryNotForServiceErrors(t *testing.T) {
	s := newFakeService(t)
	c := s.client()
	started := time.Now()
	if _, err := c.Get(context.Background(), "missing.entry"); KindOf(err) != KindNotFound {
		t.Errorf("%v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("answered after %v", elapsed)
	}
}
