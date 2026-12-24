// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

// Who answers a client (protocol.md 3.3): the judgement of recorded facts,
// and the checks against real endpoints of this OS.

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// recordedInspector answers recorded facts.
type recordedInspector struct {
	files   map[string]FileFacts
	own     string
	ownErr  error
	peer    string
	peerErr error
}

func (r recordedInspector) Lstat(path string) (FileFacts, error) {
	facts, ok := r.files[path]
	if !ok {
		return FileFacts{}, fs.ErrNotExist
	}
	if facts.Type == "unreadable" {
		return FileFacts{}, fs.ErrPermission
	}
	return facts, nil
}

func (r recordedInspector) OwnUser() (string, error)          { return r.own, r.ownErr }
func (r recordedInspector) PeerUser(net.Conn) (string, error) { return r.peer, r.peerErr }

func wantUntrusted(t *testing.T, err error, reason string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindServiceUntrusted || e.Reason() != reason {
		t.Fatalf("want service_untrusted (%s), got %v", reason, err)
	}
}

func TestCheckClientFilesRecorded(t *testing.T) {
	location := Endpoints{Directory: "/run/tsm", ClientSocket: "/run/tsm/client.sock"}
	dir := FileFacts{Owner: "501", Mode: 0o700, Type: FileTypeDirectory}
	sock := FileFacts{Owner: "501", Mode: 0o600, Type: FileTypeSocket}
	cases := []struct {
		name      string
		dir, sock *FileFacts
		own       string
		kind      ErrorKind
		reason    string
	}{
		{"the user's alone", &dir, &sock, "501", "", ""},
		{"no directory", nil, nil, "501", KindNotRunning, ""},
		{"no socket", &dir, nil, "501", KindNotRunning, ""},
		{"a link", &FileFacts{"501", 0o777, FileTypeLink}, &sock, "501", KindServiceUntrusted, ReasonOwner},
		{"another owner", &FileFacts{"0", 0o700, FileTypeDirectory}, &sock, "501", KindServiceUntrusted, ReasonOwner},
		{"open to others", &FileFacts{"501", 0o755, FileTypeDirectory}, &sock, "501", KindServiceUntrusted, ReasonMode},
		{"open to its group", &FileFacts{"501", 0o710, FileTypeDirectory}, &sock, "501", KindServiceUntrusted, ReasonMode},
		{"unreadable", &FileFacts{Type: "unreadable"}, &sock, "501", KindServiceUntrusted, ReasonOwner},
		{"socket no socket", &dir, &FileFacts{"501", 0o600, FileTypeFile}, "501", KindServiceUntrusted, ReasonOwner},
		{"socket of another owner", &dir, &FileFacts{"502", 0o600, FileTypeSocket}, "501", KindServiceUntrusted, ReasonOwner},
		{"socket open to others", &dir, &FileFacts{"501", 0o666, FileTypeSocket}, "501", KindServiceUntrusted, ReasonMode},
		{"own user unknown", &dir, &sock, "", KindServiceUntrusted, ReasonOwner},
	}
	for _, c := range cases {
		files := map[string]FileFacts{}
		if c.dir != nil {
			files[location.Directory] = *c.dir
		}
		if c.sock != nil {
			files[location.ClientSocket] = *c.sock
		}
		e := checkClientFiles(location, recordedInspector{files: files, own: c.own})
		if c.kind == "" {
			if e != nil {
				t.Errorf("%s: %v", c.name, e)
			}
			continue
		}
		if e == nil || e.Kind != c.kind || e.Reason() != c.reason {
			t.Errorf("%s: want %s (%s), got %v", c.name, c.kind, c.reason, e)
		}
	}
}

func TestCheckClientPeerRecorded(t *testing.T) {
	failed := errors.New("unmeasured")
	cases := []struct {
		name      string
		inspector recordedInspector
		ok        bool
	}{
		{"the own user", recordedInspector{own: "501", peer: "501"}, true},
		{"another user", recordedInspector{own: "501", peer: "0"}, false},
		{"a peer not measured", recordedInspector{own: "501", peerErr: failed}, false},
		{"no peer user", recordedInspector{own: "501"}, false},
		{"the own user not measured", recordedInspector{ownErr: failed, peer: "501"}, false},
		{"SIDs", recordedInspector{own: "S-1-5-21-1-2-3-1001", peer: "S-1-5-18"}, false},
		{"the own system service", recordedInspector{own: "S-1-5-21-1-2-3-1001",
			peer: "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722"}, true},
		{"another user's system service", recordedInspector{own: "S-1-5-21-1-2-3-1002",
			peer: "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722"}, false},
	}
	for _, c := range cases {
		e := checkClientPeer(nil, c.inspector)
		if c.ok != (e == nil) {
			t.Errorf("%s: %v", c.name, e)
		}
		if e != nil && (e.Kind != KindServiceUntrusted || e.Reason() != ReasonPeerUser) {
			t.Errorf("%s: %v", c.name, e)
		}
	}
}

// recordedNodeInspector also answers the node peer user.
type recordedNodeInspector struct {
	recordedInspector
	nodePeer    string
	nodePeerErr error
}

func (r recordedNodeInspector) NodePeerUser(net.Conn) (string, error) {
	return r.nodePeer, r.nodePeerErr
}

// A node service (protocol.md 3.3): a folder of root's only root writes, a
// socket of root's (any mode), root answering.
func TestNodeServiceIsRoots(t *testing.T) {
	location := Endpoints{Directory: "/run/tsm", ClientSocket: "/run/tsm/client.sock"}
	dir := FileFacts{Owner: "0", Mode: 0o755, Type: FileTypeDirectory}
	sock := FileFacts{Owner: "0", Mode: 0o666, Type: FileTypeSocket}
	cases := []struct {
		name      string
		dir, sock *FileFacts
		kind      ErrorKind
		reason    string
	}{
		{"root's", &dir, &sock, "", ""},
		{"no directory", nil, nil, KindNotRunning, ""},
		{"no socket", &dir, nil, KindNotRunning, ""},
		{"a directory of another user", &FileFacts{"1000", 0o700, FileTypeDirectory}, &sock, KindServiceUntrusted, ReasonOwner},
		{"a directory its group writes", &FileFacts{"0", 0o775, FileTypeDirectory}, &sock, KindServiceUntrusted, ReasonMode},
		{"a directory others write", &FileFacts{"0", 0o757, FileTypeDirectory}, &sock, KindServiceUntrusted, ReasonMode},
		{"a link", &FileFacts{"0", 0o777, FileTypeLink}, &sock, KindServiceUntrusted, ReasonOwner},
		{"unreadable", &FileFacts{Type: "unreadable"}, &sock, KindServiceUntrusted, ReasonOwner},
		{"a socket of another user", &dir, &FileFacts{"1000", 0o666, FileTypeSocket}, KindServiceUntrusted, ReasonOwner},
		{"a socket that is a file", &dir, &FileFacts{"0", 0o666, FileTypeFile}, KindServiceUntrusted, ReasonOwner},
	}
	for _, c := range cases {
		files := map[string]FileFacts{}
		if c.dir != nil {
			files[location.Directory] = *c.dir
		}
		if c.sock != nil {
			files[location.ClientSocket] = *c.sock
		}
		e := checkNodeFiles(location, recordedInspector{files: files, own: "1000"})
		if c.kind == "" {
			if e != nil {
				t.Errorf("%s: %v", c.name, e)
			}
			continue
		}
		if e == nil || e.Kind != c.kind || e.Reason() != c.reason {
			t.Errorf("%s: want %s (%s), got %v", c.name, c.kind, c.reason, e)
		}
	}

	failed := errors.New("unmeasured")
	peers := []struct {
		name      string
		inspector Inspector
		ok        bool
	}{
		{"root", recordedNodeInspector{nodePeer: "0"}, true},
		{"another user", recordedNodeInspector{nodePeer: "1000"}, false},
		{"not measured", recordedNodeInspector{nodePeerErr: failed}, false},
		{"no user", recordedNodeInspector{}, false},
		// The node measurement is asked, not the own-user one.
		{"root, not the own peer", recordedNodeInspector{
			recordedInspector: recordedInspector{peer: "1000"}, nodePeer: "0"}, true},
		// An inspector without it is asked PeerUser.
		{"a plain inspector, root", recordedInspector{peer: "0"}, true},
		{"a plain inspector, another user", recordedInspector{peer: "1000"}, false},
	}
	for _, c := range peers {
		e := checkNodePeer(nil, c.inspector)
		if c.ok != (e == nil) {
			t.Errorf("%s: %v", c.name, e)
		}
		if e != nil {
			wantUntrusted(t, e, ReasonPeerUser)
		}
	}

	for _, c := range []struct {
		environment map[string]string
		want        bool
	}{
		{map[string]string{"TSM_NODE_SERVICE": "1"}, true},
		{map[string]string{"TSM_NODE_SERVICE": "yes"}, false},
		{map[string]string{"TSM_NODE_SERVICE": ""}, false},
		{map[string]string{}, false},
	} {
		if got := nodeService(c.environment); got != c.want {
			t.Errorf("nodeService(%v) = %v", c.environment, got)
		}
	}
}

func TestWindowsServiceSID(t *testing.T) {
	// Recorded on a Windows 11 host with `sc.exe showsid <name>`.
	for name, want := range map[string]string{
		"TomSecrets-S-1-5-21-1-2-3-1001": "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722",
		"TomSecrets-Test":                "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264",
		// The name is upper-cased first, as Windows does.
		"tomsecrets-test": "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264",
	} {
		if got := windowsServiceSID(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	user := "S-1-5-21-1-2-3-1001"
	if got := windowsServiceName(user); got != "TomSecrets-S-1-5-21-1-2-3-1001" {
		t.Errorf("service name %s", got)
	}
	service := windowsServiceSID(windowsServiceName(user))
	other := windowsServiceSID(windowsServiceName("S-1-5-21-1-2-3-1002"))
	for _, c := range []struct {
		peer, own string
		want      bool
	}{
		{user, user, true},
		{service, user, true},
		{other, user, false},
		{"S-1-5-18", user, false},
		{"", user, false},
		{user, "", false},
		{"501", "501", true},
		{"0", "501", false},
	} {
		if got := peerIsOwn(c.peer, c.own); got != c.want {
			t.Errorf("peerIsOwn(%q, %q) = %v", c.peer, c.own, got)
		}
	}
}

func TestServiceUntrustedNotFromWire(t *testing.T) {
	if k := ErrorKindFromWire("service_untrusted"); k != KindInternal {
		t.Errorf("service_untrusted from the wire is %s", k)
	}
	e := errorFromMessage(map[string]any{"kind": "service_untrusted", "message": "x",
		"details": map[string]any{"reason": "mode"}})
	if e.Kind != KindInternal {
		t.Errorf("%v", e)
	}
	msg := untrusted(ReasonMode, "the runtime directory is open to others (mode 755)", "/run/tsm").Error()
	want := "tsm: service_untrusted (mode): not this user's secrets service: the runtime directory " +
		"is open to others (mode 755) (/run/tsm); nothing was sent"
	if msg != want {
		t.Errorf("%q", msg)
	}
}

func TestTCPTableOwner(t *testing.T) {
	row := func(localPort, remotePort int, pid uint32) []byte {
		b := make([]byte, 24)
		binary.LittleEndian.PutUint32(b[0:], 5)          // ESTABLISHED
		binary.LittleEndian.PutUint32(b[4:], 0x0100007f) // 127.0.0.1
		// A port in network byte order in the low 16 bits.
		binary.LittleEndian.PutUint32(b[8:], uint32(localPort>>8|localPort&0xff<<8))
		binary.LittleEndian.PutUint32(b[12:], 0x0100007f)
		binary.LittleEndian.PutUint32(b[16:], uint32(remotePort>>8|remotePort&0xff<<8))
		binary.LittleEndian.PutUint32(b[20:], pid)
		return b
	}
	table := binary.LittleEndian.AppendUint32(nil, 2)
	table = append(table, row(51234, 49152, 100)...) // the client's own end
	table = append(table, row(49152, 51234, 200)...) // the service's end
	if pid, ok := tcpTableOwner(table, 49152, 51234); !ok || pid != 200 {
		t.Errorf("%d %v", pid, ok)
	}
	if _, ok := tcpTableOwner(table, 49152, 1); ok {
		t.Error("a row of another connection")
	}
	if _, ok := tcpTableOwner(table[:30], 49152, 51234); ok {
		t.Error("a short table")
	}
}

// The real endpoint of this OS: a runtime directory open to others is
// refused before anything is sent, and used once it is the user's alone.
func TestRealRuntimeDirectory(t *testing.T) {
	s := newFakeService(t)
	sock := filepath.Join(s.dir, "client.sock")
	facts, err := SystemInspector().Lstat(sock)
	own := strconv.Itoa(os.Getuid())
	if err != nil || facts.Type != FileTypeSocket || facts.Owner != own || facts.Mode != 0o600 {
		t.Fatalf("%+v %v", facts, err)
	}
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Connect(context.Background(), WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": s.dir}))
	wantUntrusted(t, err, ReasonMode)
	s.mu.Lock()
	conns, hellos := len(s.conns), len(s.hellos)
	s.mu.Unlock()
	if conns != 0 || hellos != 0 {
		t.Fatalf("%d connections, %d hellos", conns, hellos)
	}
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = Connect(context.Background(), WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": s.dir}))
	wantUntrusted(t, err, ReasonMode)
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	c := s.client()
	if err := c.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	hellos = len(s.hellos)
	s.mu.Unlock()
	if hellos != 1 {
		t.Fatalf("%d hellos", hellos)
	}
}

// A runtime directory that is a link to the user's own directory is
// refused (owner).
func TestRealRuntimeDirectoryLink(t *testing.T) {
	s := newFakeService(t)
	link := s.dir + "-link"
	if err := os.Symlink(s.dir, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(link) })
	_, err := Connect(context.Background(), WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": link}))
	wantUntrusted(t, err, ReasonOwner)
}

// A peer of another user is refused after connecting and before hello; the
// connection is closed.
func TestPeerOfAnotherUser(t *testing.T) {
	s := newFakeService(t)
	inspector := recordedInspector{
		files: map[string]FileFacts{
			s.dir:                               {"1", 0o700, FileTypeDirectory},
			filepath.Join(s.dir, "client.sock"): {"1", 0o600, FileTypeSocket},
		},
		own: "1", peer: "2",
	}
	err := s.client(WithInspector(inspector)).Open(context.Background())
	wantUntrusted(t, err, ReasonPeerUser)
	s.mu.Lock()
	hellos := len(s.hellos)
	s.mu.Unlock()
	if hellos != 0 {
		t.Fatalf("%d hellos", hellos)
	}
}

// The peer of a connection to an endpoint this process serves is this
// process's own user, measured by the OS.
func TestRealPeerUser(t *testing.T) {
	network, address := "unix", ""
	if runtime.GOOS == "windows" {
		network, address = "tcp", "127.0.0.1:0"
	} else {
		dir, err := os.MkdirTemp("", "tsm-peer-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		address = filepath.Join(dir, "client.sock")
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			defer conn.Close()
			conn.Read(make([]byte, 1))
		}
	}()
	conn, err := net.Dial(network, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	own, err := SystemInspector().OwnUser()
	if err != nil || own == "" {
		t.Fatalf("%q %v", own, err)
	}
	peer, err := SystemInspector().PeerUser(conn)
	if err != nil || peer != own {
		t.Fatalf("peer %q (%v), own %q", peer, err, own)
	}
	if runtime.GOOS != "windows" && own != strconv.Itoa(os.Getuid()) {
		t.Fatalf("own %q", own)
	}
	if err := checkClientPeer(conn, SystemInspector()); err != nil {
		t.Fatal(err)
	}
}

// With TSM_NODE_SERVICE=1 the client checks against root: a service of this
// user is refused before anything is sent, one measured as root's is used.
func TestRealNodeService(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TSM_NODE_SERVICE is ignored on Windows")
	}
	s := newFakeService(t)
	node := WithEnvironment(map[string]string{"TSM_RUNTIME_DIR": s.dir, "TSM_NODE_SERVICE": "1"})
	err := s.client(node).Open(context.Background())
	if os.Getuid() != 0 {
		wantUntrusted(t, err, ReasonOwner)
	}
	sock := filepath.Join(s.dir, "client.sock")
	roots := recordedNodeInspector{
		recordedInspector: recordedInspector{files: map[string]FileFacts{
			s.dir: {"0", 0o755, FileTypeDirectory},
			sock:  {"0", 0o666, FileTypeSocket},
		}},
		nodePeer: "1000",
	}
	err = s.client(node, WithInspector(roots)).Open(context.Background())
	wantUntrusted(t, err, ReasonPeerUser)
	s.mu.Lock()
	hellos := len(s.hellos)
	s.mu.Unlock()
	if hellos != 0 {
		t.Fatalf("%d hellos", hellos)
	}
	roots.nodePeer = "0"
	if err := s.client(node, WithInspector(roots)).Open(context.Background()); err != nil {
		t.Fatal(err)
	}
}
