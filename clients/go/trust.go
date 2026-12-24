// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

// Who answers a client (protocol.md 3.3): before the library sends anything,
// hello included, it checks that the runtime directory and client.sock are
// its user's alone (Linux, macOS) and that the process answering runs as
// its user; for a Kubernetes node service (TSM_NODE_SERVICE=1, Linux and
// macOS) that both are root's instead. The measuring is the [Inspector]'s,
// per OS in trust_<os>.go.

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The reasons of a [KindServiceUntrusted] error (details.reason).
const (
	// ReasonOwner: the runtime directory or client.sock belongs to another
	// user, is no directory or socket (a link included), or cannot be read.
	ReasonOwner = "owner"
	// ReasonMode: the runtime directory or client.sock is open to group or
	// others; a node service's runtime directory is writable by group or
	// others.
	ReasonMode = "mode"
	// ReasonPeerUser: the process answering runs as another user, or its
	// user cannot be measured.
	ReasonPeerUser = "peer_user"
)

// The file types [FileFacts.Type] names.
const (
	FileTypeDirectory = "directory"
	FileTypeSocket    = "socket"
	FileTypeLink      = "link"
	FileTypeFile      = "file"
	FileTypeOther     = "other"
)

// FileFacts are what the check reads of a file itself (a link is not
// followed): its owner's numeric user id in decimal, its permission bits
// and its type (FileTypeDirectory, FileTypeSocket, ...).
type FileFacts struct {
	Owner string
	Mode  fs.FileMode
	Type  string
}

// Inspector measures the endpoint a client is about to use (protocol.md
// 3.3). [SystemInspector] measures this OS; a test passes its own with
// [WithInspector].
type Inspector interface {
	// Lstat is the facts of path itself, a link not followed; an error
	// that matches fs.ErrNotExist when there is nothing at path.
	Lstat(path string) (FileFacts, error)
	// OwnUser is this process's OS user: the numeric user id in decimal
	// on Linux and macOS, the token user's SID string on Windows.
	OwnUser() (string, error)
	// PeerUser is the OS user of the process at the other end of conn, a
	// connection this process opened, in the form OwnUser has.
	PeerUser(conn net.Conn) (string, error)
}

// NodeInspector is an [Inspector] that also measures the user of a node
// service (TSM_NODE_SERVICE=1) answering on a Unix domain socket, also when
// it runs in another PID namespace: a pod's program asking its node's
// service, which runs in the node's. Linux's SO_PEERCRED then names no pid
// (0) but still the user. [SystemInspector] is one; an inspector that is
// not is asked [Inspector.PeerUser] instead.
type NodeInspector interface {
	Inspector
	// NodePeerUser is the numeric user id, in decimal, of the process at
	// the other end of conn, from any PID namespace.
	NodePeerUser(conn net.Conn) (string, error)
}

// WithInspector replaces what the client measures of the endpoint before
// it sends anything (protocol.md 3.3). Default: [SystemInspector]. For
// tests.
func WithInspector(inspector Inspector) Option {
	return func(o *clientOptions) { o.inspector = inspector }
}

// SystemInspector is the inspector of this OS: lstat and the uid on Linux
// and macOS, SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS; on Windows the
// owner of the TCP connection's other end and its token's user SID.
func SystemInspector() Inspector { return systemInspector{} }

type systemInspector struct{}

func (systemInspector) Lstat(path string) (FileFacts, error)   { return lstatFacts(path) }
func (systemInspector) OwnUser() (string, error)               { return ownUser() }
func (systemInspector) PeerUser(conn net.Conn) (string, error) { return peerUser(conn) }
func (systemInspector) NodePeerUser(conn net.Conn) (string, error) {
	return nodePeerUser(conn)
}

// errUnmeasured is what an OS without the measurement answers.
var errUnmeasured = errors.New("not measured on this OS")

// fileType names the type of mode.
func fileType(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return FileTypeLink
	case mode.IsDir():
		return FileTypeDirectory
	case mode&fs.ModeSocket != 0:
		return FileTypeSocket
	case mode.IsRegular():
		return FileTypeFile
	}
	return FileTypeOther
}

// untrusted is the service_untrusted error of reason, saying why and that
// nothing was sent.
func untrusted(reason, why, path string) *Error {
	where := ""
	if path != "" {
		where = " (" + path + ")"
	}
	return &Error{KindServiceUntrusted,
		"not this user's secrets service: " + why + where + "; nothing was sent",
		map[string]any{"reason": reason}}
}

// judgeFile is why the what at path (facts, or err reading them) is not
// ownUser's alone, or nil when it is: a fileType itself, belonging to the
// user, giving group and others nothing.
func judgeFile(what, path string, facts FileFacts, err error, want, ownUser string) *Error {
	switch {
	case err != nil:
		return untrusted(ReasonOwner, "the "+what+" cannot be read", path)
	case facts.Type != want:
		return untrusted(ReasonOwner, fmt.Sprintf("the %s is no %s (%s)", what, want, facts.Type), path)
	case ownUser == "" || facts.Owner != ownUser:
		return untrusted(ReasonOwner, fmt.Sprintf("the %s belongs to user %s, not to this user (%s)",
			what, facts.Owner, ownUser), path)
	case facts.Mode.Perm()&0o077 != 0:
		return untrusted(ReasonMode, fmt.Sprintf("the %s is open to others (mode %03o)",
			what, uint32(facts.Mode.Perm())), path)
	}
	return nil
}

// checkClientFiles is check 1 of protocol.md 3.3, before a client connects
// on Linux or macOS: the runtime directory and its client.sock are the
// user's alone. not_running when either is missing.
func checkClientFiles(location Endpoints, inspector Inspector) *Error {
	own, ownErr := inspector.OwnUser()
	if ownErr != nil {
		own = ""
	}
	for _, f := range []struct{ what, path, want string }{
		{"runtime directory", location.Directory, FileTypeDirectory},
		{"client socket", location.ClientSocket, FileTypeSocket},
	} {
		facts, err := inspector.Lstat(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			return notRunning("no " + f.what + " " + f.path)
		}
		if e := judgeFile(f.what, f.path, facts, err, f.want, own); e != nil {
			return e
		}
	}
	return nil
}

// checkClientPeer is check 2 of protocol.md 3.3, once connected and before
// hello: the process answering on conn runs as this process's user.
func checkClientPeer(conn net.Conn, inspector Inspector) *Error {
	own, ownErr := inspector.OwnUser()
	peer, peerErr := inspector.PeerUser(conn)
	switch {
	case peerErr != nil || peer == "":
		return untrusted(ReasonPeerUser, "the user of the process answering cannot be read", "")
	case ownErr != nil || own == "":
		return untrusted(ReasonPeerUser, "this process's own user cannot be read", "")
	case !peerIsOwn(peer, own):
		return untrusted(ReasonPeerUser, fmt.Sprintf("the process answering runs as user %s, not as this user (%s)",
			peer, own), "")
	}
	return nil
}

// The node service (protocol.md 3.3, "A node service")

// nodeService is whether environment names a node service
// (TSM_NODE_SERVICE=1, exactly "1"): the service a Kubernetes node runs for
// its pods, in the folder TSM_RUNTIME_DIR names. Its folder and socket are
// root's, and it runs as root. The caller ignores it on Windows.
func nodeService(environment map[string]string) bool {
	return environment["TSM_NODE_SERVICE"] == "1"
}

// judgeNodeFile is why the what at path (facts, or err reading them) is not
// a node service's, or nil when it is: a fileType itself, root's, and (a
// directory) writable by root alone; a socket may be open to every user.
func judgeNodeFile(what, path string, facts FileFacts, err error, want string) *Error {
	switch {
	case err != nil:
		return untrusted(ReasonOwner, "the "+what+" cannot be read", path)
	case facts.Type != want:
		return untrusted(ReasonOwner, fmt.Sprintf("the %s is no %s (%s)", what, want, facts.Type), path)
	case facts.Owner != "0":
		return untrusted(ReasonOwner, fmt.Sprintf("the %s belongs to user %s, not to root",
			what, facts.Owner), path)
	case want == FileTypeDirectory && facts.Mode.Perm()&0o022 != 0:
		return untrusted(ReasonMode, fmt.Sprintf("the %s is writable by others (mode %03o)",
			what, uint32(facts.Mode.Perm())), path)
	}
	return nil
}

// checkNodeFiles is check 1 for a node service: the runtime directory is a
// directory of root's that only root writes, and client.sock a socket of
// root's. not_running when either is missing.
func checkNodeFiles(location Endpoints, inspector Inspector) *Error {
	for _, f := range []struct{ what, path, want string }{
		{"runtime directory", location.Directory, FileTypeDirectory},
		{"client socket", location.ClientSocket, FileTypeSocket},
	} {
		facts, err := inspector.Lstat(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			return notRunning("no " + f.what + " " + f.path)
		}
		if e := judgeNodeFile(f.what, f.path, facts, err, f.want); e != nil {
			return e
		}
	}
	return nil
}

// checkNodePeer is check 2 for a node service: the process answering on
// conn runs as root.
func checkNodePeer(conn net.Conn, inspector Inspector) *Error {
	var peer string
	var err error
	if node, ok := inspector.(NodeInspector); ok {
		peer, err = node.NodePeerUser(conn)
	} else {
		peer, err = inspector.PeerUser(conn)
	}
	switch {
	case err != nil || peer == "":
		return untrusted(ReasonPeerUser, "the user of the process answering cannot be read", "")
	case peer != "0":
		return untrusted(ReasonPeerUser, fmt.Sprintf("the process answering runs as user %s, not as root",
			peer), "")
	}
	return nil
}

// windowsServiceName is the name of the Windows service a system install
// makes for the user with the SID userSID (tsm install --system,
// protocol.md 3.3): one per user, which only an administrator can create.
func windowsServiceName(userSID string) string { return "TomSecrets-" + userSID }

// windowsServiceSID is the SID of the virtual account NT SERVICE\<name> a
// Windows service runs as: S-1-5-80 and the SHA-1 of the upper-cased name
// in UTF-16LE, read as five little-endian 32-bit numbers (what sc showsid
// shows). Kept apart from Windows so every OS tests it.
func windowsServiceSID(serviceName string) string {
	units := utf16.Encode([]rune(strings.ToUpper(serviceName)))
	bytes := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(bytes[2*i:], u)
	}
	digest := sha1.Sum(bytes)
	var b strings.Builder
	b.WriteString("S-1-5-80")
	for i := 0; i < 5; i++ {
		b.WriteByte('-')
		b.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(digest[4*i:])), 10))
	}
	return b.String()
}

// peerIsOwn is whether a peer running as peer answers for this process's
// user own (protocol.md 3.3): the same user, or on Windows the account of
// the service a system install made for that user ([windowsServiceName]).
func peerIsOwn(peer, own string) bool {
	if peer == "" || own == "" {
		return false
	}
	if peer == own {
		return true
	}
	return strings.HasPrefix(own, "S-1-5-") && peer == windowsServiceSID(windowsServiceName(own))
}

// tcpTableOwner is the owning PID of the row of a MIB_TCPTABLE_OWNER_PID
// (GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS) whose
// local port is localPort and whose remote port is remotePort. Kept apart
// from the Windows call so every OS tests it.
func tcpTableOwner(table []byte, localPort, remotePort int) (pid uint32, ok bool) {
	if len(table) < 4 {
		return 0, false
	}
	count := int(binary.LittleEndian.Uint32(table))
	// MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr,
	// remotePort, owningPid, each a DWORD; a port in network byte order in
	// the low 16 bits.
	port := func(dw uint32) int { return int(dw&0xff)<<8 | int(dw>>8&0xff) }
	for r := 0; r < count; r++ {
		o := 4 + r*24
		if o+24 > len(table) {
			return 0, false
		}
		if port(binary.LittleEndian.Uint32(table[o+8:])) == localPort &&
			port(binary.LittleEndian.Uint32(table[o+16:])) == remotePort {
			return binary.LittleEndian.Uint32(table[o+20:]), true
		}
	}
	return 0, false
}
