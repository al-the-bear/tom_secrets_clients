// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"syscall"
)

const (
	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED
	xucredVersion = 0 // XUCRED_VERSION
)

// peerUser reads LOCAL_PEERCRED: struct xucred {u_int cr_version; uid_t
// cr_uid; short cr_ngroups; gid_t cr_groups[16]}, the credentials of the
// process that answered, taken by the kernel when it called listen.
//
// The syscall package has no getsockopt for a struct of any size, and a raw
// syscall.Syscall6 is not supported on macOS (Go calls libc there). So the
// call is GetsockoptIPMreq, whose buffer is 8 bytes: XNU copies a socket
// option out with sooptcopyout, which truncates to the buffer given, so it
// holds exactly cr_version and cr_uid. The version is checked, so a layout
// that changes is refused rather than misread.
func peerUser(conn net.Conn) (string, error) {
	var uid uint32
	err := rawControl(conn, func(fd int) error {
		cred, err := syscall.GetsockoptIPMreq(fd, solLocal, localPeerCred)
		if err != nil {
			return err
		}
		if binary.NativeEndian.Uint32(cred.Multiaddr[:]) != xucredVersion {
			return errors.New("an unknown xucred version")
		}
		uid = binary.NativeEndian.Uint32(cred.Interface[:])
		return nil
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(uid), 10), nil
}

// nodePeerUser: LOCAL_PEERCRED names the user whatever the peer's PID
// namespace, so it is peerUser's.
func nodePeerUser(conn net.Conn) (string, error) { return peerUser(conn) }
