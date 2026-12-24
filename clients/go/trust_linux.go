// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"errors"
	"net"
	"strconv"
	"syscall"
)

// peerUser reads SO_PEERCRED (struct ucred {pid, uid, gid}): the
// credentials of the process that answered, taken by the kernel when it
// called listen.
func peerUser(conn net.Conn) (string, error) {
	var uid uint32
	err := rawControl(conn, func(fd int) error {
		cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			return err
		}
		if cred.Pid <= 0 {
			return errors.New("no peer credentials")
		}
		uid = cred.Uid
		return nil
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(uid), 10), nil
}

// nodePeerUser reads the uid of SO_PEERCRED also when its pid is 0: a node
// service runs in the node's PID namespace, so a pod's client sees no pid,
// but the uid is still the service's.
func nodePeerUser(conn net.Conn) (string, error) {
	var uid uint32
	err := rawControl(conn, func(fd int) error {
		cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			return err
		}
		uid = cred.Uid
		return nil
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(uid), 10), nil
}
