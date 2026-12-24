// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const (
	processQueryLimitedInformation = 0x1000
	afInet                         = 2
	tcpTableOwnerPidConnections    = 4
	errorInsufficientBuffer        = 122
)

var procGetExtendedTCPTable = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// ownUser is the user SID of this process's token.
func ownUser() (string, error) {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", err
	}
	return tokenUser(process)
}

// peerUser is the user SID of the process owning the other end of conn, a
// localhost TCP connection: the row of GetExtendedTcpTable whose local port
// is the service's and whose remote port is the client's, its owning PID,
// and that process's token user.
func peerUser(conn net.Conn) (string, error) {
	local, okLocal := conn.LocalAddr().(*net.TCPAddr)
	remote, okRemote := conn.RemoteAddr().(*net.TCPAddr)
	if !okLocal || !okRemote {
		return "", errors.New("no TCP connection")
	}
	table, err := extendedTCPTable()
	if err != nil {
		return "", err
	}
	pid, ok := tcpTableOwner(table, remote.Port, local.Port)
	if !ok || pid == 0 {
		return "", errors.New("no owner of the connection's other end")
	}
	process, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(process)
	return tokenUser(process)
}

func tokenUser(process syscall.Handle) (string, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String()
}

// extendedTCPTable is the IPv4 TCP connections with their owning PIDs
// (MIB_TCPTABLE_OWNER_PID).
func extendedTCPTable() ([]byte, error) {
	size := uint32(16 * 1024)
	for attempt := 0; attempt < 8; attempt++ {
		buffer := make([]byte, size)
		r, _, _ := procGetExtendedTCPTable.Call(
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&size)),
			0, afInet, tcpTableOwnerPidConnections, 0)
		switch r {
		case 0:
			return buffer, nil
		case errorInsufficientBuffer:
			size += 4096 // the size needed, and room for rows added meanwhile
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("the TCP table keeps growing")
}

// nodePeerUser: Windows has no node service (TSM_NODE_SERVICE is ignored
// there), so it is never asked.
func nodePeerUser(net.Conn) (string, error) { return "", errUnmeasured }
