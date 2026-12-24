// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux && !darwin && !windows

package tsm

import "net"

// peerUser: this OS's peer credentials are not read, so the check fails.
func peerUser(net.Conn) (string, error) { return "", errUnmeasured }

// nodePeerUser: not read on this OS either, so the check fails.
func nodePeerUser(net.Conn) (string, error) { return "", errUnmeasured }
