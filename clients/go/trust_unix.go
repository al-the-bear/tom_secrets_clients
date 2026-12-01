// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package tsm

import (
	"errors"
	"os"
	"strconv"
	"syscall"
)

func lstatFacts(path string) (FileFacts, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileFacts{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileFacts{}, errors.New("no owner in the file's facts")
	}
	return FileFacts{
		Owner: strconv.FormatUint(uint64(stat.Uid), 10),
		Mode:  info.Mode().Perm(),
		Type:  fileType(info.Mode()),
	}, nil
}

func ownUser() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// rawControl runs f with conn's file descriptor.
func rawControl(conn any, f func(fd int) error) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return errors.New("the connection has no file descriptor")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err := raw.Control(func(fd uintptr) { inner = f(int(fd)) }); err != nil {
		return err
	}
	return inner
}
