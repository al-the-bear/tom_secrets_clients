// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package tsm

import "os"

// lstatFacts: an OS without Unix file owners measures no file, so the check
// fails once the file exists (Windows checks no files, protocol.md 3.3).
func lstatFacts(path string) (FileFacts, error) {
	if _, err := os.Lstat(path); err != nil {
		return FileFacts{}, err
	}
	return FileFacts{}, errUnmeasured
}
