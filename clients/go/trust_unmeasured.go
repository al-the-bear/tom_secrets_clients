// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix && !windows

package tsm

func ownUser() (string, error) { return "", errUnmeasured }
