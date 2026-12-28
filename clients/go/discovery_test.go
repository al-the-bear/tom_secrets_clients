// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A client takes the first candidate holding its endpoint, else the first;
// a service binds in the first (protocol.md 3.1).
func TestDiscoverLooksForTheEndpoint(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	osName, list, client := "linux", ":", "client.sock"
	if runtime.GOOS == "windows" {
		osName, list, client = "windows", ";", "client.port"
	}
	env := map[string]string{"TSM_RUNTIME_DIR": a + list + b}
	dirOf := func(lookFor string) string {
		e, ok := DiscoverWith(osName, env, func() int { return 1000 }, nil, lookFor)
		if !ok {
			t.Fatal("no runtime directory")
		}
		return e.Directory
	}
	if got := dirOf("client"); got != a {
		t.Errorf("no endpoint anywhere: %s, want the first %s", got, a)
	}
	if err := os.WriteFile(filepath.Join(b, client), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := dirOf("client"); got != b {
		t.Errorf("the client endpoint in the second: %s, want %s", got, b)
	}
	if got := dirOf("admin"); got != a {
		t.Errorf("no admin endpoint: %s, want the first %s", got, a)
	}
	if got := dirOf(""); got != a {
		t.Errorf("a service binds in the first: %s, want %s", got, a)
	}
}
