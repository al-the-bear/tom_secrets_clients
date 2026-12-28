// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package tsm

import (
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Endpoints are the runtime directory and its endpoint files (protocol.md
// section 3): the Unix domain sockets on Linux and macOS, the port and
// token files on Windows; the names a platform does not use are "".
type Endpoints struct {
	Directory       string
	ClientSocket    string
	AdminSocket     string
	ClientPortFile  string
	ClientTokenFile string
	AdminPortFile   string
}

// CurrentOperatingSystem is "linux", "macos" or "windows", as the rules name
// this process's.
func CurrentOperatingSystem() string {
	switch runtime.GOOS {
	case "windows":
		return "windows"
	case "darwin", "ios":
		return "macos"
	}
	return "linux"
}

func stripSeparators(path string, windows bool) string {
	end := len(path)
	for end > 0 && (path[end-1] == '/' || (windows && path[end-1] == '\\')) {
		end--
	}
	if end == 0 {
		return path
	}
	return path[:end]
}

// Candidates are the candidate runtime directories in order (protocol.md
// 3.1): TSM_RUNTIME_DIR alone when set (it may list several, separated by
// ":", ";" on Windows); on Linux $XDG_RUNTIME_DIR/tsm, /run/user/<uid>/tsm
// when that folder is a directory of the user's own closed to everyone
// else, /tmp/tsm-<uid>; on macOS $TMPDIR/tsm, /tmp/tsm-<uid>; on Windows
// the LOCALAPPDATA folder (none without LOCALAPPDATA and USERPROFILE). A
// service binds in the first; a client takes the first holding its
// endpoint, else the first. lstat reads a path itself (nil: this OS).
func Candidates(operatingSystem string, environment map[string]string, uid func() int, lstat func(path string) (FileFacts, error)) []string {
	windows := operatingSystem == "windows"
	var out []string
	if override := environment["TSM_RUNTIME_DIR"]; override != "" {
		separator := ":"
		if windows {
			separator = ";"
		}
		for _, entry := range strings.Split(override, separator) {
			if entry != "" {
				out = append(out, stripSeparators(entry, windows))
			}
		}
	} else if windows {
		local, profile := environment["LOCALAPPDATA"], environment["USERPROFILE"]
		var base string
		switch {
		case local != "":
			base = stripSeparators(local, true)
		case profile != "":
			base = stripSeparators(profile, true) + `\AppData\Local`
		default:
			return nil
		}
		out = append(out, base+`\TomSecretsManager\run`)
	} else {
		user := uid()
		variable := "XDG_RUNTIME_DIR"
		if operatingSystem == "macos" {
			variable = "TMPDIR"
		}
		if value := environment[variable]; strings.HasPrefix(value, "/") {
			out = append(out, stripSeparators(value, false)+"/tsm")
		}
		if operatingSystem != "macos" {
			if lstat == nil {
				lstat = lstatFacts
			}
			run := "/run/user/" + strconv.Itoa(user)
			facts, err := lstat(run)
			if err == nil && facts.Type == "directory" &&
				facts.Owner == strconv.Itoa(user) && facts.Mode.Perm()&0o077 == 0 {
				out = append(out, run+"/tsm")
			}
		}
		out = append(out, "/tmp/tsm-"+strconv.Itoa(user))
	}
	seen := map[string]bool{}
	var unique []string
	for _, d := range out {
		if !seen[d] {
			seen[d] = true
			unique = append(unique, d)
		}
	}
	return unique
}

// Discover finds where a service of this user binds (3.1): the first of
// [Candidates] for operatingSystem (others than "macos" and "windows" are
// treated as "linux"), environment and the numeric user id. ok is false
// when no runtime directory can be named (Windows without LOCALAPPDATA and
// USERPROFILE): the service is not running.
func Discover(operatingSystem string, environment map[string]string, uid func() int) (endpoints Endpoints, ok bool) {
	return DiscoverWith(operatingSystem, environment, uid, nil, "")
}

// DiscoverWith is [Discover] with lstat reading a path itself (nil: this
// OS) and lookFor "client" or "admin": the first candidate holding that
// endpoint, else the first ("" the first, where a service binds).
func DiscoverWith(operatingSystem string, environment map[string]string, uid func() int, lstat func(path string) (FileFacts, error), lookFor string) (endpoints Endpoints, ok bool) {
	windows := operatingSystem == "windows"
	candidates := Candidates(operatingSystem, environment, uid, lstat)
	if len(candidates) == 0 {
		return Endpoints{}, false
	}
	directory := candidates[0]
	if lookFor != "" {
		name, separator := lookFor+".sock", "/"
		if windows {
			name, separator = lookFor+".port", `\`
		}
		for _, d := range candidates {
			if _, err := os.Lstat(d + separator + name); err == nil {
				directory = d
				break
			}
		}
	}
	if windows {
		return Endpoints{
			Directory:       directory,
			ClientPortFile:  directory + `\client.port`,
			ClientTokenFile: directory + `\client.token`,
			AdminPortFile:   directory + `\admin.port`,
		}, true
	}
	return Endpoints{
		Directory:    directory,
		ClientSocket: directory + "/client.sock",
		AdminSocket:  directory + "/admin.sock",
	}, true
}

// processEnvironment is this process's environment as a map.
func processEnvironment() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			out[kv[:i]] = kv[i+1:]
		}
	}
	return out
}

func stripLineEnd(text string) string {
	if strings.HasSuffix(text, "\r\n") {
		return text[:len(text)-2]
	}
	return strings.TrimSuffix(text, "\n")
}

var portPattern = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)

// ReadPortFile is the port a port file's text names (decimal 1-65535, no
// sign or leading zero, at most one trailing LF or CR LF); ok is false
// when it is unreadable.
func ReadPortFile(text string) (port int, ok bool) {
	body := stripLineEnd(text)
	if !portPattern.MatchString(body) {
		return 0, false
	}
	port, _ = strconv.Atoi(body)
	return port, port <= 65535
}
