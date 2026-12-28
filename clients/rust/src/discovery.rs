// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//! Finding the service (protocol.md section 3).

use std::collections::HashMap;

use crate::trust::{FileFacts, FileKind, Inspector, SystemInspector};

/// The runtime directory and its endpoint files: the Unix domain sockets on
/// Linux and macOS, the port and token files on Windows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    /// The runtime directory.
    pub directory: String,
    /// `client.sock` (Linux, macOS).
    pub client_socket: Option<String>,
    /// `admin.sock` (Linux, macOS).
    pub admin_socket: Option<String>,
    /// `client.port` (Windows).
    pub client_port_file: Option<String>,
    /// `client.token` (Windows).
    pub client_token_file: Option<String>,
    /// `admin.port` (Windows).
    pub admin_port_file: Option<String>,
}

/// `linux`, `macos` or `windows`, as the rules name this process's.
pub fn current_operating_system() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn strip(path: &str, windows: bool) -> &str {
    let stripped = path.trim_end_matches(|c| c == '/' || (windows && c == '\\'));
    if stripped.is_empty() {
        path
    } else {
        stripped
    }
}

/// The candidate runtime directories in order (protocol.md 3.1):
/// `TSM_RUNTIME_DIR` alone when set (it may list several, separated by `:`,
/// `;` on Windows); on Linux `$XDG_RUNTIME_DIR/tsm`, `/run/user/<uid>/tsm`
/// when that folder is a directory of the user's own closed to everyone
/// else, `/tmp/tsm-<uid>`; on macOS `$TMPDIR/tsm`, `/tmp/tsm-<uid>`; on
/// Windows the `LOCALAPPDATA` folder (none without `LOCALAPPDATA` and
/// `USERPROFILE`). A service binds in the first; a client takes the first
/// holding its endpoint, else the first. `lstat` reads a path itself.
pub fn candidates(
    operating_system: &str,
    environment: &HashMap<String, String>,
    uid: impl FnOnce() -> u32,
    lstat: impl Fn(&str) -> Option<FileFacts>,
) -> Vec<String> {
    let windows = operating_system == "windows";
    let var = |name: &str| environment.get(name).map(String::as_str).unwrap_or("");
    let mut out: Vec<String> = Vec::new();
    if !var("TSM_RUNTIME_DIR").is_empty() {
        let separator = if windows { ';' } else { ':' };
        for entry in var("TSM_RUNTIME_DIR").split(separator) {
            if !entry.is_empty() {
                out.push(strip(entry, windows).to_owned());
            }
        }
    } else if windows {
        let base = if !var("LOCALAPPDATA").is_empty() {
            strip(var("LOCALAPPDATA"), true).to_owned()
        } else if !var("USERPROFILE").is_empty() {
            format!("{}\\AppData\\Local", strip(var("USERPROFILE"), true))
        } else {
            return out;
        };
        out.push(format!("{base}\\TomSecretsManager\\run"));
    } else {
        let user = uid();
        let variable = if operating_system == "macos" {
            "TMPDIR"
        } else {
            "XDG_RUNTIME_DIR"
        };
        let value = var(variable);
        if value.starts_with('/') {
            out.push(format!("{}/tsm", strip(value, false)));
        }
        if operating_system != "macos" {
            let run = format!("/run/user/{user}");
            if let Some(facts) = lstat(&run) {
                if facts.kind == FileKind::Directory
                    && facts.owner == user
                    && facts.mode & 0o077 == 0
                {
                    out.push(format!("{run}/tsm"));
                }
            }
        }
        out.push(format!("/tmp/tsm-{user}"));
    }
    let mut unique: Vec<String> = Vec::new();
    for d in out {
        if !unique.contains(&d) {
            unique.push(d);
        }
    }
    unique
}

/// Which endpoint a program looks for among the candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookFor {
    /// The client endpoint (`client.sock`, Windows `client.port`).
    Client,
    /// The admin endpoint (`admin.sock`, Windows `admin.port`).
    Admin,
}

/// Where a service of this user binds (3.1): the first of [`candidates`] for
/// `operating_system` (others than `macos` and `windows` are treated as
/// `linux`), `environment` and the numeric user id. None when no runtime
/// directory can be named (Windows without `LOCALAPPDATA` and
/// `USERPROFILE`): the service is not running.
pub fn discover(
    operating_system: &str,
    environment: &HashMap<String, String>,
    uid: impl FnOnce() -> u32,
) -> Option<Endpoints> {
    discover_with(operating_system, environment, uid, system_lstat, None)
}

/// [`discover`] with `lstat` reading a path itself and `look_for`: the first
/// candidate holding that endpoint, else the first (None: the first, where
/// a service binds).
pub fn discover_with(
    operating_system: &str,
    environment: &HashMap<String, String>,
    uid: impl FnOnce() -> u32,
    lstat: impl Fn(&str) -> Option<FileFacts>,
    look_for: Option<LookFor>,
) -> Option<Endpoints> {
    let windows = operating_system == "windows";
    let found = candidates(operating_system, environment, uid, lstat);
    let mut directory = found.first()?.clone();
    if let Some(look_for) = look_for {
        let name = match (look_for, windows) {
            (LookFor::Client, false) => "/client.sock",
            (LookFor::Admin, false) => "/admin.sock",
            (LookFor::Client, true) => "\\client.port",
            (LookFor::Admin, true) => "\\admin.port",
        };
        if let Some(d) = found
            .iter()
            .find(|d| std::fs::symlink_metadata(format!("{d}{name}")).is_ok())
        {
            directory = d.clone();
        }
    }
    Some(if windows {
        Endpoints {
            client_port_file: Some(format!("{directory}\\client.port")),
            client_token_file: Some(format!("{directory}\\client.token")),
            admin_port_file: Some(format!("{directory}\\admin.port")),
            directory,
            ..Endpoints::default()
        }
    } else {
        Endpoints {
            client_socket: Some(format!("{directory}/client.sock")),
            admin_socket: Some(format!("{directory}/admin.sock")),
            directory,
            ..Endpoints::default()
        }
    })
}

/// A path itself, read by this OS, or None when it cannot be read.
pub fn system_lstat(path: &str) -> Option<FileFacts> {
    SystemInspector.lstat(path).ok()
}

pub(crate) fn strip_line_end(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

/// The port of a port file's text (decimal 1-65535, no sign or leading zero,
/// at most one trailing LF or CR LF), or None when unreadable.
pub fn read_port_file(text: &str) -> Option<u16> {
    let body = strip_line_end(text);
    let bytes = body.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 5
        || bytes[0] == b'0'
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    body.parse::<u32>()
        .ok()
        .filter(|p| *p <= 65535)
        .map(|p| p as u16)
}

/// The process's user id, for the `/tmp/tsm-<uid>` fallback.
#[cfg(unix)]
pub(crate) fn process_uid() -> u32 {
    extern "C" {
        // POSIX getuid(2): uid_t is a 32-bit unsigned integer on Linux and
        // macOS. std links the C library already; the crate takes no libc
        // dependency for one call.
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes no arguments, cannot fail and has no side
    // effects.
    unsafe { getuid() }
}

/// Windows names no `/tmp/tsm-<uid>`.
#[cfg(not(unix))]
pub(crate) fn process_uid() -> u32 {
    0
}
