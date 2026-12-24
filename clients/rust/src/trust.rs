// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

//! Who answers a client (protocol.md 3.3): what the client measures of the
//! endpoint before it sends anything, `hello` included.
//!
//! 1. On Linux and macOS, before it connects: the runtime directory and
//!    `client.sock` are, read with `lstat` (a link is not followed), a
//!    directory and a socket themselves, belong to the process's user and
//!    give group and others nothing.
//! 2. Once connected: the process answering runs as the process's user
//!    (`SO_PEERCRED` on Linux, `getpeereid` on macOS; on Windows the owner
//!    of the other end of the TCP connection, `GetExtendedTcpTable`, and
//!    its token's user SID). A peer that cannot be measured fails.
//!
//! A Kubernetes node service (`TSM_NODE_SERVICE=1`, [`node_service`];
//! ignored on Windows) is checked against root instead: the directory is
//! root's and writable by root alone, `client.sock` is root's (any mode),
//! and the process answering runs as root, measured also across PID
//! namespaces ([`check_node_files`], [`check_node_peer`]).
//!
//! A failure is [`Error::ServiceUntrusted`] with `details.reason` `owner`,
//! `mode` or `peer_user`. The measuring is an [`Inspector`]: the
//! [`SystemInspector`] by default, another one in tests
//! ([`crate::ClientOptions::inspector`]).

use std::fmt;
use std::io;

use crate::discovery::Endpoints;
use crate::error::{Error, ErrorInfo};
use crate::json::Object;

/// An OS user: the numeric user id on Linux and macOS, the user SID of a
/// process token on Windows (`S-1-5-21-...`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum User {
    /// A Unix user id.
    Uid(u32),
    /// A Windows user SID in its string form.
    Sid(String),
}

impl fmt::Display for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            User::Uid(uid) => write!(f, "{uid}"),
            User::Sid(sid) => f.write_str(sid),
        }
    }
}

/// What a file is, read without following a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A directory.
    Directory,
    /// A Unix domain socket.
    Socket,
    /// A symbolic link.
    Link,
    /// A regular file.
    File,
    /// Anything else (a pipe, a device).
    Other,
}

impl FileKind {
    /// `directory`, `socket`, `link`, `file` or `other`.
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Directory => "directory",
            FileKind::Socket => "socket",
            FileKind::Link => "link",
            FileKind::File => "file",
            FileKind::Other => "other",
        }
    }
}

/// A file as the check reads it with `lstat`: its owner's user id, its
/// permission bits (`0o7777` at most) and what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileFacts {
    /// The owner's numeric user id.
    pub owner: u32,
    /// The permission bits.
    pub mode: u32,
    /// What the file is itself.
    pub kind: FileKind,
}

/// Why an endpoint is not trusted (`details.reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UntrustedReason {
    /// `owner`: the runtime directory or the socket belongs to another
    /// user, is no directory or socket (a link included), or cannot be
    /// read.
    Owner,
    /// `mode`: the runtime directory or the socket is open to group or
    /// others.
    Mode,
    /// `peer_user`: the process answering runs as another user, or its
    /// user cannot be measured.
    PeerUser,
}

impl UntrustedReason {
    /// The reason as `details.reason` carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            UntrustedReason::Owner => "owner",
            UntrustedReason::Mode => "mode",
            UntrustedReason::PeerUser => "peer_user",
        }
    }
}

/// The connection whose other end an [`Inspector`] measures.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Peer<'a> {
    /// A Unix domain socket (Linux, macOS).
    #[cfg(unix)]
    Unix(&'a std::os::unix::net::UnixStream),
    /// A localhost TCP connection (Windows).
    Tcp(&'a std::net::TcpStream),
}

/// What a client measures of the endpoint it is about to use (protocol.md
/// 3.3). [`SystemInspector`] is the default; a test passes its own in
/// [`crate::ClientOptions::inspector`].
pub trait Inspector: fmt::Debug + Send + Sync {
    /// The facts of `path` itself (a link is not followed). An error of
    /// kind [`io::ErrorKind::NotFound`] means it does not exist.
    fn lstat(&self, path: &str) -> io::Result<FileFacts>;

    /// This process's OS user, or None when it cannot be read.
    fn own_user(&self) -> Option<User>;

    /// The OS user of the process at the other end of `peer`, or None when
    /// it cannot be measured.
    fn peer_user(&self, peer: Peer<'_>) -> Option<User>;

    /// The numeric user of the node service answering on `peer` (a Unix
    /// domain socket), also when it runs in another PID namespace: a pod's
    /// program asking its node service, which runs in the node's. Linux's
    /// `SO_PEERCRED` then names no pid (0) but still the user. None when it
    /// cannot be measured. The default measures this OS.
    fn node_peer_user(&self, peer: Peer<'_>) -> Option<u32> {
        sys::node_peer_user(peer)
    }
}

/// The inspector of this OS: `lstat` through `std::fs::symlink_metadata`,
/// the own user through `getuid` (Windows: the process token's user), the
/// peer through `SO_PEERCRED` (Linux), `getpeereid` (macOS and the BSDs) or
/// `GetExtendedTcpTable` and the owning process's token (Windows).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemInspector;

impl Inspector for SystemInspector {
    fn lstat(&self, path: &str) -> io::Result<FileFacts> {
        sys::lstat(path)
    }

    fn own_user(&self) -> Option<User> {
        sys::own_user()
    }

    fn peer_user(&self, peer: Peer<'_>) -> Option<User> {
        sys::peer_user(peer)
    }
}

/// Check 1 of protocol.md 3.3, before a client connects on Linux or macOS:
/// the runtime directory and its `client.sock` are the user's alone.
/// `NotRunning` when either does not exist, `ServiceUntrusted` (`owner`,
/// `mode`) when either is not the user's own.
pub fn check_client_files(endpoints: &Endpoints, inspector: &dyn Inspector) -> crate::Result<()> {
    let own = inspector.own_user();
    let socket = endpoints.client_socket.as_deref().unwrap_or("");
    for (what, path, kind) in [
        (
            "runtime directory",
            endpoints.directory.as_str(),
            FileKind::Directory,
        ),
        ("client socket", socket, FileKind::Socket),
    ] {
        let facts = match inspector.lstat(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::not_running(&format!("no {what} {path}")));
            }
            facts => facts.ok(),
        };
        if let Some((reason, message)) = judge_file(what, facts, kind, own.as_ref()) {
            return Err(untrusted(reason, &message, Some(path)));
        }
    }
    Ok(())
}

/// Check 2 of protocol.md 3.3, once connected and before `hello`: the
/// process answering (`peer`, as measured) runs as this process's user
/// (`own`). `ServiceUntrusted` (`peer_user`) when it does not, or when
/// either is unknown.
pub fn check_client_peer(own: Option<&User>, peer: Option<&User>) -> crate::Result<()> {
    match (own, peer) {
        (Some(own), Some(peer)) if peer_is_own(peer, own) => Ok(()),
        (_, None) => Err(untrusted(
            UntrustedReason::PeerUser,
            "the user of the process answering cannot be read",
            None,
        )),
        (own, Some(peer)) => Err(untrusted(
            UntrustedReason::PeerUser,
            &format!(
                "the process answering runs as user {peer}, not as this user ({})",
                own.map_or_else(|| "unknown".to_owned(), User::to_string)
            ),
            None,
        )),
    }
}

/// Whether `environment` names a node service (`TSM_NODE_SERVICE=1`,
/// exactly `1`): the service a Kubernetes node runs for its pods, in the
/// folder `TSM_RUNTIME_DIR` names. Its folder and socket are root's, and it
/// runs as root. The client ignores it on Windows.
pub fn node_service(environment: &std::collections::HashMap<String, String>) -> bool {
    environment.get("TSM_NODE_SERVICE").map(String::as_str) == Some("1")
}

/// Check 1 for a node service, before a client connects: the runtime
/// directory is a directory of root's that only root writes, and
/// `client.sock` a socket of root's (any mode). `NotRunning` when either
/// does not exist, `ServiceUntrusted` (`owner`, `mode`) otherwise.
pub fn check_node_files(endpoints: &Endpoints, inspector: &dyn Inspector) -> crate::Result<()> {
    let socket = endpoints.client_socket.as_deref().unwrap_or("");
    for (what, path, kind) in [
        (
            "runtime directory",
            endpoints.directory.as_str(),
            FileKind::Directory,
        ),
        ("client socket", socket, FileKind::Socket),
    ] {
        let facts = match inspector.lstat(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::not_running(&format!("no {what} {path}")));
            }
            facts => facts.ok(),
        };
        if let Some((reason, message)) = judge_node_file(what, facts, kind) {
            return Err(untrusted(reason, &message, Some(path)));
        }
    }
    Ok(())
}

/// Check 2 for a node service, once connected and before `hello`: the
/// process answering (`peer`, as [`Inspector::node_peer_user`] measured it)
/// runs as root. `ServiceUntrusted` (`peer_user`) when it does not or cannot
/// be read.
pub fn check_node_peer(peer: Option<u32>) -> crate::Result<()> {
    match peer {
        Some(0) => Ok(()),
        None => Err(untrusted(
            UntrustedReason::PeerUser,
            "the user of the process answering cannot be read",
            None,
        )),
        Some(uid) => Err(untrusted(
            UntrustedReason::PeerUser,
            &format!("the process answering runs as user {uid}, not as root"),
            None,
        )),
    }
}

/// Why `file` (the `what`) is not a node service's, or None when it is: a
/// `kind` itself, root's, and (a directory) writable by root alone; a socket
/// may be open to every user.
fn judge_node_file(
    what: &str,
    file: Option<FileFacts>,
    kind: FileKind,
) -> Option<(UntrustedReason, String)> {
    let Some(file) = file else {
        return Some((UntrustedReason::Owner, format!("the {what} cannot be read")));
    };
    if file.kind != kind {
        return Some((
            UntrustedReason::Owner,
            format!(
                "the {what} is no {} ({})",
                kind.as_str(),
                file.kind.as_str()
            ),
        ));
    }
    if file.owner != 0 {
        return Some((
            UntrustedReason::Owner,
            format!("the {what} belongs to user {}, not to root", file.owner),
        ));
    }
    if kind == FileKind::Directory && file.mode & 0o022 != 0 {
        return Some((
            UntrustedReason::Mode,
            format!(
                "the {what} is writable by others (mode {:o})",
                file.mode & 0o777
            ),
        ));
    }
    None
}

/// The name of the Windows service a system install makes for the user
/// with the SID `user_sid` (`tsm install --system`, protocol.md 3.3): one
/// per user, which only an administrator can create.
pub fn windows_service_name(user_sid: &str) -> String {
    format!("TomSecrets-{user_sid}")
}

/// The SID of the virtual account `NT SERVICE\<service_name>` a Windows
/// service runs as: `S-1-5-80` and the SHA-1 of the upper-cased name in
/// UTF-16LE, read as five little-endian 32-bit numbers (what `sc showsid`
/// shows).
pub fn windows_service_sid(service_name: &str) -> String {
    let bytes: Vec<u8> = service_name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = crate::sha1::sha1(&bytes);
    let mut sid = String::from("S-1-5-80");
    for word in digest.chunks(4) {
        let n = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        sid.push_str(&format!("-{n}"));
    }
    sid
}

/// Whether a peer running as `peer` answers for this process's user `own`
/// (protocol.md 3.3): the same user, or on Windows the account of the
/// service a system install made for that user ([`windows_service_name`]).
pub fn peer_is_own(peer: &User, own: &User) -> bool {
    if peer == own {
        return true;
    }
    match (peer, own) {
        (User::Sid(peer), User::Sid(own)) => {
            own.starts_with("S-1-5-") && *peer == windows_service_sid(&windows_service_name(own))
        }
        _ => false,
    }
}

/// Why `file` (the `what`) is not `own`'s alone, or None when it is: it is
/// a `kind` itself, belongs to the user and gives group and others nothing.
fn judge_file(
    what: &str,
    file: Option<FileFacts>,
    kind: FileKind,
    own: Option<&User>,
) -> Option<(UntrustedReason, String)> {
    let Some(file) = file else {
        return Some((UntrustedReason::Owner, format!("the {what} cannot be read")));
    };
    if file.kind != kind {
        return Some((
            UntrustedReason::Owner,
            format!(
                "the {what} is no {} ({})",
                kind.as_str(),
                file.kind.as_str()
            ),
        ));
    }
    if own != Some(&User::Uid(file.owner)) {
        return Some((
            UntrustedReason::Owner,
            format!(
                "the {what} belongs to user {}, not to this user ({})",
                file.owner,
                own.map_or_else(|| "unknown".to_owned(), User::to_string)
            ),
        ));
    }
    if file.mode & 0o077 != 0 {
        return Some((
            UntrustedReason::Mode,
            format!(
                "the {what} is open to others (mode {:o})",
                file.mode & 0o777
            ),
        ));
    }
    None
}

fn untrusted(reason: UntrustedReason, message: &str, path: Option<&str>) -> Error {
    let mut details = Object::new();
    details.insert("reason".into(), reason.as_str().into());
    let at = path.map(|p| format!(" ({p})")).unwrap_or_default();
    Error::ServiceUntrusted(ErrorInfo::new(
        format!("not this user's secrets service: {message}{at}; nothing was sent"),
        details,
    ))
}

/// The owning PID of the row of a `GetExtendedTcpTable` table
/// (`TCP_TABLE_OWNER_PID_CONNECTIONS`, `AF_INET`) whose local port is
/// `local_port` and whose remote port is `remote_port`, or None.
#[cfg_attr(not(windows), allow(dead_code))]
fn tcp_owner(table: &[u8], local_port: u16, remote_port: u16) -> Option<u32> {
    let dword = |at: usize| -> Option<u32> {
        let b = table.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    // A port in network byte order in the low 16 bits of its DWORD.
    let port = |dw: u32| (((dw & 0xff) << 8) | ((dw >> 8) & 0xff)) as u16;
    let count = dword(0)? as usize;
    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr,
    // remotePort, owningPid; 24 bytes.
    (0..count).find_map(|r| {
        let o = 4 + r * 24;
        let matches = port(dword(o + 8)?) == local_port && port(dword(o + 16)?) == remote_port;
        if matches {
            dword(o + 20)
        } else {
            None
        }
    })
}

/// A SID's binary form as its string form (`S-1-5-21-...`), or None when
/// the bytes are no SID.
#[cfg_attr(not(windows), allow(dead_code))]
fn sid_string(sid: &[u8]) -> Option<String> {
    let (revision, count) = (*sid.first()?, *sid.get(1)? as usize);
    let authority = sid
        .get(2..8)?
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let mut text = format!("S-{revision}-{authority}");
    for i in 0..count {
        let b = sid.get(8 + i * 4..12 + i * 4)?;
        text.push_str(&format!(
            "-{}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        ));
    }
    Some(text)
}

#[cfg(unix)]
mod sys {
    use std::io;
    use std::os::raw::c_int;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::io::AsRawFd;

    use super::{FileFacts, FileKind, Peer, User};

    pub(super) fn lstat(path: &str) -> io::Result<FileFacts> {
        let m = std::fs::symlink_metadata(path)?;
        let t = m.file_type();
        let kind = if t.is_symlink() {
            FileKind::Link
        } else if t.is_dir() {
            FileKind::Directory
        } else if t.is_socket() {
            FileKind::Socket
        } else if t.is_file() {
            FileKind::File
        } else {
            FileKind::Other
        };
        Ok(FileFacts {
            owner: m.uid(),
            mode: m.mode() & 0o7777,
            kind,
        })
    }

    pub(super) fn own_user() -> Option<User> {
        Some(User::Uid(crate::discovery::process_uid()))
    }

    pub(super) fn peer_user(peer: Peer<'_>) -> Option<User> {
        match peer {
            Peer::Unix(s) => peer_uid(s.as_raw_fd()).map(User::Uid),
            // A localhost TCP peer is measured on Windows only.
            Peer::Tcp(_) => None,
        }
    }

    pub(super) fn node_peer_user(peer: Peer<'_>) -> Option<u32> {
        match peer {
            Peer::Unix(s) => peer_uid_any_namespace(s.as_raw_fd()),
            Peer::Tcp(_) => None,
        }
    }

    /// The peer's user, only when it names a pid (the same PID namespace).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_uid(fd: c_int) -> Option<u32> {
        let (pid, uid) = peer_cred(fd)?;
        (pid > 0).then_some(uid)
    }

    /// The peer's user, also from another PID namespace, where the kernel
    /// names no pid (0) but still the user.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_uid_any_namespace(fd: c_int) -> Option<u32> {
        peer_cred(fd).map(|(_, uid)| uid)
    }

    /// `SO_PEERCRED`: the peer's pid and user.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_cred(fd: c_int) -> Option<(i32, u32)> {
        use std::os::raw::c_void;
        // struct ucred {pid_t pid; uid_t uid; gid_t gid;}
        #[repr(C)]
        struct Ucred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        extern "C" {
            // getsockopt(2); socklen_t is a 32-bit unsigned integer.
            fn getsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *mut c_void,
                length: *mut u32,
            ) -> c_int;
        }
        const SOL_SOCKET: c_int = 1;
        const SO_PEERCRED: c_int = 17;
        let mut cred = Ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut length = std::mem::size_of::<Ucred>() as u32;
        // SAFETY: `cred` and `length` are valid for writes of the sizes
        // given; the kernel writes at most `length` bytes.
        let result = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut Ucred).cast(),
                &mut length,
            )
        };
        if result != 0 || length as usize != std::mem::size_of::<Ucred>() {
            return None;
        }
        Some((cred.pid, cred.uid))
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    fn peer_uid(fd: c_int) -> Option<u32> {
        extern "C" {
            // getpeereid(3): uid_t and gid_t are 32-bit unsigned integers.
            fn getpeereid(fd: c_int, uid: *mut u32, gid: *mut u32) -> c_int;
        }
        let (mut uid, mut gid) = (u32::MAX, u32::MAX);
        // SAFETY: `uid` and `gid` are valid for writes of a u32 each.
        let result = unsafe { getpeereid(fd, &mut uid, &mut gid) };
        (result == 0).then_some(uid)
    }

    /// `getpeereid` names the user whatever namespace the peer runs in.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn peer_uid_any_namespace(fd: c_int) -> Option<u32> {
        peer_uid(fd)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    fn peer_uid(_fd: c_int) -> Option<u32> {
        // No call known here: a peer that cannot be measured fails.
        None
    }
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::os::raw::c_void;

    use super::{sid_string, tcp_owner, FileFacts, Peer, User};

    type Handle = *mut c_void;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            address_family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: i32,
            information: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn GetLengthSid(sid: *const c_void) -> u32;
    }

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: i32 = 4;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: i32 = 1;

    pub(super) fn lstat(_path: &str) -> io::Result<FileFacts> {
        // Windows has no file checks: its endpoint is a port.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no Unix files on Windows",
        ))
    }

    pub(super) fn node_peer_user(_peer: Peer<'_>) -> Option<u32> {
        // Windows has no node service.
        None
    }

    pub(super) fn own_user() -> Option<User> {
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no
        // closing.
        token_user(unsafe { GetCurrentProcess() })
    }

    pub(super) fn peer_user(peer: Peer<'_>) -> Option<User> {
        let Peer::Tcp(stream) = peer;
        let service = stream.peer_addr().ok()?.port();
        let own = stream.local_addr().ok()?.port();
        // The service's end: its local port is the service's, its remote
        // port this client's.
        let pid = tcp_owner(&tcp_table()?, service, own)?;
        // SAFETY: OpenProcess takes plain values; a null handle is a
        // failure.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let user = token_user(process);
        // SAFETY: `process` is a handle this function opened.
        unsafe { CloseHandle(process) };
        user
    }

    /// The IPv4 TCP connections with their owning PIDs, as the bytes of a
    /// MIB_TCPTABLE_OWNER_PID.
    fn tcp_table() -> Option<Vec<u8>> {
        let mut size = 0u32;
        for _ in 0..4 {
            // u32 words: the table is DWORD-aligned.
            let mut buffer = vec![0u32; (size as usize + 3) / 4 + 256];
            let mut length = (buffer.len() * 4) as u32;
            // SAFETY: `buffer` is valid for writes of `length` bytes.
            let result = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut length,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if result == 0 {
                let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
                return Some(bytes[..(length as usize).min(bytes.len())].to_vec());
            }
            if result != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            size = length;
        }
        None
    }

    /// The user SID of `process`'s token.
    fn token_user(process: Handle) -> Option<User> {
        let mut token: Handle = std::ptr::null_mut();
        // SAFETY: `token` is valid for the write of one handle.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let user = token_sid(token);
        // SAFETY: `token` is a handle this function opened.
        unsafe { CloseHandle(token) };
        user.map(User::Sid)
    }

    fn token_sid(token: Handle) -> Option<String> {
        // TOKEN_USER {SID_AND_ATTRIBUTES {PSID Sid; DWORD Attributes}}, the
        // SID behind it in the same buffer; u64 words keep the pointer
        // aligned.
        let mut buffer = vec![0u64; 64];
        let mut returned = 0u32;
        // SAFETY: `buffer` is valid for writes of the length given.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: on success the buffer starts with a TOKEN_USER whose
        // first member is a pointer to the SID.
        let sid = unsafe { *(buffer.as_ptr() as *const *const c_void) };
        // SAFETY: `sid` points to the SID GetTokenInformation wrote, inside
        // `buffer`, which lives until the end of this function.
        unsafe {
            if sid.is_null() || IsValidSid(sid) == 0 {
                return None;
            }
            let length = GetLengthSid(sid) as usize;
            sid_string(std::slice::from_raw_parts(sid as *const u8, length))
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod sys {
    use std::io;

    use super::{FileFacts, Peer, User};

    pub(super) fn lstat(_path: &str) -> io::Result<FileFacts> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no lstat here"))
    }

    pub(super) fn own_user() -> Option<User> {
        None
    }

    pub(super) fn peer_user(_peer: Peer<'_>) -> Option<User> {
        None
    }

    pub(super) fn node_peer_user(_peer: Peer<'_>) -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(owner: u32, mode: u32, kind: FileKind) -> FileFacts {
        FileFacts { owner, mode, kind }
    }

    fn reason(e: &Error) -> (&'static str, Option<&str>) {
        (e.kind().map_or("", |k| k.as_str()), e.reason())
    }

    #[test]
    fn judging_files() {
        let own = User::Uid(501);
        let dir = FileKind::Directory;
        let judge = |f: Option<FileFacts>| judge_file("runtime directory", f, dir, Some(&own));
        assert_eq!(judge(Some(facts(501, 0o700, dir))), None);
        assert_eq!(judge(Some(facts(501, 0o1700, dir))), None);
        let cases = [
            (None, UntrustedReason::Owner),
            (
                Some(facts(501, 0o777, FileKind::Link)),
                UntrustedReason::Owner,
            ),
            (
                Some(facts(501, 0o600, FileKind::File)),
                UntrustedReason::Owner,
            ),
            (Some(facts(0, 0o700, dir)), UntrustedReason::Owner),
            (Some(facts(501, 0o755, dir)), UntrustedReason::Mode),
            (Some(facts(501, 0o750, dir)), UntrustedReason::Mode),
            (Some(facts(501, 0o701, dir)), UntrustedReason::Mode),
            (Some(facts(0, 0o777, dir)), UntrustedReason::Owner),
        ];
        for (f, want) in cases {
            assert_eq!(judge(f).map(|(r, _)| r), Some(want), "{f:?}");
        }
        // An own user that cannot be read trusts no file.
        let unknown = judge_file(
            "client socket",
            Some(facts(501, 0o600, FileKind::Socket)),
            FileKind::Socket,
            None,
        );
        assert_eq!(unknown.map(|(r, _)| r), Some(UntrustedReason::Owner));
    }

    #[derive(Debug)]
    struct Recorded {
        directory: io::Result<FileFacts>,
        socket: io::Result<FileFacts>,
    }

    fn copy(r: &io::Result<FileFacts>) -> io::Result<FileFacts> {
        match r {
            Ok(f) => Ok(*f),
            Err(e) => Err(io::Error::new(e.kind(), "recorded")),
        }
    }

    impl Inspector for Recorded {
        fn lstat(&self, path: &str) -> io::Result<FileFacts> {
            copy(if path.ends_with("client.sock") {
                &self.socket
            } else {
                &self.directory
            })
        }
        fn own_user(&self) -> Option<User> {
            Some(User::Uid(501))
        }
        fn peer_user(&self, _peer: Peer<'_>) -> Option<User> {
            None
        }
    }

    #[test]
    fn checking_recorded_files() {
        let endpoints = crate::discover("macos", &Default::default(), || 501).unwrap();
        let dir = Ok(facts(501, 0o700, FileKind::Directory));
        let sock = Ok(facts(501, 0o600, FileKind::Socket));
        let missing = || Err(io::Error::from(io::ErrorKind::NotFound));
        let denied = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let check =
            |directory, socket| check_client_files(&endpoints, &Recorded { directory, socket });
        assert!(check(copy(&dir), copy(&sock)).is_ok());
        let e = check(missing(), copy(&sock)).unwrap_err();
        assert_eq!(reason(&e), ("not_running", None));
        let e = check(copy(&dir), missing()).unwrap_err();
        assert_eq!(reason(&e), ("not_running", None));
        let e = check(denied(), copy(&sock)).unwrap_err();
        assert_eq!(reason(&e), ("service_untrusted", Some("owner")));
        let e = check(copy(&dir), Ok(facts(501, 0o666, FileKind::Socket))).unwrap_err();
        assert_eq!(reason(&e), ("service_untrusted", Some("mode")));
        assert!(e
            .to_string()
            .contains("client socket is open to others (mode 666)"));
        assert!(e.to_string().ends_with("; nothing was sent"));
        let e = check(Ok(facts(501, 0o700, FileKind::Link)), copy(&sock)).unwrap_err();
        assert_eq!(reason(&e), ("service_untrusted", Some("owner")));
        let e = check(copy(&dir), Ok(facts(502, 0o600, FileKind::Socket))).unwrap_err();
        assert_eq!(reason(&e), ("service_untrusted", Some("owner")));
        assert!(e
            .to_string()
            .contains("belongs to user 502, not to this user (501)"));
    }

    #[test]
    fn a_node_service_is_roots() {
        // K-A (protocol.md 3.3): a folder of root's only root writes, a
        // socket of root's (any mode), root answering.
        let endpoints = crate::discover("linux", &Default::default(), || 501).unwrap();
        let dir = facts(0, 0o755, FileKind::Directory);
        let sock = facts(0, 0o666, FileKind::Socket);
        let check =
            |directory, socket| check_node_files(&endpoints, &Recorded { directory, socket });
        assert!(check(Ok(dir), Ok(sock)).is_ok());
        assert!(check_node_peer(Some(0)).is_ok());
        let env = |v: Option<&str>| {
            v.map(|v| ("TSM_NODE_SERVICE".to_owned(), v.to_owned()))
                .into_iter()
                .collect()
        };
        assert!(node_service(&env(Some("1"))));
        assert!(!node_service(&env(Some("yes"))));
        assert!(!node_service(&env(Some(" 1"))));
        assert!(!node_service(&env(None)));
        let denied = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let missing = || Err(io::Error::from(io::ErrorKind::NotFound));
        let e = check(missing(), Ok(sock)).unwrap_err();
        assert_eq!(reason(&e), ("not_running", None));
        let e = check(Ok(dir), missing()).unwrap_err();
        assert_eq!(reason(&e), ("not_running", None));
        let directories: [(io::Result<FileFacts>, &str); 5] = [
            (Ok(facts(1000, 0o700, FileKind::Directory)), "owner"),
            (Ok(facts(0, 0o775, FileKind::Directory)), "mode"),
            (Ok(facts(0, 0o757, FileKind::Directory)), "mode"),
            (Ok(facts(0, 0o777, FileKind::Link)), "owner"),
            (denied(), "owner"),
        ];
        for (directory, want) in directories {
            let shown = format!("{directory:?}");
            let e = check(directory, Ok(sock)).unwrap_err();
            assert_eq!(reason(&e), ("service_untrusted", Some(want)), "{shown}");
        }
        let sockets = [
            (facts(1000, 0o666, FileKind::Socket), "owner"),
            (facts(0, 0o666, FileKind::File), "owner"),
        ];
        for (socket, want) in sockets {
            let e = check(Ok(dir), Ok(socket)).unwrap_err();
            assert_eq!(reason(&e), ("service_untrusted", Some(want)), "{socket:?}");
        }
        let e = check(Ok(facts(1000, 0o700, FileKind::Directory)), Ok(sock)).unwrap_err();
        assert!(e.to_string().contains("belongs to user 1000, not to root"));
        let e = check(Ok(facts(0, 0o775, FileKind::Directory)), Ok(sock)).unwrap_err();
        assert!(e.to_string().contains("writable by others (mode 775)"));
        for peer in [Some(1000), None] {
            let e = check_node_peer(peer).unwrap_err();
            assert_eq!(reason(&e), ("service_untrusted", Some("peer_user")));
        }
        assert!(check_node_peer(Some(1000))
            .unwrap_err()
            .to_string()
            .contains("runs as user 1000, not as root"));
    }

    #[test]
    fn checking_recorded_peers() {
        let me = User::Uid(501);
        assert!(check_client_peer(Some(&me), Some(&User::Uid(501))).is_ok());
        for (own, peer) in [
            (Some(&me), Some(User::Uid(0))),
            (Some(&me), None),
            (None, Some(User::Uid(501))),
            (None, None),
        ] {
            let e = check_client_peer(own, peer.as_ref()).unwrap_err();
            assert_eq!(reason(&e), ("service_untrusted", Some("peer_user")));
        }
        let sid = User::Sid("S-1-5-21-1-2-3-1001".into());
        assert!(check_client_peer(Some(&sid), Some(&sid.clone())).is_ok());
        let system = User::Sid("S-1-5-18".into());
        let e = check_client_peer(Some(&sid), Some(&system)).unwrap_err();
        assert!(e.to_string().contains("runs as user S-1-5-18"));
    }

    #[test]
    fn the_account_of_the_users_own_system_service() {
        // Recorded on a Windows 11 host with `sc.exe showsid <name>`.
        assert_eq!(
            windows_service_sid("TomSecrets-S-1-5-21-1-2-3-1001"),
            "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722"
        );
        assert_eq!(
            windows_service_sid("TomSecrets-Test"),
            "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264"
        );
        // The name is upper-cased first, as Windows does.
        assert_eq!(
            windows_service_sid("tomsecrets-test"),
            windows_service_sid("TomSecrets-Test")
        );
        assert_eq!(
            windows_service_name("S-1-5-21-1-2-3-1001"),
            "TomSecrets-S-1-5-21-1-2-3-1001"
        );
        let user = User::Sid("S-1-5-21-1-2-3-1001".into());
        let service = User::Sid(windows_service_sid(&windows_service_name(
            "S-1-5-21-1-2-3-1001",
        )));
        let other = User::Sid(windows_service_sid(&windows_service_name(
            "S-1-5-21-1-2-3-1002",
        )));
        assert!(peer_is_own(&user, &user));
        assert!(peer_is_own(&service, &user));
        assert!(!peer_is_own(&other, &user));
        assert!(!peer_is_own(&User::Sid("S-1-5-18".into()), &user));
        assert!(peer_is_own(&User::Uid(501), &User::Uid(501)));
        assert!(!peer_is_own(&User::Uid(0), &User::Uid(501)));
        assert!(check_client_peer(Some(&user), Some(&service)).is_ok());
        let e = check_client_peer(Some(&user), Some(&other)).unwrap_err();
        assert_eq!(reason(&e), ("service_untrusted", Some("peer_user")));
    }

    #[test]
    fn reading_a_tcp_table() {
        // Two rows: the service's end (local 50000, remote 61000, pid 77)
        // and the client's end (local 61000, remote 50000, pid 88).
        let swap = |p: u16| u32::from(p.to_be());
        let row = |local: u16, remote: u16, pid: u32| -> Vec<u8> {
            [5, 0x0100_007f, swap(local), 0x0100_007f, swap(remote), pid]
                .iter()
                .flat_map(|w: &u32| w.to_le_bytes())
                .collect()
        };
        let mut table = 2u32.to_le_bytes().to_vec();
        table.extend(row(50000, 61000, 77));
        table.extend(row(61000, 50000, 88));
        assert_eq!(tcp_owner(&table, 50000, 61000), Some(77));
        assert_eq!(tcp_owner(&table, 61000, 50000), Some(88));
        assert_eq!(tcp_owner(&table, 50000, 1), None);
        // A table cut short is read as far as it goes.
        assert_eq!(tcp_owner(&table[..30], 61000, 50000), None);
    }

    #[test]
    fn formatting_a_sid() {
        let mut sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, 3, 1001] {
            sid.extend(sub.to_le_bytes());
        }
        assert_eq!(sid_string(&sid).as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(
            sid_string(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(sid_string(&sid[..10]), None);
    }

    #[cfg(unix)]
    #[test]
    fn measuring_this_system() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let dir = std::env::temp_dir().join(format!("tsm-rs-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (served, _) = listener.accept().unwrap();
        let own = SystemInspector.own_user();
        assert!(own.is_some());
        assert_eq!(SystemInspector.peer_user(Peer::Unix(&client)), own);
        assert_eq!(SystemInspector.peer_user(Peer::Unix(&served)), own);
        let node = SystemInspector.node_peer_user(Peer::Unix(&client));
        assert_eq!(node.map(User::Uid), own);
        let facts = SystemInspector.lstat(path.to_str().unwrap()).unwrap();
        assert_eq!(facts.kind, FileKind::Socket);
        assert_eq!(Some(User::Uid(facts.owner)), own);
        let facts = SystemInspector.lstat(dir.to_str().unwrap()).unwrap();
        assert_eq!(facts.kind, FileKind::Directory);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert_eq!(
            SystemInspector.lstat(link.to_str().unwrap()).unwrap().kind,
            FileKind::Link
        );
        let missing = SystemInspector
            .lstat(dir.join("none").to_str().unwrap())
            .unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
