# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Who answers a client (protocol.md 3.3).

Before a client sends anything, ``hello`` included, it checks that the
runtime directory and ``client.sock`` are its user's alone (Linux, macOS,
before it connects) and that the process answering runs as its user (every
OS, once connected). A check that fails is :data:`ErrorKind.SERVICE_UNTRUSTED`
with ``details.reason`` ``owner``, ``mode`` or ``peer_user``.

What is measured goes through an :class:`Inspector`; the system's,
:class:`SystemInspector`, is the default, and a test hands the clients its
own (``inspector=``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import socket
import stat
import struct
import sys
from typing import Any, Optional, Tuple, Union

from .discovery import Endpoints
from .errors import ErrorKind, SecretsError, not_running

#: The reasons of ``service_untrusted`` a client reports.
REASON_OWNER = "owner"
REASON_MODE = "mode"
REASON_PEER_USER = "peer_user"

#: An OS user: a number on Linux and macOS, a SID string on Windows.
User = Union[int, str]


@dataclasses.dataclass(frozen=True)
class FileFacts:
    """A file as the check reads it, itself (a link is not followed): its
    owner's numeric id, its permission bits and its type (``directory``,
    ``socket``, ``link``, ``file`` or ``other``)."""

    owner: int
    mode: int
    type: str


def _type_of(st_mode: int) -> str:
    if stat.S_ISDIR(st_mode):
        return "directory"
    if stat.S_ISSOCK(st_mode):
        return "socket"
    if stat.S_ISLNK(st_mode):
        return "link"
    if stat.S_ISREG(st_mode):
        return "file"
    return "other"


def lstat_facts(path: str) -> Optional[FileFacts]:
    """The facts of ``path`` itself, read with ``lstat``, or None when it
    cannot be read (also when it does not exist)."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return None
    return FileFacts(st.st_uid, stat.S_IMODE(st.st_mode), _type_of(st.st_mode))


def judge_file(
    what: str, facts: Optional[FileFacts], expected_type: str, own_user: Any
) -> Optional[Tuple[str, str]]:
    """Why the ``what`` is not ``own_user``'s alone, as ``(reason,
    message)``, or None when it is: it is an ``expected_type`` itself (no
    link to one), belongs to the user and gives group and others nothing."""
    if facts is None:
        return REASON_OWNER, f"the {what} cannot be read"
    if facts.type != expected_type:
        return REASON_OWNER, f"the {what} is no {expected_type} ({facts.type})"
    if own_user is None or facts.owner != own_user:
        return (
            REASON_OWNER,
            f"the {what} belongs to user {facts.owner}, not to this user "
            f"({own_user})",
        )
    if facts.mode & 0o077:
        return (
            REASON_MODE,
            f"the {what} is open to others (mode {facts.mode & 0o777:o})",
        )
    return None


def untrusted(reason: str, message: str, path: Optional[str] = None) -> SecretsError:
    """The ``service_untrusted`` error of ``reason``."""
    where = "" if path is None else f" ({path})"
    return SecretsError(
        ErrorKind.SERVICE_UNTRUSTED,
        f"not this user's secrets service: {message}{where}; nothing was sent",
        {"reason": reason},
    )


def _is_windows() -> bool:
    return sys.platform.startswith("win")


def own_user() -> Optional[User]:
    """This process's OS user: ``getuid()``, or on Windows its token's user
    SID; None when it cannot be read."""
    try:
        if _is_windows():
            return windows_process_sid(os.getpid())
        return os.getuid()
    except Exception:  # anything that cannot be measured fails the check
        return None


#: Linux ``SO_PEERCRED`` (``SOL_SOCKET``, option 17): ``struct ucred {pid_t
#: pid; uid_t uid; gid_t gid;}``.
_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
#: macOS ``LOCAL_PEERCRED`` (``SOL_LOCAL`` 0, option 1): ``struct xucred
#: {u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16];}``
#: (76 bytes).
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 1
_XUCRED_SIZE = 76


def peer_user(sock: Any) -> Optional[User]:
    """The OS user of the process at the other end of ``sock``, a
    connection this process opened (a socket, or asyncio's view of one): a
    number on Linux and macOS (a Unix domain socket), a SID string on
    Windows (a localhost TCP connection); None when the OS names none."""
    try:
        if _is_windows():
            service_port = sock.getpeername()[1]
            own_port = sock.getsockname()[1]
            owner = windows_tcp_owner(local_port=service_port, remote_port=own_port)
            return None if owner is None else windows_process_sid(owner)
        if sys.platform == "darwin":
            raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_SIZE)
            if len(raw) < 8:
                return None
            return struct.unpack_from("=I", raw, 4)[0]
        if sys.platform.startswith("linux"):
            raw = sock.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, 12)
            if len(raw) < 12:
                return None
            pid, uid, _ = struct.unpack("=iII", raw[:12])
            return uid if pid > 0 else None
    except Exception:  # anything that cannot be measured fails the check
        return None
    return None


def peer_user_any_namespace(sock: Any) -> Optional[int]:
    """The numeric user of the process at the other end of the Unix domain
    socket ``sock`` (Linux, macOS), also when it runs in another PID
    namespace: a pod's program asking its node service, which runs in the
    node's. Linux's ``SO_PEERCRED`` then names no pid (0) but still the
    user. None elsewhere or when it cannot be read."""
    try:
        if sys.platform == "darwin":
            raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_SIZE)
            return struct.unpack_from("=I", raw, 4)[0] if len(raw) >= 8 else None
        if sys.platform.startswith("linux"):
            raw = sock.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, 12)
            return struct.unpack("=iII", raw[:12])[1] if len(raw) >= 12 else None
    except Exception:  # anything that cannot be measured fails the check
        return None
    return None


class Inspector:
    """What a client measures of the endpoint it is about to use. Subclass
    it to replace a measurement (tests); this class measures this OS."""

    def exists(self, path: str) -> bool:
        """Whether ``path`` exists (a link counts, whatever it points to)."""
        return os.path.lexists(path)

    def lstat(self, path: str) -> Optional[FileFacts]:
        """The facts of ``path`` itself, or None when it cannot be read."""
        return lstat_facts(path)

    def own_user(self) -> Optional[User]:
        """This process's OS user."""
        return own_user()

    def peer_user(self, sock: Any) -> Optional[User]:
        """The OS user of the process at the other end of ``sock``."""
        return peer_user(sock)

    def node_peer_user(self, sock: Any) -> Optional[int]:
        """The OS user of the node service answering on ``sock``, also from
        another PID namespace (:func:`peer_user_any_namespace`)."""
        return peer_user_any_namespace(sock)


#: The inspector of this OS, the clients' default.
SystemInspector = Inspector


def check_client_files(endpoints: Endpoints, inspector: Inspector) -> None:
    """Check 1 of protocol.md 3.3, before a client connects on Linux or
    macOS: the runtime directory and its ``client.sock`` are the user's
    alone. Raises ``not_running`` when either is missing,
    ``service_untrusted`` when either is not the user's own."""
    own = inspector.own_user()
    for what, path, expected in (
        ("runtime directory", endpoints.directory, "directory"),
        ("client socket", endpoints.client_socket or "", "socket"),
    ):
        if not inspector.exists(path):
            raise not_running(f"no {what} {path}")
        why = judge_file(what, inspector.lstat(path), expected, own)
        if why is not None:
            raise untrusted(why[0], why[1], path)


# --------------------------------------------------------------------------
# The node service (K-A, protocol.md 3.3, 6.29)
# --------------------------------------------------------------------------


def node_service(environment: Any) -> bool:
    """Whether ``environment`` names a node service (``TSM_NODE_SERVICE=1``):
    the service a Kubernetes node runs for its pods, in the folder
    ``TSM_RUNTIME_DIR`` names. Its folder and socket are root's, and it runs
    as root. Ignored on Windows."""
    return environment.get("TSM_NODE_SERVICE") == "1"


def judge_node_file(
    what: str, facts: Optional[FileFacts], expected_type: str
) -> Optional[Tuple[str, str]]:
    """Why the ``what`` is not a node service's, as ``(reason, message)``,
    or None when it is: an ``expected_type`` itself, root's, and (a
    directory) writable by root alone; a socket may be open to every user."""
    if facts is None:
        return REASON_OWNER, f"the {what} cannot be read"
    if facts.type != expected_type:
        return REASON_OWNER, f"the {what} is no {expected_type} ({facts.type})"
    if facts.owner != 0:
        return REASON_OWNER, f"the {what} belongs to user {facts.owner}, not to root"
    if expected_type == "directory" and facts.mode & 0o022:
        return (
            REASON_MODE,
            f"the {what} is writable by others (mode {facts.mode & 0o777:o})",
        )
    return None


def check_node_files(endpoints: Endpoints, inspector: Inspector) -> None:
    """Check 1 for a node service: the runtime directory is a directory of
    root's that only root writes, and ``client.sock`` a socket of root's.
    Raises ``not_running`` when either is missing, ``service_untrusted``
    otherwise."""
    for what, path, expected in (
        ("runtime directory", endpoints.directory, "directory"),
        ("client socket", endpoints.client_socket or "", "socket"),
    ):
        if not inspector.exists(path):
            raise not_running(f"no {what} {path}")
        why = judge_node_file(what, inspector.lstat(path), expected)
        if why is not None:
            raise untrusted(why[0], why[1], path)


def check_node_peer(sock: Any, inspector: Inspector) -> None:
    """Check 2 for a node service: the process answering runs as root."""
    peer = inspector.node_peer_user(sock)
    if peer == 0:
        return
    raise untrusted(
        REASON_PEER_USER,
        "the user of the process answering cannot be read"
        if peer is None
        else f"the process answering runs as user {peer}, not as root",
    )


def windows_service_name(user_sid: str) -> str:
    """The name of the Windows service a system install makes for the user
    with the SID ``user_sid`` (``tsm install --system``, protocol.md 3.3):
    one per user, which only an administrator can create."""
    return f"TomSecrets-{user_sid}"


def windows_service_sid(service_name: str) -> str:
    """The SID of the virtual account ``NT SERVICE\\<service_name>`` a
    Windows service runs as: ``S-1-5-80`` and the SHA-1 of the upper-cased
    name in UTF-16LE, read as five little-endian 32-bit numbers (what ``sc
    showsid`` shows)."""
    digest = hashlib.sha1(service_name.upper().encode("utf-16-le")).digest()
    return "S-1-5-80-" + "-".join(str(n) for n in struct.unpack("<5I", digest))


def peer_is_own(peer: Optional[User], own: Optional[User]) -> bool:
    """Whether a peer running as ``peer`` answers for this process's user
    ``own`` (protocol.md 3.3): the same user, or on Windows the account of
    the service a system install made for that user
    (:func:`windows_service_name`)."""
    if peer is None or own is None:
        return False
    if peer == own:
        return True
    return (
        isinstance(own, str)
        and isinstance(peer, str)
        and own.startswith("S-1-5-")
        and peer == windows_service_sid(windows_service_name(own))
    )


def check_client_peer(sock: Any, inspector: Inspector) -> None:
    """Check 2 of protocol.md 3.3, once connected and before ``hello``: the
    process answering on ``sock`` runs as this process's user. Raises
    ``service_untrusted`` (``peer_user``) when it does not or cannot be
    read."""
    own = inspector.own_user()
    peer = inspector.peer_user(sock)
    if peer_is_own(peer, own):
        return
    raise untrusted(
        REASON_PEER_USER,
        "the user of the process answering cannot be read"
        if peer is None
        else f"the process answering runs as user {peer}, not as this user "
        f"({own})",
    )


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------

_AF_INET = 2
_TCP_TABLE_OWNER_PID_CONNECTIONS = 4
_ERROR_INSUFFICIENT_BUFFER = 122
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
#: ``MIB_TCPROW_OWNER_PID``: state, local address, local port, remote
#: address, remote port, owning PID; six DWORDs.
_ROW_SIZE = 24


def _port(dword: int) -> int:
    # A port in network byte order in the DWORD's low 16 bits.
    return ((dword & 0xFF) << 8) | ((dword >> 8) & 0xFF)


def parse_tcp_owner(table: bytes, local_port: int, remote_port: int) -> Optional[int]:
    """The owning PID of the row of a ``MIB_TCPTABLE_OWNER_PID`` (as
    ``GetExtendedTcpTable`` writes it, little-endian) whose local port is
    ``local_port`` and whose remote port is ``remote_port``, or None."""
    if len(table) < 4:
        return None
    (count,) = struct.unpack_from("<I", table, 0)
    for r in range(count):
        offset = 4 + r * _ROW_SIZE
        if offset + _ROW_SIZE > len(table):
            return None
        _, _, lport, _, rport, pid = struct.unpack_from("<6I", table, offset)
        if _port(lport) == local_port and _port(rport) == remote_port:
            return pid
    return None


def windows_tcp_owner(local_port: int, remote_port: int) -> Optional[int]:
    """Windows: the PID owning the IPv4 TCP connection end whose local port
    is ``local_port`` and whose remote port is ``remote_port``
    (``GetExtendedTcpTable``, ``TCP_TABLE_OWNER_PID_CONNECTIONS``), or
    None."""
    import ctypes
    from ctypes import wintypes

    get_table = ctypes.WinDLL("iphlpapi.dll").GetExtendedTcpTable  # type: ignore[attr-defined]
    get_table.restype = wintypes.DWORD
    get_table.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    size = wintypes.DWORD(0)
    get_table(None, ctypes.byref(size), False, _AF_INET,
              _TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
    for _ in range(4):  # the table may grow between the two calls
        size = wintypes.DWORD(size.value + 1024)
        buf = ctypes.create_string_buffer(size.value)
        status = get_table(buf, ctypes.byref(size), False, _AF_INET,
                           _TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        if status == 0:
            return parse_tcp_owner(buf.raw[: size.value], local_port, remote_port)
        if status != _ERROR_INSUFFICIENT_BUFFER:
            return None
    return None


def windows_process_sid(pid: int) -> Optional[str]:
    """Windows: the user SID of process ``pid``'s token, as a string
    (``S-1-5-21-...``), or None."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32.dll")  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32.dll")  # type: ignore[attr-defined]
    open_process = kernel32.OpenProcess
    open_process.restype = wintypes.HANDLE
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    close_handle = kernel32.CloseHandle
    close_handle.restype = wintypes.BOOL
    close_handle.argtypes = [wintypes.HANDLE]
    local_free = kernel32.LocalFree
    local_free.restype = ctypes.c_void_p
    local_free.argtypes = [ctypes.c_void_p]
    open_token = advapi32.OpenProcessToken
    open_token.restype = wintypes.BOOL
    open_token.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    get_info = advapi32.GetTokenInformation
    get_info.restype = wintypes.BOOL
    get_info.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    to_string = advapi32.ConvertSidToStringSidW
    to_string.restype = wintypes.BOOL
    to_string.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]

    process = open_process(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not process:
        return None
    try:
        token = wintypes.HANDLE()
        if not open_token(process, _TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            # TOKEN_USER {SID_AND_ATTRIBUTES {PSID Sid; DWORD Attributes}}.
            buf = ctypes.create_string_buffer(256)
            length = wintypes.DWORD(0)
            if not get_info(token, _TOKEN_USER, buf, 256, ctypes.byref(length)):
                return None
            sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
            text = wintypes.LPWSTR()
            if not to_string(sid, ctypes.byref(text)):
                return None
            try:
                return text.value
            finally:
                local_free(ctypes.cast(text, ctypes.c_void_p))
        finally:
            close_handle(token)
    finally:
        close_handle(process)
