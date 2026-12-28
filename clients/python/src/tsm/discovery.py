# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Finding the service (protocol.md section 3)."""

from __future__ import annotations

import dataclasses
import os
import re
import stat
import sys
from typing import Callable, List, Mapping, Optional, Tuple, Union


@dataclasses.dataclass(frozen=True)
class Endpoints:
    """The runtime directory and its endpoint files: the Unix domain sockets
    on Linux and macOS, the port and token files on Windows."""

    directory: str
    client_socket: Optional[str] = None
    admin_socket: Optional[str] = None
    client_port_file: Optional[str] = None
    client_token_file: Optional[str] = None
    admin_port_file: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class NoRuntimeDirectory:
    """No runtime directory can be named (Windows without ``LOCALAPPDATA``
    and ``USERPROFILE``): the service is ``not_running``."""

    reason: str = "no_runtime_directory"


Location = Union[Endpoints, NoRuntimeDirectory]


def current_operating_system() -> str:
    """``linux``, ``macos`` or ``windows``, as the rules name this
    process's."""
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _strip(path: str, windows: bool) -> str:
    end = len(path)
    while end > 0 and (path[end - 1] == "/" or (windows and path[end - 1] == "\\")):
        end -= 1
    return path if end == 0 else path[:end]


def _uid() -> Optional[int]:
    getuid = getattr(os, "getuid", None)
    return getuid() if getuid is not None else None


FileFacts = Tuple[int, int, str]
"""The owner, permission bits and type (``directory``, ``link``, ``other``)
of a path itself, a link not followed."""


def _lstat(path: str) -> Optional[FileFacts]:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        kind = "link"
    elif stat.S_ISDIR(st.st_mode):
        kind = "directory"
    else:
        kind = "other"
    return (st.st_uid, stat.S_IMODE(st.st_mode), kind)


def candidates(
    operating_system: str,
    environment: Mapping[str, str],
    uid: Callable[[], Optional[int]] = _uid,
    lstat: Callable[[str], Optional[FileFacts]] = _lstat,
) -> List[str]:
    """The candidate runtime directories in order (3.1): a service binds in
    the first; a client takes the first holding its endpoint, else the
    first. ``lstat`` reads a path itself (tests)."""
    windows = operating_system == "windows"
    out: List[str] = []
    override = environment.get("TSM_RUNTIME_DIR") or ""
    if override:
        for entry in override.split(";" if windows else ":"):
            if entry:
                out.append(_strip(entry, windows))
    elif windows:
        local = environment.get("LOCALAPPDATA") or ""
        profile = environment.get("USERPROFILE") or ""
        if local:
            base = _strip(local, True)
        elif profile:
            base = _strip(profile, True) + "\\AppData\\Local"
        else:
            return []
        out.append(base + "\\TomSecretsManager\\run")
    else:
        user = uid()
        variable = "TMPDIR" if operating_system == "macos" else "XDG_RUNTIME_DIR"
        value = environment.get(variable) or ""
        if value.startswith("/"):
            out.append(_strip(value, False) + "/tsm")
        if operating_system not in ("macos", "windows") and user is not None:
            run = f"/run/user/{user}"
            facts = lstat(run)
            if (
                facts is not None
                and facts[2] == "directory"
                and facts[0] == user
                and facts[1] & 0o077 == 0
            ):
                out.append(run + "/tsm")
        out.append(f"/tmp/tsm-{user}")
    seen: List[str] = []
    for d in out:
        if d not in seen:
            seen.append(d)
    return seen


def _holds(path: str) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def discover(
    operating_system: str,
    environment: Mapping[str, str],
    uid: Callable[[], Optional[int]] = _uid,
    lstat: Callable[[str], Optional[FileFacts]] = _lstat,
    look_for: Optional[str] = None,
) -> Location:
    """The location of the service (3.1) for ``operating_system`` (others
    than ``macos`` and ``windows`` are treated as ``linux``),
    ``environment`` and the numeric user id (needed only for the
    ``/run/user/<uid>`` and ``/tmp/tsm-<uid>`` candidates). Without
    ``look_for`` the first candidate, where a service binds; with
    ``"client"`` or ``"admin"`` the first candidate holding that endpoint,
    else the first."""
    windows = operating_system == "windows"
    found = candidates(operating_system, environment, uid, lstat)
    if not found:
        return NoRuntimeDirectory()
    directory = found[0]
    if look_for is not None:
        sep = "\\" if windows else "/"
        name = {
            "client": "client.port" if windows else "client.sock",
            "admin": "admin.port" if windows else "admin.sock",
        }[look_for]
        directory = next((d for d in found if _holds(d + sep + name)), found[0])
    if windows:
        return Endpoints(
            directory=directory,
            client_port_file=directory + "\\client.port",
            client_token_file=directory + "\\client.token",
            admin_port_file=directory + "\\admin.port",
        )
    return Endpoints(
        directory=directory,
        client_socket=directory + "/client.sock",
        admin_socket=directory + "/admin.sock",
    )


def strip_line_end(text: str) -> str:
    """``text`` without one trailing LF or CR LF."""
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith("\n"):
        return text[:-1]
    return text


_PORT = re.compile(r"[1-9][0-9]{0,4}")


def read_port_file(text: str) -> Optional[int]:
    """The port of a port file's ``text`` (decimal 1-65535, no sign or
    leading zero, at most one trailing LF or CR LF), or None when
    unreadable."""
    body = strip_line_end(text)
    if not _PORT.fullmatch(body):
        return None
    port = int(body)
    return port if port <= 65535 else None
