"""Best-effort process-level network egress guard.

This monkeypatch is defense in depth, not a sandbox or physical network
isolation. Run assessments in an OS/container/VM boundary with restrictive
egress rules when a hard boundary is required.

The engine does not call ``socket.getnameinfo`` or ``socket.gethostbyaddr``;
reverse-lookup routes are therefore not part of the active execution surface.
The guard still patches the forward lookup functions used by the engine.

The guard is installed around every execution surface that must never touch
a network: the orchestrator's technique-execution loop, the scenario runner's
handler calls, the MCP server's read-only assessment, and the safety
self-test. The explicitly configured, audited LLM data-egress path is the one
documented exception (planning/selection calls happen outside the guard and
are recorded in the tamper-evident transfer audit).
"""
from __future__ import annotations

import ipaddress
import socket
from contextlib import contextmanager
from threading import RLock
from typing import Any

LOOPBACK_HOSTS = {"localhost"}
_PATCH_LOCK = RLock()


class NetworkEgressBlocked(RuntimeError):
    """Raised when code attempts a non-loopback network operation in the guard."""


def _is_loopback(host: str) -> bool:
    value = host.strip().rstrip(".").lower()
    if value in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(value.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _extract_host(address: Any) -> str | None:
    if isinstance(address, tuple):
        return str(address[0]) if address and address[0] is not None else None
    if isinstance(address, str):
        return address
    return None


def _blocked(address: Any) -> str | None:
    host = _extract_host(address)
    if host is None or not _is_loopback(host):
        return host or "<unknown>"
    return None


@contextmanager
def network_guard():
    """Block common Python socket egress routes except loopback.

    Patches are process-global and therefore cannot contain hostile native
    extensions, subprocesses, alternate runtimes, or other processes. Use OS
    network namespaces/firewall policy for enforceable isolation.
    """
    with _PATCH_LOCK:
        originals: dict[str, Any] = {
            "connect": socket.socket.connect,
            "connect_ex": socket.socket.connect_ex,
            "sendto": socket.socket.sendto,
            "sendmsg": getattr(socket.socket, "sendmsg", None),
            "create_connection": socket.create_connection,
            "getaddrinfo": socket.getaddrinfo,
            "gethostbyname": getattr(socket, "gethostbyname", None),
            "gethostbyname_ex": getattr(socket, "gethostbyname_ex", None),
        }
        # Platforms without sendmsg/gethostbyname simply keep those entries
        # unpatched (None).
        originals = {name: fn for name, fn in originals.items() if fn is not None}

        def reject(address: Any) -> None:
            host = _blocked(address)
            if host is not None:
                raise NetworkEgressBlocked(
                    "network egress blocked by process-level safety guard: "
                    f"destination {host!r} is not loopback; OS-level isolation "
                    "is still required for a hard boundary"
                )

        def guarded_connect(sock, address):
            reject(address)
            return originals["connect"](sock, address)

        def guarded_connect_ex(sock, address):
            reject(address)
            return originals["connect_ex"](sock, address)

        def guarded_sendto(sock, data, *args):
            # sendto(data, address) and sendto(data, flags, address)
            address = args[-1] if args else None
            reject(address)
            return originals["sendto"](sock, data, *args)

        def guarded_create_connection(address, *args, **kwargs):
            reject(address)
            return originals["create_connection"](address, *args, **kwargs)

        def guarded_getaddrinfo(host, *args, **kwargs):
            # Prevent direct DNS lookups from becoming an egress side channel.
            reject(host)
            return originals["getaddrinfo"](host, *args, **kwargs)

        def guarded_sendmsg(sock, data, *args, **kwargs):
            # sendmsg(buffers, ancdata[, flags[, address]]): as an unbound
            # call the destination address, when present, is args[2].
            address = args[2] if len(args) >= 3 else kwargs.get("address")
            reject(address)
            return originals["sendmsg"](sock, data, *args, **kwargs)

        def guarded_gethostbyname(host):
            # gethostbyname does not route through getaddrinfo at C level, so
            # it needs its own patch to close the DNS side channel.
            reject(host)
            return originals["gethostbyname"](host)

        def guarded_gethostbyname_ex(host):
            reject(host)
            return originals["gethostbyname_ex"](host)

        socket.socket.connect = guarded_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = guarded_connect_ex  # type: ignore[method-assign]
        socket.socket.sendto = guarded_sendto  # type: ignore[method-assign]
        socket.create_connection = guarded_create_connection  # type: ignore[assignment]
        socket.getaddrinfo = guarded_getaddrinfo  # type: ignore[assignment]
        if "sendmsg" in originals:
            socket.socket.sendmsg = guarded_sendmsg  # type: ignore[method-assign]
        if "gethostbyname" in originals:
            socket.gethostbyname = guarded_gethostbyname  # type: ignore[assignment]
        if "gethostbyname_ex" in originals:
            socket.gethostbyname_ex = guarded_gethostbyname_ex  # type: ignore[assignment]
        try:
            yield
        finally:
            socket.socket.connect = originals["connect"]  # type: ignore[method-assign]
            socket.socket.connect_ex = originals["connect_ex"]  # type: ignore[method-assign]
            socket.socket.sendto = originals["sendto"]  # type: ignore[method-assign]
            socket.create_connection = originals["create_connection"]  # type: ignore[assignment]
            socket.getaddrinfo = originals["getaddrinfo"]  # type: ignore[assignment]
            if "sendmsg" in originals:
                socket.socket.sendmsg = originals["sendmsg"]  # type: ignore[method-assign]
            if "gethostbyname" in originals:
                socket.gethostbyname = originals["gethostbyname"]  # type: ignore[assignment]
            if "gethostbyname_ex" in originals:
                socket.gethostbyname_ex = originals["gethostbyname_ex"]  # type: ignore[assignment]
