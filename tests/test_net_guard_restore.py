"""Tests for the conditional restore branches of engine/execution/net_guard.py.

The existing test_sockets_restored_after_guard covers the unconditional
restores (connect, connect_ex, sendto, create_connection, getaddrinfo).
These tests exercise the conditional restore branches in the ``finally``
block — the ones guarded by ``if "sendmsg" in originals`` etc. — so a
regression that forgets to restore one of the optional DNS/socket methods
after the guard exits is caught.

These are kill-switch paths: if a guard leaves a patched method in place
after exit, every later socket call in the process would be blocked, which
is a fail-closed-by-accident that breaks legitimate loopback use.
"""
from __future__ import annotations

import socket

from engine.execution.net_guard import network_guard


def test_sendmsg_restored_after_guard_exit() -> None:
    """socket.socket.sendmsg is restored to its original after the guard."""
    original = socket.socket.sendmsg
    with network_guard():
        assert socket.socket.sendmsg is not original
    assert socket.socket.sendmsg is original


def test_gethostbyname_restored_after_guard_exit() -> None:
    """socket.gethostbyname is restored to its original after the guard."""
    original = socket.gethostbyname
    with network_guard():
        assert socket.gethostbyname is not original
    assert socket.gethostbyname is original


def test_gethostbyname_ex_restored_after_guard_exit() -> None:
    """socket.gethostbyname_ex is restored to its original after the guard."""
    original = socket.gethostbyname_ex
    with network_guard():
        assert socket.gethostbyname_ex is not original
    assert socket.gethostbyname_ex is original


def test_guard_restores_even_on_exception() -> None:
    """The finally block restores patched methods even when the body raises."""
    original_sendmsg = socket.socket.sendmsg
    original_gethostbyname = socket.gethostbyname
    original_gethostbyname_ex = socket.gethostbyname_ex

    class _Probe(Exception):
        pass

    try:
        with network_guard():
            raise _Probe("simulated failure inside guard")
    except _Probe:
        pass

    assert socket.socket.sendmsg is original_sendmsg
    assert socket.gethostbyname is original_gethostbyname
    assert socket.gethostbyname_ex is original_gethostbyname_ex
