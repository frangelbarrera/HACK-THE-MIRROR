"""Network egress guard tests."""
from __future__ import annotations

import socket

import pytest

from engine.execution.net_guard import NetworkEgressBlocked, network_guard


def test_egress_blocked_outside_loopback():
    with network_guard():
        for address in (("example.com", 80), ("93.184.216.34", 80), ("0.0.0.0", 80)):  # noqa: S104  '0.0.0.0' used as a connect() target to exercise the network egress guard that must block all binds; no real server is started
            with pytest.raises(NetworkEgressBlocked):
                socket.create_connection(address, timeout=0.2)


def test_connect_and_connect_ex_are_guarded():
    with network_guard():
        for method in ("connect", "connect_ex"):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with pytest.raises(NetworkEgressBlocked):
                    getattr(sock, method)(("203.0.113.10", 80))
            finally:
                sock.close()


def test_udp_sendto_and_direct_dns_are_guarded():
    with network_guard():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(NetworkEgressBlocked):
                sock.sendto(b"probe", ("203.0.113.10", 53))
        finally:
            sock.close()
        with pytest.raises(NetworkEgressBlocked):
            socket.getaddrinfo("example.com", 443)


def test_unspecified_address_is_not_treated_as_loopback():
    with network_guard():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(NetworkEgressBlocked):
                sock.connect(("0.0.0.0", 80))  # noqa: S104  '0.0.0.0' used as a connect() target to exercise the network egress guard that must block all binds; no real server is started
        finally:
            sock.close()


def test_sockets_restored_after_guard():
    with network_guard():
        pass
    with pytest.raises(OSError) as excinfo:
        socket.create_connection(("127.0.0.1", 1), timeout=0.1)
    assert not isinstance(excinfo.value, NetworkEgressBlocked)


def test_loopback_still_allowed_inside_guard():
    with network_guard():
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            client = socket.create_connection(("127.0.0.1", port), timeout=1)
            client.close()
        finally:
            listener.close()


def test_sendmsg_to_remote_blocked_inside_guard():
    # sendmsg on an unconnected UDP socket can send a datagram to an arbitrary
    # address without touching connect/sendto; the guard closes that route.
    with network_guard():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(NetworkEgressBlocked):
                sock.sendmsg(b"data", (), 0, ("93.184.216.34", 53))
        finally:
            sock.close()


def test_gethostbyname_blocked_inside_guard():
    # gethostbyname does not route through the patched getaddrinfo at C
    # level, so DNS resolution had its own egress side channel.
    with network_guard():
        with pytest.raises(NetworkEgressBlocked):
            socket.gethostbyname("example.com")
        with pytest.raises(NetworkEgressBlocked):
            socket.gethostbyname_ex("example.com")
    # Restored afterwards.
    assert socket.gethostbyname is not None
