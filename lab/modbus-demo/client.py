#!/usr/bin/env python3
"""Generate deterministic Modbus/TCP traffic inside the isolated Docker lab."""

from __future__ import annotations

import argparse
import socket
import struct


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("Modbus server closed the connection early")
        data.extend(chunk)
    return bytes(data)


def exchange(sock: socket.socket, transaction_id: int, pdu: bytes) -> bytes:
    request = struct.pack(">HHHB", transaction_id, 0, len(pdu) + 1, 1) + pdu
    sock.sendall(request)
    header = recv_exact(sock, 6)
    if int.from_bytes(header[0:2], "big") != transaction_id:
        raise RuntimeError("unexpected Modbus transaction id")
    if int.from_bytes(header[2:4], "big") != 0:
        raise RuntimeError("unexpected Modbus protocol id")
    response = recv_exact(sock, int.from_bytes(header[4:6], "big"))
    if response[0] != 1:
        raise RuntimeError("unexpected Modbus unit id")
    response_pdu = response[1:]
    if not response_pdu or response_pdu[0] != pdu[0]:
        raise RuntimeError(f"unexpected Modbus response: {response_pdu.hex()}")
    return response_pdu


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", nargs="?", default="modbus-slave")
    parser.add_argument("port", nargs="?", type=int, default=1502)
    args = parser.parse_args()

    with socket.create_connection((args.host, args.port), timeout=5) as client:
        initial = exchange(client, 1, b"\x03" + struct.pack(">HH", 0, 2))
        if initial != b"\x03\x04\x00\x00\x00\x00":
            raise RuntimeError(f"unexpected initial register values: {initial.hex()}")

        single = exchange(client, 2, b"\x06" + struct.pack(">HH", 0, 0x1234))
        if single != b"\x06" + struct.pack(">HH", 0, 0x1234):
            raise RuntimeError(f"unexpected FC6 response: {single.hex()}")

        multiple = exchange(
            client, 3, b"\x10" + struct.pack(">HHBHH", 2, 2, 4, 0x0102, 0x0304)
        )
        if multiple != b"\x10" + struct.pack(">HH", 2, 2):
            raise RuntimeError(f"unexpected FC16 response: {multiple.hex()}")

        final = exchange(client, 4, b"\x03" + struct.pack(">HH", 0, 4))
        expected = b"\x03\x08" + struct.pack(">HHHH", 0x1234, 0, 0x0102, 0x0304)
        if final != expected:
            raise RuntimeError(f"register verification failed: {final.hex()}")

    print("PASS: FC3 initial read, FC6 single write, FC16 multiple write, FC3 read-back")
    print("All Modbus traffic stayed inside the isolated Docker network.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
