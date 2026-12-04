"""Deterministic synthetic PCAP/PCAPNG fixture builder for offline tests.

Every fixture is generated from fixed constants (TEST-NET addresses from
RFC 5737, documentation IPv6, local-administration MACs) so results are
reproducible byte-for-byte on any platform. No third-party captures and no
real network traffic are used.

The builder writes classic PCAP (both byte orders, microsecond and
nanosecond) and PCAPNG (SHB + IDB + EPB), with correct IPv4 header checksums
and TCP/UDP checksums (pseudo-header based) so TShark dissects without
warnings. It is test infrastructure only: it is not an ingest format and is
never wired into the evidence registry.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable

PCAP_MAGIC_LE_USEC = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE_USEC = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_LE_NSEC = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_BE_NSEC = b"\xa1\xb2\x3c\x4d"
PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"

LINKTYPE_ETHERNET = 1
LINKTYPE_RESERVED_INTERNAL = 65535  # reserved for internal use; TShark exits non-zero

TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_PSH = 0x08
TCP_FLAG_ACK = 0x10

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_IPIP = 4


def mac(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def _checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ip_pseudo_header_bytes(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    return src + dst + struct.pack(">HH", protocol, length)


def _ipv6_pseudo_header(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    return src + dst + struct.pack(">IBBH", length, 0, 0, protocol)


def _transport_checksum(
    header_and_payload: bytes,
    pseudo: bytes,
) -> int:
    return _checksum16(pseudo + header_and_payload)


def eth_frame(dst: str, src: str, ethertype: int, payload: bytes) -> bytes:
    return mac(dst) + mac(src) + struct.pack(">H", ethertype) + payload


def vlan_eth_frame(dst: str, src: str, vlan_id: int, ethertype: int, payload: bytes) -> bytes:
    return (
        mac(dst)
        + mac(src)
        + struct.pack(">HH", ETHERTYPE_VLAN, (0 << 12) | vlan_id)
        + struct.pack(">H", ethertype)
        + payload
    )


def ipv4_packet(src: str, dst: str, protocol: int, payload: bytes, ident: int = 1, ttl: int = 64) -> bytes:
    src_bytes = bytes(int(part) for part in src.split("."))
    dst_bytes = bytes(int(part) for part in dst.split("."))
    total_length = 20 + len(payload)
    header = struct.pack(">BBHHHBBH", 0x45, 0, total_length, ident, 0, ttl, protocol, 0) + src_bytes + dst_bytes
    checksum = _checksum16(header)
    header = header[:10] + struct.pack(">H", checksum) + header[12:]
    return header + payload


def ipv6_packet(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    return struct.pack(">IHBB", 0x60000000, len(payload), next_header, 64) + ipv6_address(src) + ipv6_address(dst) + payload


def ipv6_address(text: str) -> bytes:
    import ipaddress

    return ipaddress.IPv6Address(text).packed


def tcp_segment(
    src_addr: bytes,
    dst_addr: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    *,  # noqa: B008 - keyword clarity for callers
    checksum_pseudo: bytes,
) -> bytes:
    """Build a TCP segment with a correct pseudo-header checksum."""
    header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, window, 0, 0)
    segment = header + payload
    checksum = _transport_checksum(segment, checksum_pseudo)
    segment = segment[:16] + struct.pack(">H", checksum) + segment[18:]
    return segment


def tcp4_segment(src: str, dst: str, sport: int, dport: int, *, seq: int, ack: int, flags: int, window: int = 8192, payload: bytes = b"") -> bytes:
    src_bytes = bytes(int(part) for part in src.split("."))
    dst_bytes = bytes(int(part) for part in dst.split("."))
    pseudo = _ip_pseudo_header_bytes(src_bytes, dst_bytes, IPPROTO_TCP, 20 + len(payload))
    segment = tcp_segment(src_bytes, dst_bytes, sport, dport, seq, ack, flags, window, payload, checksum_pseudo=pseudo)
    return ipv4_packet(src, dst, IPPROTO_TCP, segment)


def tcp6_segment(src: str, dst: str, sport: int, dport: int, *, seq: int, ack: int, flags: int, window: int = 8192, payload: bytes = b"") -> bytes:
    pseudo = _ipv6_pseudo_header(ipv6_address(src), ipv6_address(dst), IPPROTO_TCP, 20 + len(payload))
    segment = tcp_segment(b"", b"", sport, dport, seq, ack, flags, window, payload, checksum_pseudo=pseudo)
    return ipv6_packet(src, dst, IPPROTO_TCP, segment)


def udp_datagram(sport: int, dport: int, payload: bytes, *, checksum_pseudo: bytes) -> bytes:
    datagram = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    checksum = _transport_checksum(datagram, checksum_pseudo)
    if checksum == 0:
        checksum = 0xFFFF
    datagram = datagram[:6] + struct.pack(">H", checksum) + datagram[8:]
    return datagram


def udp4_packet(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    src_bytes = bytes(int(part) for part in src.split("."))
    dst_bytes = bytes(int(part) for part in dst.split("."))
    pseudo = _ip_pseudo_header_bytes(src_bytes, dst_bytes, IPPROTO_UDP, 8 + len(payload))
    datagram = udp_datagram(sport, dport, payload, checksum_pseudo=pseudo)
    return ipv4_packet(src, dst, IPPROTO_UDP, datagram)


def udp6_packet(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    pseudo = _ipv6_pseudo_header(ipv6_address(src), ipv6_address(dst), IPPROTO_UDP, 8 + len(payload))
    datagram = udp_datagram(sport, dport, payload, checksum_pseudo=pseudo)
    return ipv6_packet(src, dst, IPPROTO_UDP, datagram)


def ip4_in_ip4_packet(outer_src: str, outer_dst: str, inner_ipv4_packet: bytes) -> bytes:
    return ipv4_packet(outer_src, outer_dst, IPPROTO_IPIP, inner_ipv4_packet)


def arp_request_packet(sender_ip: str = "192.0.2.9", target_ip: str = "192.0.2.10") -> bytes:
    hardware = struct.pack(">HHBBH", 1, ETHERTYPE_IPV4, 6, 4, 1)
    return (
        hardware
        + mac("02:00:00:00:00:09")
        + bytes(int(part) for part in sender_ip.split("."))
        + mac("00:00:00:00:00:00")
        + bytes(int(part) for part in target_ip.split("."))
    )


def _pcap_global_header(linktype: int, magic: bytes) -> bytes:
    if magic in (PCAP_MAGIC_LE_USEC, PCAP_MAGIC_LE_NSEC):
        return magic + struct.pack("<HHiiii", 2, 4, 0, 0, 65535, linktype)
    return magic + struct.pack(">HHiiii", 2, 4, 0, 0, 65535, linktype)


def _pcap_packet_record(magic: bytes, ts_sec: int, fraction: int, frame: bytes) -> bytes:
    if magic in (PCAP_MAGIC_LE_USEC, PCAP_MAGIC_LE_NSEC):
        return struct.pack("<IIII", ts_sec, fraction, len(frame), len(frame)) + frame
    return struct.pack(">IIII", ts_sec, fraction, len(frame), len(frame)) + frame


@dataclass(frozen=True)
class FixtureScenario:
    """A named fixture generator with the values the parser must observe."""

    name: str
    build: Callable[[], bytes]
    expected_packet_count: int = 0
    expected_flows: int = 0
    expected_first_packet: dict = field(default_factory=dict)
    tshark_fails: bool = False  # fixture must make TShark exit non-zero
    notes: str = ""


BASE_TS = 1700000000
TS_USEC_STEP = 123_456


def _tsv_step(index: int) -> int:
    return (TS_USEC_STEP + index * 1000) % 1_000_000


def tcp_flow_frames() -> list[bytes]:
    """Bidirectional TCP flow 192.0.2.10:502 <-> 192.0.2.20:41000 (5 packets)."""
    a, b = "192.0.2.10", "192.0.2.20"
    pa, pb = 502, 41000
    frames = [
        eth_frame("02:00:00:00:00:02", "02:00:00:00:00:01", ETHERTYPE_IPV4, tcp4_segment(a, b, pa, pb, seq=1, ack=0, flags=TCP_FLAG_SYN)),
        eth_frame("02:00:00:00:00:01", "02:00:00:00:00:02", ETHERTYPE_IPV4, tcp4_segment(b, a, pb, pa, seq=1, ack=2, flags=TCP_FLAG_SYN | TCP_FLAG_ACK)),
        eth_frame("02:00:00:00:00:02", "02:00:00:00:00:01", ETHERTYPE_IPV4, tcp4_segment(a, b, pa, pb, seq=2, ack=2, flags=TCP_FLAG_ACK)),
        eth_frame("02:00:00:00:00:02", "02:00:00:00:00:01", ETHERTYPE_IPV4, tcp4_segment(a, b, pa, pb, seq=2, ack=2, flags=TCP_FLAG_PSH | TCP_FLAG_ACK, payload=b"\x03" * 16)),
        eth_frame("02:00:00:00:00:01", "02:00:00:00:00:02", ETHERTYPE_IPV4, tcp4_segment(b, a, pb, pa, seq=2, ack=18, flags=TCP_FLAG_FIN | TCP_FLAG_ACK)),
    ]
    return frames


def udp_flow_frames() -> list[bytes]:
    """Two bidirectional UDP pairs; ports must not create protocol identities."""
    frames = [
        eth_frame("02:00:00:00:00:04", "02:00:00:00:00:03", ETHERTYPE_IPV4, udp4_packet("192.0.2.30", "192.0.2.40", 47808, 47808, b"probe")),
        eth_frame("02:00:00:00:00:03", "02:00:00:00:00:04", ETHERTYPE_IPV4, udp4_packet("192.0.2.40", "192.0.2.30", 47808, 47808, b"reply")),
        eth_frame("02:00:00:00:00:06", "02:00:00:00:00:05", ETHERTYPE_IPV4, udp4_packet("192.0.2.31", "192.0.2.41", 1234, 53, b"query")),
        eth_frame("02:00:00:00:00:05", "02:00:00:00:00:06", ETHERTYPE_IPV4, udp4_packet("192.0.2.41", "192.0.2.31", 53, 1234, b"answer")),
    ]
    return frames


def ipv6_tcp_frames() -> list[bytes]:
    a, b = "2001:db8::10", "2001:db8::20"
    frames = [
        eth_frame("02:00:00:00:00:12", "02:00:00:00:00:11", ETHERTYPE_IPV6, tcp6_segment(a, b, 502, 41000, seq=1, ack=0, flags=TCP_FLAG_SYN)),
        eth_frame("02:00:00:00:00:11", "02:00:00:00:00:12", ETHERTYPE_IPV6, tcp6_segment(b, a, 41000, 502, seq=1, ack=2, flags=TCP_FLAG_SYN | TCP_FLAG_ACK)),
        eth_frame("02:00:00:00:00:12", "02:00:00:00:00:11", ETHERTYPE_IPV6, tcp6_segment(a, b, 502, 41000, seq=2, ack=2, flags=TCP_FLAG_PSH | TCP_FLAG_ACK, payload=b"\x07" * 24)),
    ]
    return frames


def ipv6_udp_frames() -> list[bytes]:
    frames = [
        eth_frame("02:00:00:00:00:22", "02:00:00:00:00:21", ETHERTYPE_IPV6, udp6_packet("2001:db8::30", "2001:db8::40", 47808, 47808, b"six")),
        eth_frame("02:00:00:00:00:21", "02:00:00:00:00:22", ETHERTYPE_IPV6, udp6_packet("2001:db8::40", "2001:db8::30", 47808, 47808, b"back")),
    ]
    return frames


def encapsulated_frames() -> list[bytes]:
    """IP-in-IP tunnel (ambiguous occurrences) plus a VLAN-tagged TCP flow."""
    inner = tcp4_segment("10.0.0.1", "10.0.0.2", 502, 41000, seq=1, ack=0, flags=TCP_FLAG_SYN)
    tunnel = ip4_in_ip4_packet("192.0.2.1", "192.0.2.2", inner)
    vlan = vlan_eth_frame(
        "02:00:00:00:00:32", "02:00:00:00:00:31", 100, ETHERTYPE_IPV4,
        tcp4_segment("192.0.2.50", "192.0.2.60", 502, 41000, seq=1, ack=0, flags=TCP_FLAG_SYN),
    )
    return [
        eth_frame("02:00:00:00:00:02", "02:00:00:00:00:01", ETHERTYPE_IPV4, tunnel),
        vlan,
    ]


def minimal_udp_frame(index: int) -> bytes:
    return eth_frame(
        "02:00:00:00:00:04", "02:00:00:00:00:03", ETHERTYPE_IPV4,
        udp4_packet("192.0.2.30", "192.0.2.40", 47808, 47808, b"p%d" % index),
    )


def build_classic_pcap(frames: list[bytes], *, magic: bytes = PCAP_MAGIC_LE_USEC, linktype: int = LINKTYPE_ETHERNET, fraction_start: int = TS_USEC_STEP) -> bytes:
    parts = [_pcap_global_header(linktype, magic)]
    for index, frame in enumerate(frames):
        fraction = (fraction_start + index * 1000) % 1_000_000
        parts.append(_pcap_packet_record(magic, BASE_TS + index, fraction, frame))
    return b"".join(parts)


def build_pcapng(frames: list[bytes], *, linktype: int = LINKTYPE_ETHERNET, fraction_start: int = TS_USEC_STEP) -> bytes:
    blocks: list[bytes] = []
    # Section Header Block: byte-order magic, version 1.0, section length -1,
    # end-of-options. Body is 20 bytes, so the block total is 32.
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 0)
    shb_total = 12 + len(shb_body)
    blocks.append(PCAPNG_SHB_MAGIC + struct.pack("<I", shb_total) + shb_body + struct.pack("<I", shb_total))
    # Interface Description Block: link type, reserved, snaplen, end-of-options.
    idb_body = struct.pack("<HHi", linktype, 0, 65535) + struct.pack("<I", 0)
    idb_total = 12 + len(idb_body)
    blocks.append(struct.pack("<II", 0x00000001, idb_total) + idb_body + struct.pack("<I", idb_total))
    # Enhanced Packet Blocks: 64-bit microsecond timestamp split hi/lo.
    for index, frame in enumerate(frames):
        padded = frame + b"\x00" * ((4 - len(frame) % 4) % 4)
        timestamp_us = (BASE_TS + index) * 1_000_000 + ((fraction_start + index * 1000) % 1_000_000)
        epb_body = struct.pack(
            "<IIIII", 0, timestamp_us >> 32, timestamp_us & 0xFFFFFFFF, len(frame), len(frame)
        ) + padded
        total = 12 + len(epb_body)
        blocks.append(struct.pack("<II", 0x00000006, total) + epb_body + struct.pack("<I", total))
    return b"".join(blocks)


def build_empty_pcap() -> bytes:
    return _pcap_global_header(LINKTYPE_ETHERNET, PCAP_MAGIC_LE_USEC)


def build_truncated_pcap() -> bytes:
    """Global header + a packet record that promises 100 bytes but delivers 40."""
    header = _pcap_global_header(LINKTYPE_ETHERNET, PCAP_MAGIC_LE_USEC)
    promise = struct.pack("<IIII", BASE_TS, TS_USEC_STEP, 100, 100)
    return header + promise + minimal_udp_frame(0)[:40]


def build_malformed_pcap() -> bytes:
    return PCAP_MAGIC_LE_USEC + b"\x00" * 20 + b"MALFORMED-GARBAGE-PAYLOAD\x00\xff"


def build_unsupported_linktype_pcap() -> bytes:
    return _pcap_global_header(LINKTYPE_RESERVED_INTERNAL, PCAP_MAGIC_LE_USEC) + struct.pack(
        "<IIII", BASE_TS, TS_USEC_STEP, 8, 8
    ) + b"\x00" * 8


def build_oversized_pcap(count: int = 25) -> bytes:
    return build_classic_pcap([minimal_udp_frame(index) for index in range(count)])


def build_arp_pcap() -> bytes:
    frame = eth_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:09", ETHERTYPE_ARP, arp_request_packet())
    return build_classic_pcap([frame])


SCENARIOS: tuple[FixtureScenario, ...] = (
    FixtureScenario(
        name="pcap_tcp_flow_le_usec",
        build=lambda: build_classic_pcap(tcp_flow_frames()),
        expected_packet_count=5,
        expected_flows=1,
        expected_first_packet={
            "ipv4_source": "192.0.2.10",
            "ipv4_destination": "192.0.2.20",
            "tcp_source_port": 502,
            "tcp_destination_port": 41000,
            "transport": "tcp",
        },
        notes="Ethernet+IPv4+TCP bidirectional flow, SYN/SYN-ACK/ACK/PSH/FIN-ACK",
    ),
    FixtureScenario(
        name="pcap_udp_flows_le_usec",
        build=lambda: build_classic_pcap(udp_flow_frames()),
        expected_packet_count=4,
        expected_flows=2,
        expected_first_packet={
            "ipv4_source": "192.0.2.30",
            "ipv4_destination": "192.0.2.40",
            "udp_source_port": 47808,
            "udp_destination_port": 47808,
            "transport": "udp",
        },
        notes="Ethernet+IPv4+UDP; port 47808 and 53 must not create protocol identity",
    ),
    FixtureScenario(
        name="pcap_ipv6_tcp_flow",
        build=lambda: build_classic_pcap(ipv6_tcp_frames()),
        expected_packet_count=3,
        expected_flows=1,
        expected_first_packet={
            "ipv6_source": "2001:db8::10",
            "ipv6_destination": "2001:db8::20",
            "tcp_source_port": 502,
            "tcp_destination_port": 41000,
            "transport": "tcp",
        },
        notes="Ethernet+IPv6+TCP bidirectional flow",
    ),
    FixtureScenario(
        name="pcap_ipv6_udp_flow",
        build=lambda: build_classic_pcap(ipv6_udp_frames()),
        expected_packet_count=2,
        expected_flows=1,
        expected_first_packet={
            "ipv6_source": "2001:db8::30",
            "ipv6_destination": "2001:db8::40",
            "udp_source_port": 47808,
            "udp_destination_port": 47808,
            "transport": "udp",
        },
        notes="Ethernet+IPv6+UDP bidirectional flow",
    ),
    FixtureScenario(
        name="pcap_encapsulated_and_vlan",
        build=lambda: build_classic_pcap(encapsulated_frames()),
        expected_packet_count=2,
        expected_flows=1,
        expected_first_packet={
            "ambiguous_ip_occurrences": True,
            "ipv4_source": None,
            "ipv4_source_occurrences": ["192.0.2.1", "10.0.0.1"],
            "transport": "tcp",
            "tcp_source_port": 502,
            "tcp_destination_port": 41000,
        },
        notes="IP-in-IP tunnel keeps both ip.src occurrences and stays ungroupable; VLAN-tagged TCP flow stays unambiguous",
    ),
    FixtureScenario(
        name="pcap_arp_only",
        build=build_arp_pcap,
        expected_packet_count=1,
        expected_flows=0,
        expected_first_packet={
            "transport": None,
            "ipv4_source": None,
            "ambiguous_ip_occurrences": False,
        },
        notes="Non-IP packet yields no endpoints and must not be grouped",
    ),
    FixtureScenario(
        name="pcap_empty",
        build=build_empty_pcap,
        expected_packet_count=0,
        expected_flows=0,
        notes="Header-only capture: zero packets, complete, no failure",
    ),
    FixtureScenario(
        name="pcap_truncated_record",
        build=build_truncated_pcap,
        tshark_fails=True,
        notes="Packet record promises 100 bytes, delivers 40: TShark must exit non-zero",
    ),
    FixtureScenario(
        name="pcap_malformed",
        build=build_malformed_pcap,
        tshark_fails=True,
        notes="Valid magic followed by garbage: TShark must exit non-zero",
    ),
    FixtureScenario(
        name="pcap_unsupported_linktype",
        build=build_unsupported_linktype_pcap,
        tshark_fails=True,
        notes="Reserved internal link type 65535: TShark exits non-zero",
    ),
    FixtureScenario(
        name="pcap_oversized_packets",
        build=build_oversized_pcap,
        expected_packet_count=25,
        expected_flows=1,
        expected_first_packet={
            "ipv4_source": "192.0.2.30",
            "ipv4_destination": "192.0.2.40",
            "udp_source_port": 47808,
            "udp_destination_port": 47808,
            "transport": "udp",
        },
        notes="25 packets: exceeds the 10-packet test budget and must truncate",
    ),
    FixtureScenario(
        name="pcapng_tcp_flow",
        build=lambda: build_pcapng(tcp_flow_frames()),
        expected_packet_count=5,
        expected_flows=1,
        expected_first_packet={
            "ipv4_source": "192.0.2.10",
            "ipv4_destination": "192.0.2.20",
            "tcp_source_port": 502,
            "tcp_destination_port": 41000,
            "transport": "tcp",
        },
        notes="Same TCP flow wrapped in PCAPNG (SHB+IDB+EPB)",
    ),
    FixtureScenario(
        name="pcap_tcp_flow_nanosecond",
        build=lambda: build_classic_pcap(tcp_flow_frames(), magic=PCAP_MAGIC_LE_NSEC, fraction_start=123456789),
        expected_packet_count=5,
        expected_flows=1,
        expected_first_packet={
            "ipv4_source": "192.0.2.10",
            "ipv4_destination": "192.0.2.20",
            "transport": "tcp",
        },
        notes="Nanosecond-resolution PCAP magic variant",
    ),
    FixtureScenario(
        name="pcap_tcp_flow_bigendian",
        build=lambda: build_classic_pcap(tcp_flow_frames(), magic=PCAP_MAGIC_BE_USEC),
        expected_packet_count=5,
        expected_flows=1,
        expected_first_packet={
            "ipv4_source": "192.0.2.10",
            "ipv4_destination": "192.0.2.20",
            "transport": "tcp",
        },
        notes="Big-endian PCAP magic variant",
    ),
)


def scenario_by_name(name: str) -> FixtureScenario:
    for scenario in SCENARIOS:
        if scenario.name == name:
            return scenario
    raise KeyError(name)
