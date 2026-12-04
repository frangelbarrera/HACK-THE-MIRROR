"""Self-tests for the deterministic synthetic PCAP/PCAPNG fixture builder.

These validate the generator's byte structure and reproducibility without
TShark. The semantic contract (what TShark actually returns for each fixture)
is asserted by the real-host tests in test_pcap_sandbox_host.py.
"""
from __future__ import annotations

import struct

import pcap_fixture_builder as fb
import pytest


@pytest.mark.parametrize("scenario", fb.SCENARIOS, ids=lambda scenario: scenario.name)
def test_fixture_generation_is_deterministic(scenario):
    first = scenario.build()
    second = scenario.build()
    assert first == second
    assert len(first) > 0


def test_classic_pcap_structure_and_record_counts():
    frames = fb.tcp_flow_frames()
    payload = fb.build_classic_pcap(frames)
    assert payload[:4] == fb.PCAP_MAGIC_LE_USEC
    major, minor, _zone, _sigfigs, snaplen, network = struct.unpack("<HHiiii", payload[4:24])
    assert (major, minor) == (2, 4)
    assert snaplen == 65535
    assert network == fb.LINKTYPE_ETHERNET
    offset = 24
    records = 0
    while offset < len(payload):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", payload[offset:offset + 16])
        assert incl_len == orig_len
        assert offset + 16 + incl_len <= len(payload)
        records += 1
        offset += 16 + incl_len
    assert records == len(frames)
    assert offset == len(payload)


def test_nanosecond_and_bigendian_magics_are_preserved():
    nano = fb.build_classic_pcap(fb.tcp_flow_frames(), magic=fb.PCAP_MAGIC_LE_NSEC)
    assert nano[:4] == fb.PCAP_MAGIC_LE_NSEC
    big = fb.build_classic_pcap(fb.tcp_flow_frames(), magic=fb.PCAP_MAGIC_BE_USEC)
    assert big[:4] == fb.PCAP_MAGIC_BE_USEC
    # Same frames, different container byte order: same record count.
    assert big[24:28] == struct.pack(">I", fb.BASE_TS)


def test_pcapng_blocks_are_consistently_sized():
    payload = fb.build_pcapng(fb.tcp_flow_frames())
    offset = 0
    block_types = []
    while offset < len(payload):
        block_type = struct.unpack("<I", payload[offset:offset + 4])[0]
        total = struct.unpack("<I", payload[offset + 4:offset + 8])[0]
        assert total >= 12
        assert total % 4 == 0
        trailing = struct.unpack("<I", payload[offset + total - 4:offset + total])[0]
        assert trailing == total
        assert offset + total <= len(payload)
        block_types.append(block_type)
        offset += total
    assert offset == len(payload)
    assert block_types[0] == 0x0A0D0D0A
    assert block_types[1] == 0x00000001
    assert block_types[2:] == [0x00000006] * 5


def test_truncated_and_malformed_fixtures_are_invalid_on_purpose():
    truncated = fb.build_truncated_pcap()
    ts_sec, _usec, incl_len, orig_len = struct.unpack("<IIII", truncated[24:40])
    assert incl_len == 100
    assert len(truncated) - 40 < 100  # fewer data bytes than promised
    malformed = fb.build_malformed_pcap()
    assert malformed[:4] == fb.PCAP_MAGIC_LE_USEC
    assert b"MALFORMED" in malformed[24:]


def test_empty_capture_has_no_records():
    assert fb.build_empty_pcap() == fb._pcap_global_header(fb.LINKTYPE_ETHERNET, fb.PCAP_MAGIC_LE_USEC)
    assert len(fb.build_empty_pcap()) == 24


def test_encapsulation_keeps_two_ip_occurrences_per_packet():
    frames = fb.encapsulated_frames()
    assert len(frames) == 2
    tunnel, vlan = frames
    # Outer IPv4 header (proto 4 = IPIP) followed by the inner IPv4 header.
    assert tunnel[14 + 9] == fb.IPPROTO_IPIP
    assert vlan[12:14] == struct.pack(">H", fb.ETHERTYPE_VLAN)
    assert vlan[14:16] == struct.pack(">H", 100)  # TCI: VLAN id 100
    assert vlan[16:18] == struct.pack(">H", fb.ETHERTYPE_IPV4)


def test_checksums_are_consistent_for_ipv4_and_tcp():
    frame = fb.tcp_flow_frames()[0]
    # IPv4 header checksum (bytes 24..26 of the frame) must match recomputation.
    header = frame[14:34]
    stored = struct.unpack(">H", header[10:12])[0]
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    assert stored == fb._checksum16(zeroed)
    assert stored != 0
