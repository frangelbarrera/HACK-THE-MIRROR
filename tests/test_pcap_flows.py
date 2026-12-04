from __future__ import annotations

import copy

import pytest

from engine.ingest.pcap_flows import FlowAggregationError, aggregate_packet_flows

CAPTURE_SHA256 = "a" * 64


def _packet(
    number: int,
    *,
    source: str = "192.0.2.10",
    destination: str = "192.0.2.20",
    transport: str | None = "tcp",
    source_port: int | None = 502,
    destination_port: int | None = 41000,
    timestamp: str = "1700000000.125",
    frame_length: int = 96,
) -> dict:
    return {
        "packet_number": number,
        "field_occurrence_policy": "all_tshark_occurrences_with_comma_aggregator",
        "ambiguous_ip_occurrences": False,
        "ambiguous_transport_occurrences": False,
        "timestamp_epoch": timestamp,
        "frame_length_bytes": frame_length,
        "ipv4_source": source,
        "ipv4_source_occurrences": [source],
        "ipv4_destination": destination,
        "ipv4_destination_occurrences": [destination],
        "ipv6_source": None,
        "ipv6_source_occurrences": [],
        "ipv6_destination": None,
        "ipv6_destination_occurrences": [],
        "transport": transport,
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_source_port": source_port if transport == "tcp" else None,
        "tcp_source_port_occurrences": (
            [source_port] if transport == "tcp" and source_port is not None else []
        ),
        "tcp_destination_port": (
            destination_port if transport == "tcp" else None
        ),
        "tcp_destination_port_occurrences": (
            [destination_port]
            if transport == "tcp" and destination_port is not None
            else []
        ),
        "udp_source_port": source_port if transport == "udp" else None,
        "udp_source_port_occurrences": (
            [source_port] if transport == "udp" and source_port is not None else []
        ),
        "udp_destination_port": (
            destination_port if transport == "udp" else None
        ),
        "udp_destination_port_occurrences": (
            [destination_port]
            if transport == "udp" and destination_port is not None
            else []
        ),
        "dissector_protocol_stack": ["eth", "ip", transport or "unknown"],
    }


def test_flow_id_is_scoped_to_the_capture_evidence_identity():
    packet = _packet(1)
    first = aggregate_packet_flows([packet], capture_sha256="a" * 64)
    second = aggregate_packet_flows([packet], capture_sha256="b" * 64)
    assert first.flows[0]["flow_id"] != second.flows[0]["flow_id"]


def test_aggregates_bidirectional_packets_into_one_deterministic_flow():
    packets = [
        _packet(1),
        _packet(
            2,
            source="192.0.2.20",
            destination="192.0.2.10",
            source_port=41000,
            destination_port=502,
            timestamp="1700000001.125",
            frame_length=128,
        ),
        _packet(3, timestamp="1700000002.125", frame_length=100),
    ]
    result = aggregate_packet_flows(packets, capture_sha256=CAPTURE_SHA256)

    assert result.complete is True
    assert result.packets_seen == 3
    assert result.packets_aggregated == 3
    assert result.ungroupable_packets == 0
    assert result.flows_emitted == 1
    flow = result.flows[0]
    assert flow["transport"] == "tcp"
    assert flow["endpoint_a"] == {
        "address": "192.0.2.10",
        "ip_version": 4,
        "port": 502,
    }
    assert flow["endpoint_b"] == {
        "address": "192.0.2.20",
        "ip_version": 4,
        "port": 41000,
    }
    assert flow["packets_a_to_b"] == 2
    assert flow["packets_b_to_a"] == 1
    assert flow["bytes_a_to_b"] == 196
    assert flow["bytes_b_to_a"] == 128
    assert flow["packet_count"] == 3
    assert flow["byte_count"] == 324
    assert flow["first_timestamp_epoch"] == 1700000000.125
    assert flow["last_timestamp_epoch"] == 1700000002.125
    assert flow["flow_id"].startswith("flow:")


def test_flow_id_is_stable_across_input_order_and_direction():
    packets = [
        _packet(1),
        _packet(2, source="192.0.2.20", destination="192.0.2.10", source_port=41000, destination_port=502),
    ]
    first = aggregate_packet_flows(packets, capture_sha256=CAPTURE_SHA256)
    second = aggregate_packet_flows(
        [copy.deepcopy(packets[1]), copy.deepcopy(packets[0])],
        capture_sha256=CAPTURE_SHA256,
    )
    assert first.flows[0]["flow_id"] == second.flows[0]["flow_id"]


@pytest.mark.parametrize(
    "packet",
    [
        _packet(1, transport="multiple"),
        _packet(1, source_port=None),
        _packet(1, destination_port=None),
        _packet(1, source="not-an-ip"),
        {
            **_packet(1),
            "ipv6_source": "2001:db8::1",
            "ipv6_destination": "2001:db8::2",
        },
        {**_packet(1), "field_occurrence_policy": "unknown"},
    ],
)
def test_ambiguous_or_incomplete_packets_are_counted_not_grouped(packet):
    result = aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)
    assert result.complete is True
    assert result.packets_seen == 1
    assert result.packets_aggregated == 0
    assert result.ungroupable_packets == 1
    assert result.flows == ()


def test_aggregates_ipv6_udp_flow_without_protocol_inference():
    packet = _packet(
        1,
        source="2001:db8::10",
        destination="2001:db8::20",
        transport="udp",
        source_port=2222,
        destination_port=2222,
    )
    packet["ipv4_source"] = None
    packet["ipv4_source_occurrences"] = []
    packet["ipv4_destination"] = None
    packet["ipv4_destination_occurrences"] = []
    packet["ipv6_source"] = "2001:db8::10"
    packet["ipv6_source_occurrences"] = ["2001:db8::10"]
    packet["ipv6_destination"] = "2001:db8::20"
    packet["ipv6_destination_occurrences"] = ["2001:db8::20"]
    result = aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)

    assert result.flows_emitted == 1
    flow = result.flows[0]
    assert flow["transport"] == "udp"
    assert flow["endpoint_a"]["ip_version"] == 6
    assert flow["endpoint_b"]["ip_version"] == 6
    assert "application_protocol" not in flow


def test_timestamp_range_is_independent_of_packet_order():
    result = aggregate_packet_flows(
        [
            _packet(1, timestamp="1700000002.0"),
            _packet(2, timestamp="1700000001.0"),
        ],
        capture_sha256=CAPTURE_SHA256,
    )
    flow = result.flows[0]
    assert flow["first_seen_packet_number"] == 1
    assert flow["last_seen_packet_number"] == 2
    assert flow["packet_number_at_first_timestamp"] == 2
    assert flow["packet_number_at_last_timestamp"] == 1


@pytest.mark.parametrize(
    "ambiguous_field",
    ["ambiguous_ip_occurrences", "ambiguous_transport_occurrences"],
)
def test_flow_aggregator_excludes_repeated_field_packets(ambiguous_field):
    packet = _packet(1)
    packet[ambiguous_field] = True
    result = aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)
    assert result.flows == ()
    assert result.ungroupable_packets == 1


def test_same_source_and_destination_endpoint_is_not_grouped():
    packet = _packet(
        1,
        source="192.0.2.10",
        destination="192.0.2.10",
        source_port=502,
        destination_port=502,
    )
    result = aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)
    assert result.flows == ()
    assert result.ungroupable_packets == 1


def test_flow_output_order_is_stable_across_packet_input_order():
    packets = [
        _packet(1),
        _packet(2, source="192.0.2.30", destination="192.0.2.40", source_port=503, destination_port=41001),
    ]
    first = aggregate_packet_flows(packets, capture_sha256=CAPTURE_SHA256)
    second = aggregate_packet_flows(
        list(reversed(packets)), capture_sha256=CAPTURE_SHA256
    )
    assert [flow["flow_id"] for flow in first.flows] == [
        flow["flow_id"] for flow in second.flows
    ]


def test_packet_limit_marks_aggregation_incomplete():
    result = aggregate_packet_flows(
        [_packet(1), _packet(2)],
        capture_sha256=CAPTURE_SHA256,
        max_packets=1,
    )
    assert result.complete is False
    assert result.packets_seen == 1
    assert result.packets_aggregated == 1
    assert result.truncation_causes == ("packet_limit_exceeded",)


def test_flow_helper_rechecks_occurrence_lists_not_only_ambiguity_flags():
    packet = _packet(1)
    packet["ipv4_source_occurrences"] = ["192.0.2.10", "192.0.2.11"]
    packet["ambiguous_ip_occurrences"] = False
    result = aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)
    assert result.flows == ()
    assert result.ungroupable_packets == 1


def test_flow_cap_marks_output_incomplete_without_creating_extra_flows():
    packets = [
        _packet(1),
        _packet(2, source="192.0.2.30", destination="192.0.2.40", source_port=503, destination_port=41001),
    ]
    result = aggregate_packet_flows(
        packets,
        capture_sha256=CAPTURE_SHA256,
        max_flows=1,
    )
    assert result.complete is False
    assert result.flows_emitted == 1
    assert result.packets_aggregated == 1
    assert result.truncation_causes == ("flow_limit_exceeded",)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"capture_sha256": "not-a-digest"},
        {"capture_sha256": "g" * 64},
        {"capture_sha256": CAPTURE_SHA256, "max_flows": 0},
        {"capture_sha256": CAPTURE_SHA256, "max_flows": True},
        {"capture_sha256": CAPTURE_SHA256, "max_packets": 0},
        {"capture_sha256": CAPTURE_SHA256, "max_packets": True},
    ],
)
def test_rejects_invalid_aggregation_budget_or_capture_identity(kwargs):
    packets = [_packet(1)]
    with pytest.raises(FlowAggregationError):
        aggregate_packet_flows(packets, **kwargs)


@pytest.mark.parametrize(
    "mutation",
    [
        {"packet_number": 0},
        {"timestamp_epoch": "nan"},
        {"timestamp_epoch": "-1"},
        {"timestamp_epoch": None},
        {"frame_length_bytes": -1},
        {"frame_length_bytes": True},
    ],
)
def test_rejects_invalid_packet_measurements_for_groupable_flow(mutation):
    packet = _packet(1)
    packet.update(mutation)
    with pytest.raises(FlowAggregationError):
        aggregate_packet_flows([packet], capture_sha256=CAPTURE_SHA256)
