"""Deterministic, offline-only aggregation of parsed PCAP packet metadata.

This module does not identify assets, infer application protocols, or project
claims. It groups only packets with a complete and unambiguous single-occurrence
IP/transport five-tuple.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass
from typing import Any, Iterable

MAX_FLOWS = 20_000
MAX_PACKETS = 100_000


class FlowAggregationError(ValueError):
    """Raised when packet metadata cannot be processed within defined bounds."""


@dataclass(frozen=True)
class FlowAggregationResult:
    capture_sha256: str
    packets_seen: int
    packets_aggregated: int
    ungroupable_packets: int
    flows_emitted: int
    packet_limit: int
    flow_limit: int
    flows: tuple[dict[str, Any], ...]
    complete: bool
    truncation_causes: tuple[str, ...]


def _validated_endpoint(
    address_value: Any,
    port_value: Any,
    expected_version: int | None,
) -> tuple[int, int, int] | None:
    if not isinstance(address_value, str) or not address_value:
        return None
    if isinstance(port_value, bool) or not isinstance(port_value, int):
        return None
    if not 0 <= port_value <= 65535:
        return None
    try:
        address = ipaddress.ip_address(address_value)
    except ValueError:
        return None
    if expected_version is not None and address.version != expected_version:
        return None
    return address.version, int(address), port_value


def _packet_measurements(packet: dict[str, Any]) -> tuple[int, float, int]:
    packet_number = packet.get("packet_number")
    if isinstance(packet_number, bool) or not isinstance(packet_number, int) or packet_number < 1:
        raise FlowAggregationError("packet number must be a positive integer")
    raw_timestamp = packet.get("timestamp_epoch")
    if raw_timestamp is None:
        raise FlowAggregationError("packet timestamp must be finite and non-negative")
    try:
        timestamp = float(raw_timestamp)
    except (TypeError, ValueError, OverflowError) as exc:
        raise FlowAggregationError("packet timestamp must be finite and non-negative") from exc
    if not math.isfinite(timestamp) or timestamp < 0:
        raise FlowAggregationError("packet timestamp must be finite and non-negative")
    length = packet.get("frame_length_bytes")
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise FlowAggregationError("packet frame length must be a non-negative integer")
    return packet_number, timestamp, length


def _has_exact_occurrence(packet: dict[str, Any], field: str, value: Any) -> bool:
    occurrences = packet.get(f"{field}_occurrences")
    return isinstance(occurrences, list) and occurrences == [value]


def _has_no_occurrences(packet: dict[str, Any], field: str) -> bool:
    return packet.get(f"{field}_occurrences") == []


def _has_unambiguous_ip_fields(packet: dict[str, Any], family: int) -> bool:
    if family == 4:
        return (
            _has_exact_occurrence(packet, "ipv4_source", packet.get("ipv4_source"))
            and _has_exact_occurrence(
                packet, "ipv4_destination", packet.get("ipv4_destination")
            )
            and _has_no_occurrences(packet, "ipv6_source")
            and _has_no_occurrences(packet, "ipv6_destination")
        )
    return (
        _has_exact_occurrence(packet, "ipv6_source", packet.get("ipv6_source"))
        and _has_exact_occurrence(
            packet, "ipv6_destination", packet.get("ipv6_destination")
        )
        and _has_no_occurrences(packet, "ipv4_source")
        and _has_no_occurrences(packet, "ipv4_destination")
    )


def _has_unambiguous_transport_fields(packet: dict[str, Any], transport: str) -> bool:
    if transport == "tcp":
        return (
            _has_exact_occurrence(packet, "tcp_source_port", packet.get("tcp_source_port"))
            and _has_exact_occurrence(
                packet, "tcp_destination_port", packet.get("tcp_destination_port")
            )
            and _has_no_occurrences(packet, "udp_source_port")
            and _has_no_occurrences(packet, "udp_destination_port")
        )
    return (
        _has_exact_occurrence(packet, "udp_source_port", packet.get("udp_source_port"))
        and _has_exact_occurrence(
            packet, "udp_destination_port", packet.get("udp_destination_port")
        )
        and _has_no_occurrences(packet, "tcp_source_port")
        and _has_no_occurrences(packet, "tcp_destination_port")
    )


def _packet_endpoints(packet: dict[str, Any]) -> tuple[
    tuple[int, int, int], tuple[int, int, int], str
] | None:
    policy = packet.get("field_occurrence_policy")
    if policy != "all_tshark_occurrences_with_comma_aggregator":
        return None
    if (
        packet.get("ambiguous_ip_occurrences") is not False
        or packet.get("ambiguous_transport_occurrences") is not False
    ):
        return None

    transport = packet.get("transport")
    if not isinstance(transport, str) or transport not in {"tcp", "udp"}:
        return None

    ipv4_source = packet.get("ipv4_source")
    ipv4_destination = packet.get("ipv4_destination")
    ipv6_source = packet.get("ipv6_source")
    ipv6_destination = packet.get("ipv6_destination")
    has_ipv4 = bool(ipv4_source or ipv4_destination)
    has_ipv6 = bool(ipv6_source or ipv6_destination)
    if has_ipv4 == has_ipv6:
        # Neither address family or both families present: ambiguous/unknown.
        return None

    family = 4 if has_ipv4 else 6
    source_address = ipv4_source if family == 4 else ipv6_source
    destination_address = ipv4_destination if family == 4 else ipv6_destination
    source_port = packet.get("source_port")
    destination_port = packet.get("destination_port")
    source = _validated_endpoint(source_address, source_port, family)
    destination = _validated_endpoint(destination_address, destination_port, family)
    if source is None or destination is None or source == destination:
        return None
    if not _has_unambiguous_ip_fields(packet, family):
        return None
    if not _has_unambiguous_transport_fields(packet, transport):
        return None
    return source, destination, transport


def _flow_identifier(
    capture_sha256: str,
    transport: str,
    endpoint_a: tuple[int, int, int],
    endpoint_b: tuple[int, int, int],
) -> str:
    payload = json.dumps(
        [capture_sha256, transport, endpoint_a, endpoint_b],
        separators=(",", ":"),
    ).encode("ascii")
    return "flow:" + hashlib.sha256(payload).hexdigest()[:24]


def _endpoint_document(endpoint: tuple[int, int, int]) -> dict[str, Any]:
    version, address_int, port = endpoint
    address = ipaddress.ip_address(address_int)
    if address.version != version:
        raise FlowAggregationError("internal endpoint family mismatch")
    return {
        "address": str(address),
        "ip_version": version,
        "port": port,
    }


def _validate_aggregation_request(
    capture_sha256: str,
    max_flows: int,
    max_packets: int,
) -> str:
    if (
        not isinstance(capture_sha256, str)
        or len(capture_sha256) != 64
        or any(ch not in "0123456789abcdefABCDEF" for ch in capture_sha256)
    ):
        raise FlowAggregationError("capture_sha256 must be a 64-character hexadecimal digest")
    if (
        isinstance(max_flows, bool)
        or not isinstance(max_flows, int)
        or not 1 <= max_flows <= MAX_FLOWS
    ):
        raise FlowAggregationError(f"max_flows must be between 1 and {MAX_FLOWS}")
    if (
        isinstance(max_packets, bool)
        or not isinstance(max_packets, int)
        or not 1 <= max_packets <= MAX_PACKETS
    ):
        raise FlowAggregationError(f"max_packets must be between 1 and {MAX_PACKETS}")
    return capture_sha256.lower()


def _new_flow(
    capture_sha256: str,
    transport: str,
    endpoint_a: tuple[int, int, int],
    endpoint_b: tuple[int, int, int],
    packet_number: int,
    timestamp: float,
) -> dict[str, Any]:
    return {
        "flow_id": _flow_identifier(
            capture_sha256, transport, endpoint_a, endpoint_b
        ),
        "transport": transport,
        "endpoint_a": _endpoint_document(endpoint_a),
        "endpoint_b": _endpoint_document(endpoint_b),
        "packets_a_to_b": 0,
        "packets_b_to_a": 0,
        "bytes_a_to_b": 0,
        "bytes_b_to_a": 0,
        "packet_count": 0,
        "byte_count": 0,
        "first_timestamp_epoch": timestamp,
        "last_timestamp_epoch": timestamp,
        "packet_number_at_first_timestamp": packet_number,
        "packet_number_at_last_timestamp": packet_number,
        "first_seen_packet_number": packet_number,
        "last_seen_packet_number": packet_number,
        "first_dissector_protocol_stack": [],
        "packets_with_different_protocol_stack": 0,
    }


def _get_or_create_flow(
    flows: dict[tuple[str, tuple[int, int, int], tuple[int, int, int]], dict[str, Any]],
    capture_sha256: str,
    source: tuple[int, int, int],
    destination: tuple[int, int, int],
    transport: str,
    packet_number: int,
    timestamp: float,
    max_flows: int,
) -> dict[str, Any] | None:
    endpoint_a, endpoint_b = sorted((source, destination))
    key = (transport, endpoint_a, endpoint_b)
    flow = flows.get(key)
    if flow is not None:
        return flow
    if len(flows) >= max_flows:
        return None
    flow = _new_flow(
        capture_sha256,
        transport,
        endpoint_a,
        endpoint_b,
        packet_number,
        timestamp,
    )
    flows[key] = flow
    return flow


def _update_flow(
    flow: dict[str, Any],
    source: tuple[int, int, int],
    endpoint_a: tuple[int, int, int],
    packet_number: int,
    timestamp: float,
    length: int,
    stack: Any,
) -> None:
    direction = "a_to_b" if source == endpoint_a else "b_to_a"
    flow[f"packets_{direction}"] += 1
    flow[f"bytes_{direction}"] += length
    flow["packet_count"] += 1
    flow["byte_count"] += length
    if timestamp < flow["first_timestamp_epoch"]:
        flow["first_timestamp_epoch"] = timestamp
        flow["packet_number_at_first_timestamp"] = packet_number
    if timestamp > flow["last_timestamp_epoch"]:
        flow["last_timestamp_epoch"] = timestamp
        flow["packet_number_at_last_timestamp"] = packet_number
    flow["last_seen_packet_number"] = packet_number

    if not isinstance(stack, list) or not all(isinstance(value, str) for value in stack):
        return
    if not flow["first_dissector_protocol_stack"]:
        flow["first_dissector_protocol_stack"] = list(stack)
    elif stack != flow["first_dissector_protocol_stack"]:
        flow["packets_with_different_protocol_stack"] += 1


def aggregate_packet_flows(
    packets: Iterable[dict[str, Any]],
    *,
    capture_sha256: str,
    max_flows: int = MAX_FLOWS,
    max_packets: int = MAX_PACKETS,
) -> FlowAggregationResult:
    """Aggregate complete bidirectional TCP/UDP tuples without asset inference."""
    digest = _validate_aggregation_request(
        capture_sha256, max_flows, max_packets
    )
    flows: dict[tuple[str, tuple[int, int, int], tuple[int, int, int]], dict[str, Any]] = {}
    packets_seen = 0
    packets_aggregated = 0
    ungroupable_packets = 0
    truncation_causes: list[str] = []

    for packet in packets:
        if packets_seen >= max_packets:
            truncation_causes.append("packet_limit_exceeded")
            break
        packets_seen += 1
        if not isinstance(packet, dict):
            raise FlowAggregationError("each parsed packet must be an object")
        packet_number, timestamp, length = _packet_measurements(packet)
        endpoints = _packet_endpoints(packet)
        if endpoints is None:
            ungroupable_packets += 1
            continue
        source, destination, transport = endpoints
        endpoint_a, _endpoint_b = sorted((source, destination))
        flow = _get_or_create_flow(
            flows,
            digest,
            source,
            destination,
            transport,
            packet_number,
            timestamp,
            max_flows,
        )
        if flow is None:
            truncation_causes.append("flow_limit_exceeded")
            break
        _update_flow(
            flow,
            source,
            endpoint_a,
            packet_number,
            timestamp,
            length,
            packet.get("dissector_protocol_stack"),
        )
        packets_aggregated += 1

    return FlowAggregationResult(
        capture_sha256=digest,
        packets_seen=packets_seen,
        packets_aggregated=packets_aggregated,
        ungroupable_packets=ungroupable_packets,
        flows_emitted=len(flows),
        packet_limit=max_packets,
        flow_limit=max_flows,
        flows=tuple(sorted(flows.values(), key=lambda flow: flow["flow_id"])),
        complete=not truncation_causes,
        truncation_causes=tuple(truncation_causes),
    )
