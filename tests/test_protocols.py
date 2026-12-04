"""Protocol catalog tests: loading, cross-validation and posture matching."""

from __future__ import annotations

import pytest

from engine.kb import KBError, KnowledgeBase
from engine.predicates import matched_assets


def test_all_six_protocols_loaded(knowledge):
    ids = {p.protocol for p in knowledge.protocols.values()}
    assert {"modbus-tcp", "s7comm", "dnp3", "iec-104", "opc-ua", "ethernet-ip"} <= ids
    assert {"profinet", "ethercat", "iec-61850-mms", "iec-61850-goose", "iec-61850-sv"} <= ids
    assert {
        "bacnet", "bacnet-sc", "hart", "wirelesshart", "foundation-fieldbus",
        "isa100-wireless", "mqtt", "sparkplug", "dds", "profibus-dp", "modbus-rtu",
    } <= ids


def test_protocol_for_lookup(knowledge):
    assert knowledge.protocol_for("modbus-tcp").id == "PROTO-MODBUS-TCP"
    assert knowledge.protocol_for("Modbus-TCP").id == "PROTO-MODBUS-TCP"
    assert knowledge.protocol_for("bogus") is None


def test_modbus_posture_warning_matches_only_explicitly_modeled_write_endpoints(
    knowledge, water_twin
):
    proto = knowledge.protocol_for("modbus-tcp")
    warning = next(w for w in proto.posture_warnings if w.id == "PW-MODBUS-UNAUTH-WRITE")
    assets = set(matched_assets(warning.condition, water_twin, source="test"))
    assert assets == {"PLC-01", "PLC-02"}
    # auth=none on these services is not enough to make the gateway or SIS writable.
    assert not {"GW-01", "SIS-01"} & assets


def test_modbus_auth_none_alone_does_not_activate_write_warnings(knowledge, water_twin):
    from copy import deepcopy

    modeled_without_write_fact = deepcopy(water_twin)
    for asset in modeled_without_write_fact.assets.values():
        asset.attributes.pop("unauthenticated_write", None)

    proto = knowledge.protocol_for("modbus-tcp")
    write_warning = next(
        w for w in proto.posture_warnings if w.id == "PW-MODBUS-UNAUTH-WRITE"
    )
    cross_trust_warning = next(
        w for w in proto.posture_warnings
        if w.id == "PW-MODBUS-REACHABLE-ACROSS-TRUST"
    )
    assert matched_assets(write_warning.condition, modeled_without_write_fact) == []
    assert matched_assets(cross_trust_warning.condition, modeled_without_write_fact) == []


def test_modbus_cross_trust_warning_requires_explicit_write_model(knowledge, water_twin):
    proto = knowledge.protocol_for("modbus-tcp")
    warning = next(
        w for w in proto.posture_warnings if w.id == "PW-MODBUS-REACHABLE-ACROSS-TRUST"
    )
    assets = set(matched_assets(warning.condition, water_twin, source="test"))
    assert assets == {"PLC-01", "PLC-02"}


def test_modbus_protocol_distinguishes_classic_and_security_profiles(knowledge):
    proto = knowledge.protocol_for("modbus-tcp")
    description = proto.authentication.lower()
    for statement in (
        "none by design for classic modbus/tcp",
        "peer/origin authentication",
        "confidentiality",
        "message integrity",
        "port 502",
        "tcp/802",
        "modbus security",
        "tls",
        "x.509v3",
        "endpoint-specific",
        "ip allowlists",
    ):
        assert statement in description


def test_modbus_source_metadata_is_primary_and_dated():
    from pathlib import Path

    import yaml

    record_path = (
        Path(__file__).resolve().parents[1]
        / "knowledge"
        / "protocols"
        / "PROTO-MODBUS-TCP.yaml"
    )
    record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    metadata = record["source_metadata"]

    assert metadata["publisher"] == "Modbus Organization"
    assert metadata["reviewed_at"] == "2026-11-07"
    sources = metadata["sources"]
    assert len(sources) == 3
    assert all(source["retrieved_at"] == "2026-11-07" for source in sources)
    expected_urls = {
        "https://www.modbus.org/file/secure/modbussecurityprotocol.pdf",
        "https://www.modbus.org/file/secure/messagingimplementationguide.pdf",
        "https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf",
    }
    assert expected_urls == {source["url"] for source in sources}
    assert expected_urls <= set(record["references"])


def test_protocol_warning_enables_are_candidates(knowledge, water_twin):
    """Protocol misconfigurations feed technique candidates like vulns do."""
    from engine.orchestrator.planner import build_plan

    plan = build_plan(water_twin, knowledge)
    tech_steps = [s for s in plan.steps if s.phase == "techniques"]
    sim_ids = {s.detail.get("technique") for s in tech_steps}
    # Explicitly modeled unauthenticated writes + modeled cross-zone path
    # provide candidates; auth=none alone must not do so.
    assert {"T0848", "T0806", "T0835"} <= sim_ids
    # and a protocol posture plan step exists
    assert any(s.detail.get("protocol_posture") for s in plan.steps)


def test_dangling_enable_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9006-ok.yaml").write_text(
        "id: T9006\nname: Ok\ntactic: Impact\ndescription: x\n"
        "detection_sensors: [network_ids]\nchain_role: impact\n"
    )
    (tmp_path / "protocols").mkdir()
    (tmp_path / "protocols" / "PROTO-BAD.yaml").write_text(
        "id: PROTO-BAD\nprotocol: bad-proto\nname: Bad\nauthentication: none\n"
        "posture_warnings:\n"
        "  - id: PW-BAD\n"
        "    condition:\n"
        "      - all_asset:\n"
        "          - service_protocol: [bad-proto]\n"
        "    enables: [T9999]\n"
    )
    with pytest.raises(KBError, match="enables unknown technique T9999"):
        KnowledgeBase.load(tmp_path)


def test_protocol_id_prefix_enforced(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "protocols").mkdir()
    (tmp_path / "protocols" / "PROTO-X.yaml").write_text(
        "id: X\nprotocol: x\nname: X\nauthentication: none\n"
    )
    with pytest.raises(KBError, match="must start with 'PROTO-'"):
        KnowledgeBase.load(tmp_path)
