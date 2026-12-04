"""Lab-check tests: JSONL parsing, behavior mapping and missed detections."""

from __future__ import annotations

import json

import pytest

from engine.labcheck import (
    LabCheckError,
    parse_lab_log,
    render_lab_check_markdown,
    run_lab_check,
)


def _write_log(path, lines):
    path.write_text("".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8")
    return path


@pytest.fixture()
def lab_log(tmp_path):
    lines = [
        {"event": "listening", "host": "0.0.0.0", "port": 502},  # noqa: S104  fixture string '0.0.0.0' (bind/address data), not a real socket bind
        {"event": "connect", "client": "172.18.0.5"},
        {"event": "connect", "client": "172.18.0.9"},
        {"event": "request", "client": "172.18.0.5", "unit_id": 1, "function_code": 6,
         "pdu_hex": "06", "is_write": True, "ts": "2026-10-30T10:00:00Z"},
        {"event": "request", "client": "172.18.0.5", "unit_id": 1, "function_code": 16,
         "pdu_hex": "10", "is_write": True, "ts": "2026-10-30T10:00:01Z"},
        {"event": "request", "client": "172.18.0.9", "unit_id": 1, "function_code": 3,
         "pdu_hex": "03", "is_write": False, "ts": "2026-10-30T10:00:02Z"},
        {"event": "request", "client": "172.18.0.9", "unit_id": 1, "function_code": 8,
         "pdu_hex": "08", "is_write": False, "ts": "2026-10-30T10:00:03Z"},
        {"event": "disconnect", "client": "172.18.0.5"},
    ]
    return _write_log(tmp_path / "lab-log.jsonl", lines)


def test_parse_lab_log(lab_log):
    events = parse_lab_log(lab_log)
    assert len(events) == 8
    requests = [e for e in events if e.event == "request"]
    assert {e.function_code for e in requests} == {3, 6, 8, 16}


def test_parse_lab_log_rejects_garbage(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("not json\n", encoding="utf-8")
    with pytest.raises(LabCheckError, match="invalid JSON"):
        parse_lab_log(bad)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(LabCheckError, match="no recognizable events"):
        parse_lab_log(empty)


def test_run_lab_check_maps_behaviors(knowledge, modbus_lab_twin, lab_log):
    report = run_lab_check(lab_log, modbus_lab_twin, knowledge)
    behaviors = {b.behavior: b for b in report.behaviors}
    assert behaviors["write_value"].count == 2
    assert behaviors["collect_data"].count == 1
    assert "T0835" in behaviors["write_value"].techniques
    # fc8 diagnostics are not modeled: honest model-gap reporting
    assert any("function_code=8" in u for u in report.unmodeled_events)


def test_run_lab_check_reports_missed_detections(knowledge, modbus_lab_twin, lab_log):
    """The lab twin declares NO sensors: every exercised behavior must be a miss."""
    report = run_lab_check(lab_log, modbus_lab_twin, knowledge)
    assert report.misses, "exercised behaviors in an unmonitored zone must be misses"
    assert any("MISSED" in m for m in report.misses)
    assert not report.validated


def test_run_lab_check_validates_when_sensors_declared(knowledge, lab_log, modbus_lab_twin):
    """Same lab posture but with protocol_logging declared: writes get validated."""
    from dataclasses import replace as dc_replace

    from twin.models import Monitoring

    twin = modbus_lab_twin
    zone_id = next(
        a.zone for a in twin.assets.values()
        if any(s.protocol == "modbus-tcp" and s.direction == "listens" for s in a.services)
    )
    new_zone = dc_replace(
        twin.zones[zone_id],
        monitoring=Monitoring(network_ids=True, protocol_logging=True),
    )
    zones = dict(twin.zones)
    zones[zone_id] = new_zone
    twin = dc_replace(twin, zones=zones)

    report = run_lab_check(lab_log, twin, knowledge)
    assert report.validated
    assert any("covered by the model's prediction" in v for v in report.validated)


def test_flood_detection(knowledge, modbus_lab_twin, tmp_path):
    lines = [{"event": "connect", "client": "10.0.0.9"} for _ in range(25)]
    lines.append({"event": "request", "client": "10.0.0.9", "unit_id": 1,
                  "function_code": 3, "is_write": False, "ts": "t"})
    log = _write_log(tmp_path / "flood.jsonl", lines)
    report = run_lab_check(log, modbus_lab_twin, knowledge)
    assert report.flood_observed
    assert "10.0.0.9" in report.flood_clients


def test_healthcheck_connects_are_noise_not_flood(knowledge, modbus_lab_twin, tmp_path):
    # Phase 1: the compose healthcheck probes the demo from loopback every few
    # seconds. Its connect records carry "healthcheck": true and must never be
    # counted as analyst traffic or trip the connection-flood pattern.
    lines = [{"event": "connect", "client": "127.0.0.1", "healthcheck": True}
             for _ in range(40)]
    lines.append({"event": "request", "client": "172.18.0.5", "unit_id": 1,
                  "function_code": 3, "is_write": False, "ts": "t"})
    log = _write_log(tmp_path / "healthcheck-noise.jsonl", lines)
    report = run_lab_check(log, modbus_lab_twin, knowledge)
    assert not report.flood_observed
    assert report.healthcheck_connect_events == 40
    assert report.connect_events == 0
    md = render_lab_check_markdown(report, modbus_lab_twin.meta.name)
    assert "healthcheck probes excluded" in md


def test_markdown_render_contains_verdict(knowledge, modbus_lab_twin, lab_log):
    report = run_lab_check(lab_log, modbus_lab_twin, knowledge)
    md = render_lab_check_markdown(report, modbus_lab_twin.meta.name)
    assert "## What detection was missing" in md
    assert "## Verdict" in md
    assert "MISSED" in md


@pytest.fixture()
def modbus_lab_twin():
    from tests.conftest import REPO_ROOT
    from twin.adapters.yaml_loader import load_twin

    return load_twin(REPO_ROOT / "twin" / "labs" / "modbus_docker_lab.yaml")


def test_parse_lab_log_rejects_oversized_files(tmp_path, monkeypatch):
    import engine.labcheck as labcheck

    monkeypatch.setattr(labcheck, "_MAX_LAB_LOG_BYTES", 16)
    big = tmp_path / "lab-log.jsonl"
    big.write_text('{"event": "listening"}\n' + "x" * 64 + "\n", encoding="utf-8")
    with pytest.raises(labcheck.LabCheckError, match="byte limit"):
        labcheck.parse_lab_log(big)


@pytest.mark.parametrize("invalid_value", ["false", "true", 0, 1, None, [], {}])
def test_parse_lab_log_rejects_non_boolean_healthcheck(invalid_value, tmp_path):
    log = _write_log(
        tmp_path / "invalid-healthcheck.jsonl",
        [{"event": "connect", "client": "127.0.0.1", "healthcheck": invalid_value}],
    )
    with pytest.raises(LabCheckError, match="healthcheck must be a JSON boolean"):
        parse_lab_log(log)
