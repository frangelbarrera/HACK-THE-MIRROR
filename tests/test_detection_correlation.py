import json

import pytest

from engine.agent.detection import correlate_alerts, load_detection_rules
from engine.agent.telemetry import normalize_suricata, normalize_zeek


def _rules(tmp_path, rules):
    path = tmp_path / "detection-rules.json"
    path.write_text(json.dumps({"version": 1, "rules": rules}), encoding="utf-8")
    return path


def _rule(**overrides):
    rule = {
        "id": "modbus-write-alert",
        "signature": "Modbus write observed",
        "protocol": "modbus-tcp",
        "technique_id": "T0809",
    }
    rule.update(overrides)
    return rule


def test_suricata_alert_preserves_signature_id_and_asset_endpoints():
    event = normalize_suricata({
        "event_type": "alert",
        "app_proto": "modbus",
        "src_ip": "192.168.1.10",
        "dest_ip": "192.168.2.99",
        "alert": {"signature": "Modbus write observed", "signature_id": 420001, "severity": 2},
    })
    assert event["alert_signature_id"] == 420001
    assert event["source"] == "192.168.1.10"
    assert event["destination"] == "192.168.2.99"


def test_zeek_notice_can_be_correlated_by_exact_signature(minimal_twin, tmp_path):
    rules = load_detection_rules(_rules(tmp_path, [_rule(signature="Modbus::Unexpected_Function")]))
    event = normalize_zeek({
        "_path": "notice",
        "service": "modbus",
        "id.orig_h": "192.168.1.10",
        "id.resp_h": "192.168.2.99",
        "note": "Modbus::Unexpected_Function",
        "ts": 1793361600,
    })
    result = correlate_alerts(minimal_twin, [(4, event)], rules, telemetry_loaded=True)
    assert result["status"] == "confirmed"
    assert result["rules"][0]["technique_id"] == "T0809"
    assert result["rules"][0]["asset_ids"] == ["PLC-99", "WS-01"]
    assert result["rules"][0]["evidence"][0]["asset_endpoints"] == [
        {"endpoint": "source", "ip": "192.168.1.10", "asset_ids": ["WS-01"]},
        {"endpoint": "destination", "ip": "192.168.2.99", "asset_ids": ["PLC-99"]},
    ]
    assert result["rules"][0]["evidence"][0]["line"] == 4


def test_suricata_signature_id_rule_correlates_without_text_guessing(minimal_twin, tmp_path):
    rules = load_detection_rules(_rules(tmp_path, [{
        "id": "sid-420001", "signature_id": 420001,
        "technique_id": "T0809", "protocol": "modbus-tcp",
    }]))
    event = normalize_suricata({
        "event_type": "alert", "app_proto": "modbus",
        "dest_ip": "192.168.2.99",
        "alert": {"signature_id": 420001},
    })
    result = correlate_alerts(minimal_twin, [(1, event)], rules, telemetry_loaded=True)
    assert result["status"] == "confirmed"
    assert result["rules"][0]["asset_ids"] == ["PLC-99"]


def test_matching_alert_without_declared_asset_ip_is_partial(minimal_twin, tmp_path):
    rules = load_detection_rules(_rules(tmp_path, [_rule()]))
    event = {"event": "alert", "alert_signature": "Modbus write observed", "protocol": "modbus-tcp"}
    result = correlate_alerts(minimal_twin, [(2, event)], rules, telemetry_loaded=True)
    assert result["status"] == "partial"
    assert result["rules"][0]["status"] == "partial"
    assert result["rules"][0]["asset_ids"] == []


def test_loaded_telemetry_without_matching_alert_is_not_observed(minimal_twin, tmp_path):
    rules = load_detection_rules(_rules(tmp_path, [_rule()]))
    event = {"event": "connect", "protocol": "modbus-tcp", "destination_port": 502}
    result = correlate_alerts(minimal_twin, [(1, event)], rules, telemetry_loaded=True)
    assert result["status"] == "not_observed"


def test_missing_telemetry_is_inconclusive_not_a_detection_gap(minimal_twin, tmp_path):
    rules = load_detection_rules(_rules(tmp_path, [_rule()]))
    result = correlate_alerts(minimal_twin, [], rules, telemetry_loaded=False)
    assert result["status"] == "inconclusive"
    assert result["rules"][0]["status"] == "inconclusive"


def test_missing_rules_is_inconclusive(minimal_twin):
    result = correlate_alerts(minimal_twin, [], None, telemetry_loaded=False)
    assert result["status"] == "inconclusive"
    assert result["rules_evaluated"] == 0


@pytest.mark.parametrize("invalid", [
    {"id": "bad", "signature": "x", "signature_id": 7, "technique_id": "T0809"},
    {"id": "bad", "signature": "x", "technique_id": "not-an-attack-id"},
    {"id": "bad", "signature_id": -1, "technique_id": "T0809"},
    {"id": "bad", "signature": "x", "technique_id": "T0809", "extra": True},
])
def test_invalid_detection_rule_is_rejected(tmp_path, invalid):
    with pytest.raises(ValueError):
        load_detection_rules(_rules(tmp_path, [invalid]))


def test_detection_rule_ids_must_be_unique(tmp_path):
    with pytest.raises(ValueError, match="duplicate"):
        load_detection_rules(_rules(tmp_path, [_rule(), _rule()]))

def test_baseline_cli_embeds_correlation_and_writes_markdown(monkeypatch, tmp_path, capsys, minimal_twin):
    from scripts import run_read_only_assessment

    twin_path = tmp_path / "fixture.yaml"
    twin_path.write_text("simulation: true\n", encoding="utf-8")
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: minimal_twin)
    telemetry = tmp_path / "eve.json"
    telemetry.write_text(json.dumps({
        "event_type": "alert",
        "app_proto": "modbus",
        "dest_ip": "192.168.2.99",
        "alert": {"signature": "Modbus write observed", "signature_id": 420001},
    }) + "\n", encoding="utf-8")
    rules = _rules(tmp_path, [_rule()])
    output = tmp_path / "baseline.json"
    markdown = tmp_path / "detection.md"

    code = run_read_only_assessment.main([
        "--twin", str(twin_path), "--telemetry-jsonl", str(telemetry),
        "--telemetry-format", "suricata-eve", "--detection-rules", str(rules),
        "--output", str(output), "--markdown-output", str(markdown),
    ])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert report["detection_correlation"]["status"] == "confirmed"
    assert "confirmed" in markdown.read_text(encoding="utf-8")
    assert capsys.readouterr().out == ""


def test_events_without_loaded_telemetry_flag_stay_inconclusive(water_twin):
    # Public-contract pin: events may be non-empty while telemetry_loaded is
    # False (a future caller could violate the adapter invariant that couples
    # them); correlation must still refuse to attribute.
    from engine.agent.detection import correlate_alerts

    events = [(1, {"event": "alert", "alert_signature": "ET MODBUS write",
                   "src_ip": "10.10.1.20", "dst_ip": "10.10.1.11", "protocol": "modbus-tcp"})]
    rules = [{"id": "r1", "signature": "ET MODBUS write",
              "protocol": "modbus-tcp", "technique_id": "T0835"}]
    result = correlate_alerts(water_twin, events, rules, telemetry_loaded=False)
    assert result["status"] == "inconclusive"
