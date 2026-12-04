"""Tests for sourced consumer-IoT classification and process behavior rules."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from engine.kb import KBError, KnowledgeBase
from engine.process_behavior import evaluate_process_behavior

ROOT = Path(__file__).resolve().parents[1]
RULE_ID = "BEH-PROCESS-SPEED-OSCILLATION"


def test_consumer_smart_tv_is_a_generic_sourced_class_not_a_vendor_claim(knowledge):
    products_path = ROOT / "knowledge" / "intelligence" / "products.yaml"
    products = yaml.safe_load(products_path.read_text(encoding="utf-8"))
    family = next(
        item for item in products["families"]
        if item["id"] == "GENERIC-CONSUMER-SMART-TV"
    )

    assert family["vendor"] == "UNKNOWN"
    assert family["products"] == [
        "Network-connected smart television (consumer IoT device class)"
    ]
    assert "advisories" not in family
    assert set(family["source_ids"]) == {"ETSI-EN-303645-2024", "NIST-IR-8425"}
    assert set(family["source_ids"]) <= set(knowledge.source_registry)
    assert all(url.startswith("https://") for url in family["sources"])
    assert "UNKNOWN" in family["notes"]


def test_process_speed_behavior_rule_loads_through_knowledge_base(knowledge):
    rule = knowledge.process_behavior_rules[RULE_ID]

    assert rule.signal == "rotational_speed"
    assert rule.unit == "rpm"
    assert rule.sample_count == 6
    assert rule.sample_interval_seconds == 1.0
    assert rule.metric == "peak_to_peak"
    assert rule.operator == "greater_than"
    assert rule.threshold == 15.0
    assert rule.evidence_class == "behavior_match"
    assert rule.basis == "modeled"
    assert "not engineering setpoints" in rule.basis_statement


def test_calm_process_series_does_not_match_modeled_oscillation_rule(knowledge):
    rule = knowledge.process_behavior_rules[RULE_ID]
    result = evaluate_process_behavior(rule, [1480, 1482, 1479, 1481, 1478, 1482])

    assert result["status"] == "not_matched"
    assert result["evidence_class"] is None
    assert result["peak_to_peak"] == 4.0
    assert result["severity"] is None
    assert "does not establish normality" in result["rationale"]
    assert "cve_id" not in result


def test_oscillating_process_series_emits_behavior_match_not_cve(knowledge):
    rule = knowledge.process_behavior_rules[RULE_ID]
    result = evaluate_process_behavior(rule, [1470, 1510, 1465, 1515, 1460, 1520])

    assert result["status"] == "behavior_match"
    assert result["evidence_class"] == "behavior_match"
    assert result["peak_to_peak"] == 60.0
    assert result["severity"] == "medium"
    assert result["rule_basis"] == "modeled"
    assert "not a CVE finding" in result["rationale"]
    assert "cve_id" not in result


def test_incomplete_process_series_is_inconclusive_not_a_clean_result(knowledge):
    rule = knowledge.process_behavior_rules[RULE_ID]
    result = evaluate_process_behavior(rule, [1480, 1510, 1460])

    assert result["status"] == "inconclusive"
    assert result["evidence_class"] == "unknown"
    assert result["peak_to_peak"] is None
    assert result["severity"] is None
    assert result["samples_received"] == 3
    assert "do not establish normal behavior" in result["rationale"]


@pytest.mark.parametrize(
    "invalid",
    [True, float("nan"), float("inf"), "1510", 10**1000],
)
def test_invalid_process_samples_fail_closed(knowledge, invalid):
    rule = knowledge.process_behavior_rules[RULE_ID]
    with pytest.raises(ValueError, match=r"samples\["):
        evaluate_process_behavior(rule, [1480, 1482, 1479, 1481, 1478, invalid])


def test_invalid_behavior_rule_window_fails_knowledge_load(tmp_path):
    directory = tmp_path / "process-behaviors"
    directory.mkdir()
    (directory / "bad.yaml").write_text(
        """
id: BEH-BAD-WINDOW
name: Invalid window
description: Invalid sample count type.
signal: rotational_speed
unit: rpm
window:
  sample_count: true
  sample_interval_seconds: 1.0
condition:
  metric: peak_to_peak
  operator: greater_than
  threshold: 15.0
evidence:
  class: behavior_match
  basis: modeled
  basis_statement: Synthetic test basis.
""".strip() + "\n",
        encoding="utf-8",
    )

    with pytest.raises(KBError, match="window.sample_count"):
        KnowledgeBase.load(tmp_path)


def test_sourced_behavior_rule_requires_references():
    from engine.kb import ProcessBehaviorRule

    record = {
        "id": "BEH-SOURCED-WITHOUT-REF",
        "name": "Sourced rule without a source",
        "description": "Negative loader test.",
        "signal": "rotational_speed",
        "unit": "rpm",
        "window": {"sample_count": 6, "sample_interval_seconds": 1.0},
        "condition": {
            "metric": "peak_to_peak", "operator": "greater_than", "threshold": 15.0
        },
        "evidence": {
            "class": "behavior_match", "basis": "sourced",
            "basis_statement": "A primary source is required.",
        },
        "severity": "medium",
    }
    with pytest.raises(KBError, match="sourced behavior rules require"):
        ProcessBehaviorRule.from_dict(record, "test.yaml")



def test_process_behavior_rejects_oversized_sample_sequences(knowledge):
    from engine.process_behavior import _MAX_PROCESS_SAMPLES

    rule = knowledge.process_behavior_rules[RULE_ID]
    with pytest.raises(ValueError, match="no more than"):
        evaluate_process_behavior(rule, [1500] * (_MAX_PROCESS_SAMPLES + 1))


def test_process_behavior_rejects_overflowing_peak_to_peak(knowledge):
    rule = knowledge.process_behavior_rules[RULE_ID]
    with pytest.raises(ValueError, match="peak-to-peak result must be finite"):
        evaluate_process_behavior(rule, [-1.7e308, 1.7e308, 0, 0, 0, 0])


def test_behavior_rule_rejects_unrepresentable_numeric_limits():
    from engine.kb import ProcessBehaviorRule

    record = {
        "id": "BEH-OVERFLOW-THRESHOLD",
        "name": "Unrepresentable threshold",
        "description": "Negative loader test.",
        "signal": "rotational_speed",
        "unit": "rpm",
        "window": {"sample_count": 6, "sample_interval_seconds": 1.0},
        "condition": {
            "metric": "peak_to_peak",
            "operator": "greater_than",
            "threshold": 10**1000,
        },
        "evidence": {
            "class": "behavior_match",
            "basis": "modeled",
            "basis_statement": "Synthetic test basis.",
        },
        "severity": "medium",
    }
    with pytest.raises(KBError, match="condition.threshold must be a finite positive number"):
        ProcessBehaviorRule.from_dict(record, "test.yaml")


# --- #84 evidence gates ------------------------------------------------


def _gated_rule_dict(**gate_overrides):
    """Build a minimal rule dict that declares the given evidence gates."""
    record = {
        "id": "BEH-GATED-TEST",
        "name": "Gated test rule",
        "description": "Test rule for evidence-gate behavior.",
        "signal": "rotational_speed",
        "unit": "rpm",
        "window": {"sample_count": 3, "sample_interval_seconds": 1.0},
        "condition": {
            "metric": "peak_to_peak",
            "operator": "greater_than",
            "threshold": 5.0,
        },
        "evidence": {
            "class": "behavior_match",
            "basis": "modeled",
            "basis_statement": "Test rule for #84 evidence gates.",
        },
        "severity": "medium",
    }
    if gate_overrides:
        record["evidence_gates"] = gate_overrides
    return record


def test_rule_with_no_evidence_gates_loads_and_evaluates_normally():
    """A rule that declares no evidence_gates block keeps the historical contract."""
    from engine.kb import ProcessBehaviorRule

    rule = ProcessBehaviorRule.from_dict(_gated_rule_dict(), "test.yaml")
    assert rule.requires_machine_identity is False
    assert rule.requires_measurement_context is False
    assert rule.requires_comparable_conditions is False
    assert rule.requires_baseline_provenance is False
    # The two-argument call (no keyword evidence) still works.
    result = evaluate_process_behavior(rule, [10.0, 20.0, 30.0])
    assert result["status"] in ("behavior_match", "not_matched")


def test_rule_with_machine_identity_gate_fails_closed_without_evidence():
    """#84: a required gate that receives no evidence returns evidence_gate_failed."""
    from engine.kb import ProcessBehaviorRule

    record = _gated_rule_dict(machine_identity=True)
    rule = ProcessBehaviorRule.from_dict(record, "test.yaml")
    assert rule.requires_machine_identity is True
    result = evaluate_process_behavior(rule, [10.0, 20.0, 30.0])
    assert result["status"] == "evidence_gate_failed"
    assert result["evidence_class"] == "unknown"
    assert result["severity"] is None
    assert "machine_identity" in result["missing_evidence"]
    assert "peak_to_peak" not in result or result["peak_to_peak"] is None


def test_rule_with_machine_identity_gate_passes_when_evidence_supplied():
    """#84: supplying the required evidence keyword lets evaluation proceed."""
    from engine.kb import ProcessBehaviorRule

    record = _gated_rule_dict(machine_identity=True)
    rule = ProcessBehaviorRule.from_dict(record, "test.yaml")
    result = evaluate_process_behavior(
        rule, [10.0, 20.0, 30.0], machine_identity="PLC-01/COMPRESSION-STAGE-2"
    )
    assert result["status"] != "evidence_gate_failed"
    assert "missing_evidence" not in result


def test_rule_with_multiple_gates_lists_all_missing_evidence():
    """When several gates are required and none supplied, all missing gates are named."""
    from engine.kb import ProcessBehaviorRule

    record = _gated_rule_dict(
        machine_identity=True,
        measurement_context=True,
        comparable_conditions=True,
        baseline_provenance=True,
    )
    rule = ProcessBehaviorRule.from_dict(record, "test.yaml")
    result = evaluate_process_behavior(rule, [10.0, 20.0, 30.0])
    assert result["status"] == "evidence_gate_failed"
    assert set(result["missing_evidence"]) == {
        "machine_identity",
        "measurement_context",
        "comparable_conditions",
        "baseline_provenance",
    }


def test_evidence_gates_reject_unknown_keys():
    """The schema rejects evidence_gates keys outside the closed vocabulary."""
    from engine.kb import ProcessBehaviorRule

    record = _gated_rule_dict(unknown_gate=True)
    with pytest.raises(KBError, match="evidence_gates has unknown keys"):
        ProcessBehaviorRule.from_dict(record, "test.yaml")
