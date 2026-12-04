"""Automated tests for the detection-benchmark harness (``benchmarks/``).

These tests verify that:

- the benchmark runner executes every synthetic fixture case and passes,
- the recorded expectations match the engine's observable public behaviour
  (``load_twin``, ``TwinScenarioAdapter``, ``load_detection_rules``,
  ``correlate_alerts``) without reimplementing the correlation algorithm,
- every negative fixture genuinely prevents undue attribution (textual
  similarity, ordinary traffic, unlinked IPs, malformed identifiers),
- the runner itself can fail (it is a real conformance gate, not a tautology),
- fixtures remain byte-identical after a run and the report is deterministic.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.detection import correlate_alerts, load_detection_rules
from twin.adapters.yaml_loader import load_twin

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"
FIXTURES_ROOT = BENCHMARKS_DIR / "fixtures"
EXPECTATIONS_PATH = FIXTURES_ROOT / "expectations.json"

_ALLOWED_STATUSES = {"confirmed", "partial", "not_observed", "inconclusive", "rejected"}


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "detection_benchmark_run", BENCHMARKS_DIR / "run.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def runner():
    return _load_runner()


@pytest.fixture(scope="module")
def benchmark_twin():
    return load_twin(FIXTURES_ROOT / "twin" / "benchmark_lab.yaml")


@pytest.fixture(scope="module")
def expectations():
    return json.loads(EXPECTATIONS_PATH.read_text(encoding="utf-8"))


def _case(expectations, case_id):
    return next(case for case in expectations["cases"] if case["id"] == case_id)


def _correlate_case(twin, case):
    """Correlate one fixture case through the public engine API only."""
    rules = load_detection_rules(FIXTURES_ROOT / case["rules"]) if case.get("rules") else None
    if case.get("telemetry"):
        adapter = TwinScenarioAdapter(
            twin,
            telemetry_jsonl=FIXTURES_ROOT / case["telemetry"],
            telemetry_format=case.get("telemetry_format", "normalized-jsonl"),
        )
        events, telemetry_loaded = adapter.events, True
    else:
        events, telemetry_loaded = [], False
    return correlate_alerts(twin, events, rules, telemetry_loaded=telemetry_loaded)


# --------------------------------------------------------------- registry ---


def test_expectations_registry_integrity(expectations):
    assert expectations["schema"] == "detection-benchmark.expectations/1"
    ids = [case["id"] for case in expectations["cases"]]
    assert len(ids) == len(set(ids))
    assert (FIXTURES_ROOT / expectations["twin"]).is_file()
    for case in expectations["cases"]:
        expected = case["expected"]
        assert expected["status"] in _ALLOWED_STATUSES
        for key in ("rules", "telemetry"):
            if case.get(key):
                assert (FIXTURES_ROOT / case[key]).is_file(), (
                    f"{case['id']}: missing fixture {case[key]}"
                )
        if expected["status"] == "rejected":
            assert expected.get("rejection_stage") in {"rule_load", "telemetry_load"}


def test_expectations_cover_required_statuses_and_rejections(expectations):
    statuses = {case["expected"]["status"] for case in expectations["cases"]}
    assert {"confirmed", "partial", "not_observed", "inconclusive", "rejected"} <= statuses
    rejection_stages = {
        case["expected"].get("rejection_stage")
        for case in expectations["cases"]
        if case["expected"]["status"] == "rejected"
    }
    assert {"rule_load", "telemetry_load"} <= rejection_stages


def test_benchmark_twin_is_simulation_only_with_distinct_ips(benchmark_twin):
    assert benchmark_twin.meta.simulation is True
    assert benchmark_twin.meta.id == "detection-benchmark-lab"
    ips = [asset.ip for asset in benchmark_twin.assets.values()]
    assert all(ips)
    assert len(set(ips)) == len(ips)


# ------------------------------------------------------------- runner end ---


def test_runner_passes_all_fixture_cases(runner, tmp_path):
    output = tmp_path / "report.json"
    assert runner.main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["totals"]["cases"] == len(report["cases"])
    assert report["totals"]["failed"] == 0
    assert report["totals"]["passed"] == report["totals"]["cases"]
    assert all(case["pass"] for case in report["cases"])


def test_runner_report_is_deterministic(runner, tmp_path):
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    assert runner.main(["--output", str(first)]) == 0
    assert runner.main(["--output", str(second)]) == 0
    assert first.read_bytes() == second.read_bytes()


def test_report_includes_required_metrics(runner, tmp_path):
    output = tmp_path / "report.json"
    assert runner.main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert {"cases", "passed", "failed"} <= set(report["totals"])
    assert report["fixture_sha256"]
    for case in report["cases"]:
        assert {
            "case_id",
            "expected_status",
            "observed_status",
            "pass",
            "rules_evaluated",
            "rule_results",
            "alerts",
            "attribution_attempted",
        } <= set(case)
        assert set(case["alerts"]) == {
            "observed",
            "matched",
            "linked_to_assets",
            "matched_unlinked",
            "unmatched",
        }
        for rule in case["rule_results"]:
            assert {"rule_id", "technique_id", "status", "matched_alerts", "asset_ids"} <= set(rule)


def test_runner_detects_a_sabotaged_expectation(runner, tmp_path):
    data = json.loads(EXPECTATIONS_PATH.read_text(encoding="utf-8"))
    data["twin"] = str(FIXTURES_ROOT / data["twin"])
    for case in data["cases"]:
        for key in ("rules", "telemetry"):
            if case.get(key):
                case[key] = str(FIXTURES_ROOT / case[key])
    target = next(
        case for case in data["cases"] if case["id"] == "case03-text-similarity-is-not-a-match"
    )
    target["expected"]["status"] = "confirmed"
    sabotaged = tmp_path / "sabotaged-expectations.json"
    sabotaged.write_text(json.dumps(data), encoding="utf-8")
    output = tmp_path / "report.json"
    assert runner.main(["--expectations", str(sabotaged), "--output", str(output)]) == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    failing = next(case for case in report["cases"] if case["case_id"] == target["id"])
    assert failing["pass"] is False
    assert any(mismatch.startswith("status:") for mismatch in failing["mismatches"])


def test_runner_fails_fast_on_invalid_expectations(runner, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "nonsense", "cases": []}), encoding="utf-8")
    assert runner.main(["--expectations", str(bad)]) == 2


def test_fixtures_unchanged_by_runner(runner, tmp_path):
    def snapshot():
        return {
            str(path.relative_to(FIXTURES_ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(FIXTURES_ROOT.rglob("*"))
            if path.is_file()
        }

    before = snapshot()
    output = tmp_path / "report.json"
    assert runner.main(["--output", str(output)]) == 0
    assert snapshot() == before


def test_runner_records_rejections_without_attribution(runner, tmp_path):
    output = tmp_path / "report.json"
    assert runner.main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    rejected = [case for case in report["cases"] if case["observed_status"] == "rejected"]
    assert len(rejected) == 4
    assert all(case["pass"] for case in rejected)
    assert all(case["attribution_attempted"] is False for case in rejected)
    assert all(not case["rule_results"] for case in rejected)


# ------------------------------------------------------------ case 1 to 5 ---


def test_case01_exact_signature_and_linked_asset_confirmed(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case01-exact-signature-and-linked-asset")
    )
    assert correlation["status"] == "confirmed"
    rule = correlation["rules"][0]
    assert rule["status"] == "confirmed"
    assert rule["matched_alerts"] == 1
    assert rule["asset_ids"] == ["PLC-01", "WS-ENG-01"]
    assert correlation["unmatched_alerts"] == []


def test_case02_exact_match_without_twin_ip_is_partial(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case02-exact-match-without-twin-ip")
    )
    assert correlation["status"] == "partial"
    rule = correlation["rules"][0]
    assert rule["status"] == "partial"
    assert rule["matched_alerts"] == 1
    assert rule["asset_ids"] == []


def test_case03_text_similarity_never_matches(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case03-text-similarity-is-not-a-match")
    )
    assert correlation["status"] == "not_observed"
    rule = correlation["rules"][0]
    assert rule["status"] == "not_observed"
    assert rule["matched_alerts"] == 0
    assert rule["asset_ids"] == []
    # The look-alike alert stays unattributed even though both of its
    # endpoints are declared twin IPs: similarity is never a match.
    assert len(correlation["unmatched_alerts"]) == 1
    assert correlation["unmatched_alerts"][0]["signature"].startswith(
        "ET ICS Modbus single write to coil/in-register"
    )


def test_case04_ordinary_traffic_is_not_detection(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case04-ordinary-traffic-is-not-detection")
    )
    assert correlation["status"] == "not_observed"
    assert correlation["alerts_observed"] == 0
    assert all(rule["matched_alerts"] == 0 for rule in correlation["rules"])
    assert correlation["unmatched_alerts"] == []


def test_case05_unrelated_alert_is_not_attributed(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case05-telemetry-without-matching-alert")
    )
    assert correlation["status"] == "not_observed"
    assert correlation["alerts_observed"] == 1
    assert all(rule["matched_alerts"] == 0 for rule in correlation["rules"])
    assert len(correlation["unmatched_alerts"]) == 1


# ----------------------------------------------------------------- case 6 ---


def test_case06a_missing_telemetry_is_inconclusive(benchmark_twin, expectations):
    case = _case(expectations, "case06a-no-telemetry-is-inconclusive")
    rules = load_detection_rules(FIXTURES_ROOT / case["rules"])
    correlation = correlate_alerts(benchmark_twin, [], rules, telemetry_loaded=False)
    assert correlation["status"] == "inconclusive"
    assert correlation["rules_evaluated"] == 1
    assert correlation["rules"][0]["status"] == "inconclusive"


def test_case06b_missing_rules_are_inconclusive(benchmark_twin, expectations):
    case = _case(expectations, "case06b-no-rules-are-inconclusive")
    adapter = TwinScenarioAdapter(
        benchmark_twin, telemetry_jsonl=FIXTURES_ROOT / case["telemetry"]
    )
    correlation = correlate_alerts(
        benchmark_twin, adapter.events, None, telemetry_loaded=True
    )
    assert correlation["status"] == "inconclusive"
    assert correlation["rules_evaluated"] == 0
    assert correlation["rules"] == []


# ----------------------------------------------------------------- case 7 ---


def test_case07_multi_rule_partial_coverage(benchmark_twin, expectations):
    correlation = _correlate_case(
        benchmark_twin, _case(expectations, "case07-multi-rule-partial-coverage")
    )
    assert correlation["status"] == "partial"
    by_id = {rule["rule_id"]: rule for rule in correlation["rules"]}
    assert by_id["ics-program-download"]["status"] == "confirmed"
    assert by_id["ics-program-download"]["asset_ids"] == ["PLC-01", "WS-ENG-01"]
    assert by_id["ics-operating-mode-change"]["status"] == "not_observed"
    assert by_id["ics-alarm-suppression-sid"]["status"] == "partial"
    assert by_id["ics-alarm-suppression-sid"]["asset_ids"] == []


# ----------------------------------------------------------------- case 8 ---


@pytest.mark.parametrize(
    ("case_id", "fixture_rel"),
    [
        ("case08a-malformed-technique-id-rejected", "malformed/rules-bad-technique-id.json"),
        ("case08b-malformed-rule-id-rejected", "malformed/rules-bad-rule-id.json"),
        ("case08c-duplicate-rule-ids-rejected", "malformed/rules-duplicate-ids.json"),
    ],
)
def test_case08_malformed_rules_are_rejected(
    benchmark_twin, expectations, case_id, fixture_rel
):
    case = _case(expectations, case_id)
    assert case["expected"]["status"] == "rejected"
    with pytest.raises(ValueError):
        load_detection_rules(FIXTURES_ROOT / fixture_rel)


def test_case08_malformed_telemetry_is_rejected(benchmark_twin, expectations):
    case = _case(expectations, "case08d-malformed-telemetry-signature-id-rejected")
    assert case["expected"]["status"] == "rejected"
    with pytest.raises(ValueError):
        TwinScenarioAdapter(
            benchmark_twin,
            telemetry_jsonl=FIXTURES_ROOT / case["telemetry"],
            telemetry_format=case.get("telemetry_format", "normalized-jsonl"),
        )
