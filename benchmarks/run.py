#!/usr/bin/env python3
"""Deterministic offline benchmark for IDS-alert correlation conformance.

This harness runs a fixed catalogue of synthetic fixture cases through the
public engine API -- ``load_twin``, ``TwinScenarioAdapter``,
``load_detection_rules`` and ``correlate_alerts`` -- and compares the observed
behaviour against the expectations recorded in ``fixtures/expectations.json``.

Hard limits
-----------
- Fully offline: inputs are read only from ``benchmarks/fixtures/``. The
  harness opens no sockets and never interacts with networks, sensors or
  devices.
- The engine is exercised exactly as published: the correlation algorithm is
  never reimplemented, monkey-patched or relaxed to make a case pass.
- The reported metrics are conformance metrics on synthetic fixtures. They are
  NOT estimates of real-world precision, recall or coverage.

Exit codes: 0 when every executed case passes, 1 when at least one case fails,
2 on a harness error (invalid expectations or unreadable fixtures).

Usage::

    python benchmarks/run.py                 # report to stdout
    python benchmarks/run.py --output r.json # report to a file
    python benchmarks/run.py --fail-fast     # stop at the first failing case
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_REPORT_SCHEMA = "detection-benchmark.report/1"
_EXPECTATIONS_SCHEMA = "detection-benchmark.expectations/1"
_ALLOWED_STATUSES = frozenset(
    {"confirmed", "partial", "not_observed", "inconclusive", "rejected"}
)
_REJECTION_STAGES = frozenset({"rule_load", "telemetry_load"})

try:  # repository import path: installed package or pytest pythonpath=.
    from engine.agent.adapters import TwinScenarioAdapter
    from engine.agent.detection import correlate_alerts, load_detection_rules
    from twin.adapters.yaml_loader import load_twin
except ImportError:  # direct execution: python benchmarks/run.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from engine.agent.adapters import TwinScenarioAdapter
    from engine.agent.detection import correlate_alerts, load_detection_rules
    from twin.adapters.yaml_loader import load_twin


def load_expectations(path: str | Path) -> dict[str, Any]:
    """Load and validate the expectations registry (fail closed on drift)."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON ({exc.msg})") from exc
    if not isinstance(data, dict) or data.get("schema") != _EXPECTATIONS_SCHEMA:
        raise ValueError(f"{path}: unsupported expectations schema")
    twin = data.get("twin")
    if not isinstance(twin, str) or not twin:
        raise ValueError(f"{path}: twin must be a fixture path string")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"{path}: expectations must contain a non-empty cases list")
    fixtures_root = path.resolve().parent
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"]:
            raise ValueError(f"{path}: every case requires a non-empty string id")
        if case["id"] in seen:
            raise ValueError(f"{path}: duplicate case id '{case['id']}'")
        seen.add(case["id"])
        expected = case.get("expected")
        if not isinstance(expected, dict) or expected.get("status") not in _ALLOWED_STATUSES:
            raise ValueError(
                f"{path}: case {case['id']}: expected.status must be one of "
                f"{sorted(_ALLOWED_STATUSES)}"
            )
        stage = expected.get("rejection_stage")
        if expected["status"] == "rejected" and stage is not None and stage not in _REJECTION_STAGES:
            raise ValueError(f"{path}: case {case['id']}: unknown rejection_stage {stage!r}")
        if expected["status"] != "rejected":
            # Non-rejected expectations must be complete: pinning the number of
            # evaluated rules and the full per-rule map means a regression that
            # evaluates the wrong rules, or drops/adds rules, cannot pass.
            if not isinstance(expected.get("rules_evaluated"), int):
                raise ValueError(
                    f"{path}: case {case['id']}: non-rejected expectations must "
                    "pin rules_evaluated"
                )
            if not isinstance(expected.get("rule_status"), dict):
                raise ValueError(
                    f"{path}: case {case['id']}: non-rejected expectations must "
                    "pin the full rule_status map"
                )
        for key in ("rules", "telemetry", "twin"):
            value = case.get(key) if key != "twin" else twin
            if value is None:
                continue
            if not isinstance(value, str) or not value:
                raise ValueError(f"{path}: case {case['id']}: {key} must be a path string or null")
            if not (fixtures_root / value).is_file():
                raise ValueError(f"{path}: case {case['id']}: fixture not found: {value}")
        if not isinstance(case.get("telemetry_format", "normalized-jsonl"), str):
            raise ValueError(f"{path}: case {case['id']}: telemetry_format must be a string")
    return data


def _empty_alert_metrics() -> dict[str, int]:
    return {
        "observed": 0,
        "matched": 0,
        "linked_to_assets": 0,
        "matched_unlinked": 0,
        "unmatched": 0,
    }


def _alert_metrics(correlation: dict[str, Any]) -> dict[str, int]:
    """Aggregate linked/unlinked alert counts from a correlation result."""
    metrics = _empty_alert_metrics()
    metrics["observed"] = int(correlation.get("alerts_observed", 0))
    for rule in correlation.get("rules", []):
        for evidence in rule.get("evidence", []):
            metrics["matched"] += 1
            if evidence.get("asset_ids"):
                metrics["linked_to_assets"] += 1
            else:
                metrics["matched_unlinked"] += 1
    metrics["unmatched"] = len(correlation.get("unmatched_alerts", []))
    return metrics


def _compare(
    expected: dict[str, Any],
    observed_status: str,
    rule_results: list[dict[str, Any]],
    alerts: dict[str, int],
    rules_evaluated: int,
) -> list[str]:
    mismatches: list[str] = []
    if observed_status != expected.get("status"):
        mismatches.append(
            f"status: expected {expected.get('status')!r}, observed {observed_status!r}"
        )
    observed_rules = {rule["rule_id"]: rule["status"] for rule in rule_results}
    expected_rules = expected.get("rule_status") or {}
    for rule_id in observed_rules:
        if rule_id not in expected_rules:
            mismatches.append(
                f"rule_status[{rule_id}]: unexpected rule in correlation output "
                f"(not pinned by the expectation)"
            )
    for rule_id, wanted in expected_rules.items():
        got = observed_rules.get(rule_id)
        if got is None:
            mismatches.append(
                f"rule_status[{rule_id}]: rule missing from correlation output "
                f"(expected {wanted!r})"
            )
        elif got != wanted:
            mismatches.append(f"rule_status[{rule_id}]: expected {wanted!r}, observed {got!r}")
    for key, wanted in (expected.get("alerts") or {}).items():
        got = alerts.get(key)
        if got != wanted:
            mismatches.append(f"alerts[{key}]: expected {wanted!r}, observed {got!r}")
    if "rules_evaluated" in expected and expected["rules_evaluated"] != rules_evaluated:
        mismatches.append(
            f"rules_evaluated: expected {expected['rules_evaluated']!r}, observed {rules_evaluated!r}"
        )
    return mismatches


def _run_case(twin: Any, case: dict[str, Any], fixtures_root: Path) -> dict[str, Any]:
    """Execute one expectations case and compare it with its expectation."""
    expected = case["expected"]
    entry: dict[str, Any] = {
        "case_id": case["id"],
        "title": case.get("title", ""),
        "rules_file": case.get("rules"),
        "telemetry_file": case.get("telemetry"),
        "expected_status": expected.get("status"),
        "attribution_attempted": False,
        "rules_evaluated": 0,
        "rule_results": [],
        "alerts": _empty_alert_metrics(),
    }
    stage = "rule_load"
    try:
        rules = None
        if case.get("rules"):
            rules = load_detection_rules(fixtures_root / case["rules"])
        stage = "telemetry_load"
        events: list[tuple[int, dict[str, Any]]] = []
        telemetry_loaded = False
        if case.get("telemetry"):
            adapter = TwinScenarioAdapter(
                twin,
                telemetry_jsonl=fixtures_root / case["telemetry"],
                telemetry_format=case.get("telemetry_format", "normalized-jsonl"),
            )
            events = adapter.events
            telemetry_loaded = True
    except (ValueError, OSError) as exc:
        entry["observed_status"] = "rejected"
        entry["rejection_stage"] = stage
        entry["error"] = str(exc)
        mismatches = _compare(expected, "rejected", [], entry["alerts"], 0)
        if expected.get("status") == "rejected" and expected.get("rejection_stage") not in (None, stage):
            mismatches.append(
                f"rejection_stage: expected {expected.get('rejection_stage')!r}, observed {stage!r}"
            )
        entry["mismatches"] = mismatches
        entry["pass"] = not mismatches
        return entry

    correlation = correlate_alerts(twin, events, rules, telemetry_loaded=telemetry_loaded)
    entry["attribution_attempted"] = True
    observed_status = correlation.get("status", "unknown")
    rule_results = [
        {
            "rule_id": rule.get("rule_id"),
            "technique_id": rule.get("technique_id"),
            "status": rule.get("status"),
            "matched_alerts": rule.get("matched_alerts", 0),
            "asset_ids": list(rule.get("asset_ids", [])),
            "matched_lines": sorted(int(ev.get("line", 0)) for ev in rule.get("evidence", [])),
        }
        for rule in correlation.get("rules", [])
    ]
    alerts = _alert_metrics(correlation)
    rules_evaluated = int(correlation.get("rules_evaluated", 0))
    entry.update(
        observed_status=observed_status,
        rules_evaluated=rules_evaluated,
        rule_results=rule_results,
        alerts=alerts,
    )
    mismatches = _compare(expected, observed_status, rule_results, alerts, rules_evaluated)
    entry["mismatches"] = mismatches
    entry["pass"] = not mismatches
    return entry


def _fixture_hashes(fixtures_root: Path, expectations: dict[str, Any]) -> dict[str, str]:
    paths = {expectations["twin"]}
    for case in expectations["cases"]:
        for key in ("rules", "telemetry"):
            if case.get(key):
                paths.add(case[key])
    hashes: dict[str, str] = {}
    for relative in sorted(paths):
        digest = hashlib.sha256((fixtures_root / relative).read_bytes()).hexdigest()
        hashes[relative] = digest
    return hashes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline conformance benchmark for detection correlation.",
    )
    parser.add_argument(
        "--expectations",
        type=Path,
        default=None,
        help="Path to the expectations JSON (default: benchmarks/fixtures/expectations.json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the JSON report to this path instead of stdout",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop at the first failing case instead of running the whole catalogue",
    )
    args = parser.parse_args(argv)

    expectations_path = args.expectations or (
        Path(__file__).resolve().parent / "fixtures" / "expectations.json"
    )
    try:
        expectations = load_expectations(expectations_path)
    except (OSError, ValueError) as exc:
        print(f"benchmark expectations error: {exc}", file=sys.stderr)
        return 2
    fixtures_root = expectations_path.resolve().parent
    try:
        twin = load_twin(fixtures_root / expectations["twin"])
    except (OSError, ValueError) as exc:  # TwinValidationError subclasses ValueError
        print(f"benchmark twin error: {exc}", file=sys.stderr)
        return 2

    case_entries = []
    for case in expectations["cases"]:
        entry = _run_case(twin, case, fixtures_root)
        case_entries.append(entry)
        if args.fail_fast and not entry["pass"]:
            break

    passed = sum(1 for entry in case_entries if entry["pass"])
    failed = len(case_entries) - passed
    report = {
        "schema": _REPORT_SCHEMA,
        "benchmark": "detection-correlation-conformance",
        "expectations_file": expectations_path.name,
        "twin": {
            "id": twin.meta.id,
            "assets": len(twin.assets),
            "simulation": twin.meta.simulation,
        },
        "totals": {
            "cases": len(expectations["cases"]),
            "executed": len(case_entries),
            "passed": passed,
            "failed": failed,
        },
        "cases": case_entries,
        "fixture_sha256": _fixture_hashes(fixtures_root, expectations),
        "limitations": [
            "Conformance metrics on synthetic fixtures only; they are not estimates of "
            "real-world precision, recall or coverage.",
            "Fully offline execution against local fixtures; no network, sensor or device "
            "interaction of any kind.",
            "Attribution is limited to exact detection-rule matches whose alerts reference "
            "IPs declared in the digital twin; ports, textual similarity and ordinary "
            "traffic never produce attribution.",
        ],
    }
    payload = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
