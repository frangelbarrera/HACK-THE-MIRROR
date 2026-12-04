"""Run a deterministic read-only baseline assessment against an isolated twin."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.detection import correlate_alerts, load_detection_rules, render_detection_markdown
from engine.agent.planner import plan_read_only_assessment
from engine.agent.runtime import ScenarioRunner
from engine.assessment_manifest import (
    AssessmentManifestError,
    add_report_integrity,
    build_assessment_manifest,
    fingerprint_inputs,
)
from engine.execution.safety import SafetyGate
from twin.adapters.yaml_loader import load_twin


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--twin", required=True, type=Path,
                        help="YAML digital-twin manifest (must declare simulation: true)")
    parser.add_argument("--telemetry-jsonl", type=Path, default=None,
                        help="Optional offline JSONL telemetry file")
    parser.add_argument("--protocol", default="modbus-tcp",
                        help="Protocol label used when attributing optional telemetry")
    parser.add_argument("--telemetry-format", choices=("normalized-jsonl", "suricata-eve", "zeek-json"),
                        default="normalized-jsonl", help="Offline telemetry format")
    parser.add_argument("--detection-rules", type=Path, default=None,
                        help="Optional JSON file with exact alert-to-ATT&CK correlation rules")
    parser.add_argument("--markdown-output", type=Path, default=None,
                        help="Optional Markdown file for the detection-correlation section")
    parser.add_argument("--output", type=Path, default=None,
                        help="Optional JSON evidence report path; stdout is used otherwise")
    parser.add_argument("--manifest-output", type=Path, default=None,
                        help="Optional standalone JSON reproducibility manifest path")
    args = parser.parse_args(argv)

    input_paths = (
        ("simulation_twin", args.twin),
        ("offline_telemetry", args.telemetry_jsonl),
        ("detection_rules", args.detection_rules),
    )
    output_paths = [
        path for path in (args.output, args.markdown_output, args.manifest_output)
        if path is not None
    ]
    resolved_inputs = {path.resolve() for _role, path in input_paths if path is not None}
    resolved_outputs = [path.resolve() for path in output_paths]
    if any(path in resolved_inputs for path in resolved_outputs):
        raise AssessmentManifestError("report outputs must not overwrite assessment input files")
    if len(set(resolved_outputs)) != len(resolved_outputs):
        raise AssessmentManifestError("report output paths must be distinct")

    input_fingerprints_before = fingerprint_inputs(input_paths)
    twin = load_twin(args.twin)
    scenario = plan_read_only_assessment(twin)
    adapter = TwinScenarioAdapter(
        twin, telemetry_jsonl=args.telemetry_jsonl, protocol=args.protocol,
        telemetry_format=args.telemetry_format
    )
    result = ScenarioRunner(
        adapter, safety_gate=SafetyGate(twin)
    ).run(scenario)

    rules = load_detection_rules(args.detection_rules) if args.detection_rules else None
    correlation = correlate_alerts(
        twin, adapter.events, rules, telemetry_loaded=args.telemetry_jsonl is not None
    )
    input_fingerprints_after = fingerprint_inputs(input_paths)
    if input_fingerprints_before != input_fingerprints_after:
        raise AssessmentManifestError(
            "one or more assessment inputs changed during execution; no manifest was emitted"
        )
    manifest = build_assessment_manifest(
        input_fingerprints_after,
        protocol=args.protocol,
        telemetry_format=args.telemetry_format,
        telemetry_supplied=args.telemetry_jsonl is not None,
    )
    report = result.to_dict()
    report["detection_correlation"] = correlation
    report["assessment_manifest"] = manifest
    report = add_report_integrity(report)
    payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    if args.markdown_output is not None:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(render_detection_markdown(correlation), encoding="utf-8")
    if args.manifest_output is not None:
        args.manifest_output.parent.mkdir(parents=True, exist_ok=True)
        args.manifest_output.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
    return 0 if result.terminal_reached and result.status in {"completed", "inconclusive"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
