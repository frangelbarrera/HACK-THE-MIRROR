"""End-to-end tests for report artifacts bound to the audit chain."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from engine.assessment_manifest import fingerprint_inputs
from engine.execution import audit as audit_module
from engine.execution.audit import AuditLog, verify_audit_log
from engine.kb import KnowledgeBase
from engine.orchestrator.agent import Orchestrator
from scripts.verify_assessment_manifest import main as verify_assessment
from twin.adapters.yaml_loader import load_twin

ROOT = Path(__file__).resolve().parents[1]
WATER = ROOT / "twin" / "labs" / "water_treatment_lab.yaml"


def _cli(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  controlled subprocess.run([sys.executable, ...]) invoking the project's own CLI/pip/pytest in tests; no shell, argv is fixed
        [sys.executable, "-m", "ui.cli", *map(str, args)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _audit_records(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_cli_report_is_manifested_and_attested_by_final_audit_event(tmp_path, capsys):
    report_dir = tmp_path / "assessment"
    result = _cli("assess", WATER, "--report-dir", report_dir)
    assert result.returncode == 0, result.stdout + result.stderr

    report_path = report_dir / "report.json"
    markdown_path = report_dir / "report.md"
    audit_path = report_dir / "audit-log.jsonl"
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    records = _audit_records(audit_path)

    assert report["assessment_manifest"]["inputs"][0]["role"] == "simulation_twin"
    assert report["assessment_report_integrity"]["algorithm"] == "sha256"
    assert report["audit"]["report_attestation_event"] == "report_written"
    assert report["audit"]["chain_verified"] is True
    assert records[-1]["event"] == "report_written"
    attestation = records[-1]["payload"]
    assert attestation["anchor_hash"] == records[-1]["prev_hash"]
    assert attestation["anchor_hash"] == report["audit"]["head_hash"]
    assert attestation["report_sha256"] == hashlib.sha256(report_bytes).hexdigest()
    assert attestation["report_size_bytes"] == len(report_bytes)
    markdown_bytes = markdown_path.read_bytes()
    assert attestation["markdown_sha256"] == hashlib.sha256(markdown_bytes).hexdigest()
    assert attestation["markdown_size_bytes"] == len(markdown_bytes)

    assert verify_assessment([str(report_path), "--twin", str(WATER)]) == 0
    assert '"audit_attestation": "PASS"' in capsys.readouterr().out

    # The parsed JSON is unchanged by trailing whitespace, so canonical JSON
    # integrity alone still passes. The raw-byte audit attestation must fail.
    report_path.write_bytes(report_bytes + b" ")
    assert verify_assessment([str(report_path), "--twin", str(WATER)]) == 1
    assert "report artifact does not match its audit attestation" in capsys.readouterr().err

    report_path.write_bytes(report_bytes)
    markdown_path.write_bytes(markdown_bytes + b"\n")
    assert verify_assessment([str(report_path), "--twin", str(WATER)]) == 1
    assert "markdown artifact does not match its audit attestation" in capsys.readouterr().err


def test_report_size_bytes_matches_generated_report_json_length(tmp_path):
    """Independent producer check: the report_written attestation's
    report_size_bytes must equal the exact byte length of the report.json
    actually written by the Orchestrator (and likewise for markdown). The
    CLI freshness guard excludes this key from snapshot comparisons, so this
    dedicated test is what keeps the size reporting honest."""
    report_dir = tmp_path / "assessment"
    result = _cli("assess", WATER, "--report-dir", report_dir)
    assert result.returncode == 0, result.stdout + result.stderr

    report_bytes = (report_dir / "report.json").read_bytes()
    markdown_bytes = (report_dir / "report.md").read_bytes()
    records = _audit_records(report_dir / "audit-log.jsonl")
    attestation = records[-1]["payload"]
    assert records[-1]["event"] == "report_written"
    assert attestation["report_file"] == "report.json"
    assert attestation["report_size_bytes"] == len(report_bytes)
    assert attestation["report_size_bytes"] > 0
    assert attestation["markdown_size_bytes"] == len(markdown_bytes)
    assert attestation["report_sha256"] == hashlib.sha256(report_bytes).hexdigest()


def test_packaged_sample_report_size_bytes_are_internally_consistent():
    """The committed sample must satisfy the same size contract independently
    of the CLI snapshot guard: the sample's audit attestation records
    report_size_bytes / markdown_size_bytes equal to the real byte lengths of
    the committed artifacts."""
    sample = ROOT / "examples" / "sample-report"
    report_bytes = (sample / "report.json").read_bytes()
    markdown_bytes = (sample / "report.md").read_bytes()
    records = _audit_records(sample / "audit-log.jsonl")
    attestation = records[-1]["payload"]
    assert records[-1]["event"] == "report_written"
    assert attestation["report_size_bytes"] == len(report_bytes)
    assert attestation["markdown_size_bytes"] == len(markdown_bytes)


def test_aborted_assessment_still_attempts_report_through_audited_gate(tmp_path, monkeypatch):
    report_dir = tmp_path / "aborted"
    twin = load_twin(WATER)
    fingerprints = fingerprint_inputs([("simulation_twin", WATER)])
    orchestrator = Orchestrator(
        twin=twin,
        kb=KnowledgeBase.load(ROOT / "knowledge"),
        report_dir=report_dir,
        twin_source=WATER,
        initial_input_fingerprints=fingerprints,
    )
    original_dispatch = orchestrator._dispatch

    def abort_inventory(step, context):
        if step.phase == "inventory":
            raise RuntimeError("intentional test abort")
        return original_dispatch(step, context)

    monkeypatch.setattr(orchestrator, "_dispatch", abort_inventory)
    result = orchestrator.run()

    assert result.exit_code == 3
    assert result.report_md == report_dir / "report.md"
    report_path = report_dir / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["aborted"] is True
    assert "execution error: RuntimeError" in report["aborted_reason"]

    records = _audit_records(report_dir / "audit-log.jsonl")
    assert any(
        record["event"] == "abort"
        and record["payload"].get("kind") == "execution_error"
        for record in records
    )
    report_actions = [
        record for record in records
        if record["event"] == "action"
        and record["payload"].get("type") == "write_report"
    ]
    assert len(report_actions) == 1
    assert records[-1]["event"] == "report_written"
    assert result.context.audit_verified is True


def test_audit_log_rejects_symlinked_append_target(tmp_path):
    target = tmp_path / "outside.jsonl"
    target.write_bytes(b"")
    audit_path = tmp_path / "audit-log.jsonl"
    try:
        audit_path.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    with pytest.raises(ValueError, match="symbolic link"):
        AuditLog(audit_path)
    assert target.read_bytes() == b""


def test_audit_log_rejects_hard_linked_append_target(tmp_path):
    audit_path = tmp_path / "audit-log.jsonl"
    alias = tmp_path / "alias.jsonl"
    audit_path.write_bytes(b"")
    try:
        os.link(audit_path, alias)
    except (OSError, NotImplementedError):
        pytest.skip("hard-link creation not permitted on this platform")

    with pytest.raises(ValueError, match="hard-link aliases"):
        AuditLog(audit_path)
    assert audit_path.stat().st_nlink == 2
    assert alias.read_bytes() == b""


def test_audit_log_rechecks_hard_links_before_append(tmp_path):
    audit_path = tmp_path / "audit-log.jsonl"
    alias = tmp_path / "alias.jsonl"
    try:
        with AuditLog(audit_path) as audit:
            os.link(audit_path, alias)
            with pytest.raises(ValueError, match="hard-link aliases"):
                audit.append("test_event", {"value": "must not be written"})
    except (OSError, NotImplementedError):
        pytest.skip("hard-link creation not permitted on this platform")
    assert audit_path.read_bytes() == b""
    assert alias.read_bytes() == b""


def test_audit_log_rejects_regular_file_replacement_before_append(tmp_path):
    audit_path = tmp_path / "audit-log.jsonl"
    replacement = tmp_path / "replacement.jsonl"
    replacement.write_bytes(b"")
    try:
        with AuditLog(audit_path) as audit:
            os.replace(replacement, audit_path)
            with pytest.raises(ValueError, match="path changed"):
                audit.append("test_event", {"value": "must not be redirected"})
    except PermissionError:
        pytest.skip("open-file replacement is not permitted on this platform")


def test_audit_log_enforces_a_single_active_writer(tmp_path):
    audit_path = tmp_path / "audit-log.jsonl"
    with AuditLog(audit_path) as first:
        with pytest.raises(ValueError, match="active writer"):
            AuditLog(audit_path)
        first.append("first", {"value": 1})
    with AuditLog(audit_path) as second:
        second.append("second", {"value": 2})
    assert verify_audit_log(audit_path) == (True, "verified 2 records; chain intact")


def test_audit_log_rejects_oversized_existing_store(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit-log.jsonl"
    audit_path.write_bytes(b"x" * 65)
    monkeypatch.setattr(audit_module, "_MAX_AUDIT_LOG_BYTES", 64)
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        AuditLog(audit_path)
    assert verify_audit_log(audit_path)[0] is False


def test_audit_log_rejects_oversized_event_before_writing(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit-log.jsonl"
    monkeypatch.setattr(audit_module, "_MAX_AUDIT_RECORD_BYTES", 64)
    with AuditLog(audit_path) as audit:
        with pytest.raises(ValueError, match="exceeds 64 bytes"):
            audit.append("large_event", {"details": "x" * 512})
    assert audit_path.read_bytes() == b""
