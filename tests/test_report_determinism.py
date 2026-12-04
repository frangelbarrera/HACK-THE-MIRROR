"""Regression tests for hash-seed-independent assessment output."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

_ASSESSMENT_SCRIPT = r"""
import hashlib
import json
import sys
from datetime import datetime, timezone

fixed_time = datetime(2026, 11, 7, 23, 0, 0, tzinfo=timezone.utc)


class FrozenDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return fixed_time.replace(tzinfo=None)
        return fixed_time.astimezone(tz)


import engine.execution.audit as audit_module
import engine.orchestrator.agent as orchestrator_module

audit_module.datetime = FrozenDatetime
orchestrator_module.datetime = FrozenDatetime

from engine.kb import KnowledgeBase
from engine.orchestrator.agent import Orchestrator
from twin.adapters.yaml_loader import load_twin

report_dir = sys.argv[1]
twin = load_twin("twin/labs/water_treatment_lab.yaml")
knowledge = KnowledgeBase.load("knowledge")
result = Orchestrator(twin=twin, kb=knowledge, report_dir=report_dir).run()
report = json.loads(result.report_json.read_text(encoding="utf-8"))

volatile_fields = {"started_at", "finished_at", "generated_at", "created_at", "timestamp"}


def normalize(value):
    if isinstance(value, dict):
        return {
            key: normalize(item)
            for key, item in value.items()
            if key not in volatile_fields
        }
    if isinstance(value, list):
        return [normalize(item) for item in value]
    return value


normalized = json.dumps(
    normalize(report), ensure_ascii=False, sort_keys=True, separators=(",", ":")
).encode("utf-8")
print(json.dumps({
    "report_sha256": hashlib.sha256(normalized).hexdigest(),
    "audit_head_hash": result.context.audit_head_hash,
}, sort_keys=True))
"""


def test_assessment_and_audit_chain_are_hash_seed_independent(tmp_path):
    """Same twin and clock must produce identical report and audit ordering."""
    report_dir = tmp_path / "report"
    results = []

    for seed in ("1", "2", "3", "4", "5"):
        shutil.rmtree(report_dir, ignore_errors=True)
        environment = os.environ.copy()
        environment["PYTHONHASHSEED"] = seed
        completed = subprocess.run(  # noqa: S603  controlled subprocess.run([sys.executable, ...]) invoking the project's own CLI/pip/pytest in tests; no shell, argv is fixed
            [sys.executable, "-c", _ASSESSMENT_SCRIPT, str(report_dir)],
            cwd=REPO_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )
        results.append(json.loads(completed.stdout))

    report_hashes = {item["report_sha256"] for item in results}
    audit_heads = {item["audit_head_hash"] for item in results}
    assert len(report_hashes) == 1, results
    assert len(audit_heads) == 1, results
