"""Audit log integrity and append-safety tests."""
from __future__ import annotations

import json
import os

import pytest

from engine.execution.audit import AuditLog, verify_audit_log


def test_close_fsyncs_the_chain_to_stable_storage(tmp_path, monkeypatch):
    """#171: the chain claims durability, so close() must fsync before the
    handle drops."""
    calls = []
    monkeypatch.setattr(
        os, "fsync", lambda fileno: calls.append(fileno))
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("start", {"run": "one"})
    fileno = log._fh.fileno()
    log.close()
    assert calls == [fileno]
    assert log._fh.closed


def test_close_fsync_failure_raises_but_still_closes(tmp_path, monkeypatch):
    """A durability failure on close must not be swallowed: it raises so the
    run's close handling can disclose it, and the handle still gets closed."""
    def boom(_fileno):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(os, "fsync", boom)
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("start", {"run": "one"})
    with pytest.raises(OSError, match="simulated fsync failure"):
        log.close()
    assert log._fh.closed


def test_append_and_reopen_preserves_valid_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as log:
        log.append("start", {"run": "one"})
    with AuditLog(path) as log:
        log.append("finish", {"ok": True})
    assert verify_audit_log(path) == (True, "verified 2 records; chain intact")


def test_modified_record_is_detected_and_append_is_refused(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as log:
        log.append("start", {"value": 1})
    record = json.loads(path.read_text().splitlines()[0])
    record["payload"]["value"] = 2
    path.write_text(json.dumps(record) + "\n")
    ok, message = verify_audit_log(path)
    assert not ok
    assert "hash mismatch" in message
    with pytest.raises(ValueError, match="hash mismatch"):
        AuditLog(path)


def test_invalid_json_is_detected_and_append_is_refused(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text('{"broken":\n')
    ok, message = verify_audit_log(path)
    assert not ok
    assert "invalid JSON" in message
    with pytest.raises(ValueError, match="invalid JSON"):
        AuditLog(path)


def test_sequence_gap_is_rejected_even_with_recomputed_hash(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as log:
        log.append("start", {"value": 1})
        log.append("finish", {"value": 2})
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[1]["seq"] = 7
    path.write_text("\n".join(json.dumps(item) for item in records) + "\n")
    ok, message = verify_audit_log(path)
    assert not ok
    assert "sequence mismatch" in message
