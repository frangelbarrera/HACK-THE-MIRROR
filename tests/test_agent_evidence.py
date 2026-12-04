# ruff: noqa: E701, E702, E731
import json
import os

import pytest

from engine.agent import evidence
from engine.agent.evidence import EvidenceStore, verify_evidence_store


def test_close_fsyncs_the_store_to_stable_storage(tmp_path, monkeypatch):
    """#171: the evidence store claims durability, so close() must fsync
    before the handle drops (mirrors the audit chain)."""
    calls = []
    monkeypatch.setattr(
        os, "fsync", lambda fileno: calls.append(fileno))
    store = EvidenceStore(tmp_path / "evidence.jsonl")
    store.append(record())
    fileno = store._fh.fileno()
    store.close()
    assert calls == [fileno]
    assert store._fh.closed


def test_close_fsync_failure_raises_but_still_closes(tmp_path, monkeypatch):
    def boom(_fileno):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(os, "fsync", boom)
    store = EvidenceStore(tmp_path / "evidence.jsonl")
    store.append(record())
    with pytest.raises(OSError, match="simulated fsync failure"):
        store.close()
    assert store._fh.closed


def record(node="inventory"):
    return {"run_id": "r1", "scenario_id": "demo", "node_id": node, "action": "observe",
            "status": "ok", "facts": {"protocol": "modbus-tcp"}, "evidence": [{"source": "test"}],
            "summary": "observed"}


def test_store_append_reopen_and_verify(tmp_path):
    path = tmp_path / "evidence.jsonl"
    with EvidenceStore(path) as store:
        store.append(record())
    with EvidenceStore(path) as store:
        store.append(record("check"))
    assert verify_evidence_store(path) == (True, "verified 2 evidence records; chain intact")


def test_store_detects_tampering_and_extra_keys(tmp_path):
    path = tmp_path / "evidence.jsonl"
    with EvidenceStore(path) as store:
        store.append(record())
    item = json.loads(path.read_text().splitlines()[0])
    item["payload"]["facts"]["protocol"] = "changed"
    path.write_text(json.dumps(item) + "\n")
    assert not verify_evidence_store(path)[0]
    with pytest.raises(ValueError):
        EvidenceStore(path)


def test_store_rejects_symlink_targets_for_read_and_append(tmp_path):
    outside = tmp_path / "outside.jsonl"
    outside.write_text("", encoding="utf-8")
    link = tmp_path / "evidence.jsonl"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    assert verify_evidence_store(link)[0] is False
    with pytest.raises(ValueError, match="symbolic link"):
        EvidenceStore(link)
    assert outside.read_text(encoding="utf-8") == ""


def test_store_rechecks_target_identity_before_append(tmp_path):
    path = tmp_path / "evidence.jsonl"
    outside = tmp_path / "outside.jsonl"
    outside.write_text("", encoding="utf-8")
    try:
        with EvidenceStore(path) as store:
            os.unlink(path)
            os.symlink(outside, path)
            with pytest.raises(ValueError, match="symbolic link"):
                store.append(record())
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    assert outside.read_text(encoding="utf-8") == ""


def test_store_rejects_hard_linked_append_target(tmp_path):
    path = tmp_path / "evidence.jsonl"
    alias = tmp_path / "alias.jsonl"
    path.write_bytes(b"")
    try:
        os.link(path, alias)
    except (OSError, NotImplementedError):
        pytest.skip("hard-link creation not permitted on this platform")

    with pytest.raises(ValueError, match="hard-link aliases"):
        EvidenceStore(path)
    assert path.stat().st_nlink == 2
    assert alias.read_bytes() == b""


def test_store_rechecks_hard_links_before_append(tmp_path):
    path = tmp_path / "evidence.jsonl"
    alias = tmp_path / "alias.jsonl"
    try:
        with EvidenceStore(path) as store:
            os.link(path, alias)
            with pytest.raises(ValueError, match="hard-link aliases"):
                store.append(record())
    except (OSError, NotImplementedError):
        pytest.skip("hard-link creation not permitted on this platform")
    assert path.read_bytes() == b""
    assert alias.read_bytes() == b""


def test_store_rejects_regular_file_replacement_before_append(tmp_path):
    path = tmp_path / "evidence.jsonl"
    replacement = tmp_path / "replacement.jsonl"
    replacement.write_text("", encoding="utf-8")
    try:
        with EvidenceStore(path) as store:
            os.replace(replacement, path)
            with pytest.raises(ValueError, match="path changed"):
                store.append(record())
    except PermissionError:
        pytest.skip("open-file replacement is not permitted on this platform")


def test_store_enforces_a_single_active_writer(tmp_path):
    path = tmp_path / "evidence.jsonl"
    with EvidenceStore(path) as first:
        with pytest.raises(ValueError, match="active writer"):
            EvidenceStore(path)
        first.append(record())
    with EvidenceStore(path) as second:
        second.append(record("second"))
    assert verify_evidence_store(path) == (
        True, "verified 2 evidence records; chain intact"
    )


def test_store_rejects_oversized_file(tmp_path, monkeypatch):
    path = tmp_path / "evidence.jsonl"
    path.write_bytes(b"x" * 65)
    monkeypatch.setattr(evidence, "_MAX_STORE_BYTES", 64)
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        EvidenceStore(path)
    assert verify_evidence_store(path)[0] is False


def test_store_rejects_excessive_record_count(tmp_path, monkeypatch):
    path = tmp_path / "evidence.jsonl"
    with EvidenceStore(path) as store:
        store.append(record("first"))
        store.append(record("second"))
        store.append(record("third"))
    monkeypatch.setattr(evidence, "_MAX_RECORDS", 2)
    with pytest.raises(ValueError, match="exceeds 2 records"):
        EvidenceStore(path)
    assert verify_evidence_store(path)[0] is False


def test_store_rejects_oversized_record_on_append(tmp_path, monkeypatch):
    path = tmp_path / "evidence.jsonl"
    monkeypatch.setattr(evidence, "_MAX_RECORD_BYTES", 64)
    with EvidenceStore(path) as store:
        with pytest.raises(ValueError, match="exceeds 64 bytes"):
            store.append(record())
    assert path.read_bytes() == b""
