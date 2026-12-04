from __future__ import annotations

import hashlib
import json
from pathlib import Path

from test_csaf_import import sample_csaf

from knowledge.csaf import import_csaf_document
from knowledge.csaf_store import inspect_csaf_store, store_csaf_revision
from scripts.inspect_csaf_store import main


def _revision_files(root: Path) -> list[Path]:
    return sorted(root.glob("*/*.json"))


def test_inspection_lists_and_verifies_all_opaque_revisions(tmp_path):
    first_source = sample_csaf()
    first_source["document"]["tracking"]["version"] = "2.1"
    second_source = sample_csaf()
    second_source["document"]["tracking"]["version"] = "10.0"
    second_source["document"]["tracking"]["revision_history"][-1]["number"] = "10.0"
    store_csaf_revision(import_csaf_document(first_source), tmp_path)
    store_csaf_revision(import_csaf_document(second_source), tmp_path)

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "PASS"
    assert report["summary"] == {
        "advisory_count": 1, "revision_count": 2, "error_count": 0, "warning_count": 0,
    }
    revisions = report["advisories"][0]["revisions"]
    assert {item["version"] for item in revisions} == {"2.1", "10.0"}
    assert all(item["verified"] is True for item in revisions)
    assert report["verification_scope"].startswith("validates stored source hashes")


def test_inspection_detects_tampered_source_and_derived_index(tmp_path):
    store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    stored = _revision_files(tmp_path)[0]
    record = json.loads(stored.read_text(encoding="utf-8"))
    record["products"][0]["name"] = "tampered derived value"
    stored.write_text(json.dumps(record), encoding="utf-8")

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "FAIL"
    assert report["summary"]["error_count"] == 1
    assert report["findings"][0]["code"] == "REVISION_INVALID"
    assert "indexed data does not match" in report["findings"][0]["message"]


def test_inspection_reports_present_lock_as_warning_without_mutating_it(tmp_path):
    stored = store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    lock = tmp_path / f".{stored['identity_sha256']}.lock"
    lock.mkdir()
    (lock / "owner.pid").write_text("123", encoding="ascii")

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "PASS"
    assert report["summary"]["warning_count"] == 1
    assert report["findings"][0]["code"] == "LOCK_PRESENT"
    assert lock.is_dir()
    assert (lock / "owner.pid").read_text(encoding="ascii") == "123"


def test_inspection_fails_for_missing_store(tmp_path):
    report = inspect_csaf_store(tmp_path / "missing")
    assert report["status"] == "FAIL"
    assert report["findings"][0]["code"] == "STORE_MISSING"


def test_inspection_detects_same_version_different_valid_content(tmp_path):
    original = sample_csaf()
    changed = sample_csaf()
    changed["document"]["title"] = "Different content, same tracking version"
    first_import = import_csaf_document(original)
    second_import = import_csaf_document(changed)
    store_csaf_revision(first_import, tmp_path)

    # Construct a second independently valid record to exercise detection of
    # a conflict that may have been introduced outside the supported writer.
    identity = first_import["publisher"]["namespace"]
    advisory_id = first_import["advisory_id"]
    identity_digest = hashlib.sha256(
        json.dumps([identity, advisory_id], ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    source_bytes = json.dumps(
        changed, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    source_digest = hashlib.sha256(source_bytes).hexdigest()
    record = dict(second_import)
    record["revision_store"] = {
        "identity_sha256": identity_digest,
        "source_sha256": source_digest,
        "publisher_namespace": identity,
        "version": second_import["tracking"]["version"],
        "revision_policy": "append_only_opaque_version_no_latest_inference",
    }
    destination = tmp_path / identity_digest / f"{source_digest}.json"
    destination.write_text(
        json.dumps(record, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "FAIL"
    assert any(item["code"] == "VERSION_CONTENT_CONFLICT" for item in report["findings"])


def test_inspection_cli_text_and_json_exit_status(tmp_path, capsys):
    store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)

    assert main([str(tmp_path)]) == 0
    assert "CSAF store verification: PASS" in capsys.readouterr().out

    assert main([str(tmp_path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "PASS"
    assert payload["summary"]["revision_count"] == 1


def test_inspection_detects_modified_source_document_hash(tmp_path):
    store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    stored = _revision_files(tmp_path)[0]
    record = json.loads(stored.read_text(encoding="utf-8"))
    record["source_document"]["document"]["title"] = "source document modified"
    stored.write_text(json.dumps(record), encoding="utf-8")

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "FAIL"
    assert report["findings"][0]["code"] == "REVISION_INVALID"
    assert "content digest mismatch" in report["findings"][0]["message"]


def test_inspection_rejects_symlinked_revision_files(tmp_path):
    stored = store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    revision = Path(stored["path"])
    outside = tmp_path / "outside.json"
    outside.write_bytes(revision.read_bytes())
    revision.unlink()
    revision.symlink_to(outside)

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "FAIL"
    assert any(item["code"] == "REVISION_SYMLINK" for item in report["findings"])


def test_inspection_treats_temporary_revision_as_warning_while_writer_lock_exists(tmp_path):
    stored = store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    lock = tmp_path / f".{stored['identity_sha256']}.lock"
    lock.mkdir()
    temporary = tmp_path / stored["identity_sha256"] / ".revision-active.tmp"
    temporary.write_text("incomplete temporary data", encoding="utf-8")

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "PASS"
    assert report["summary"]["error_count"] == 0
    assert report["summary"]["warning_count"] == 2
    assert {item["code"] for item in report["findings"]} == {
        "LOCK_PRESENT", "TRANSIENT_WRITE_ENTRY",
    }
    assert temporary.is_file()


def test_inspection_flags_orphaned_temporary_revision_without_lock(tmp_path):
    stored = store_csaf_revision(import_csaf_document(sample_csaf()), tmp_path)
    temporary = tmp_path / stored["identity_sha256"] / ".revision-orphan.tmp"
    temporary.write_text("orphaned temporary data", encoding="utf-8")

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "FAIL"
    assert any(item["code"] == "ORPHANED_TEMP_ENTRY" for item in report["findings"])


def test_inspection_warns_about_empty_advisory_directory(tmp_path):
    identity_dir = tmp_path / ("a" * 64)
    identity_dir.mkdir()

    report = inspect_csaf_store(tmp_path)

    assert report["status"] == "PASS"
    assert report["summary"]["warning_count"] == 1
    assert report["findings"][0]["code"] == "EMPTY_ADVISORY_HISTORY"
