from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from test_csaf_import import sample_csaf

from knowledge.csaf import CSAFImportError, import_csaf_document, load_csaf_json_bytes
from knowledge.csaf_store import inspect_csaf_store, store_csaf_revision
from scripts.import_csaf import main


def _stored_json_files(root: Path) -> list[Path]:
    return sorted(root.glob("*/*.json"))


def test_revision_store_is_idempotent_for_identical_source(tmp_path):
    imported = import_csaf_document(sample_csaf())

    first = store_csaf_revision(imported, tmp_path)
    stored_path = Path(first["path"])
    original_bytes = stored_path.read_bytes()
    second = store_csaf_revision(imported, tmp_path)

    assert first["status"] == "stored"
    assert second["status"] == "duplicate"
    assert first["source_sha256"] == second["source_sha256"]
    assert first["identity_sha256"] == second["identity_sha256"]
    assert first["metadata_integrity_version"] == second["metadata_integrity_version"] == 1
    assert first["metadata_sha256"] == second["metadata_sha256"]
    assert second["revision_count"] == 1
    assert stored_path.read_bytes() == original_bytes
    assert len(_stored_json_files(tmp_path)) == 1


def test_revision_store_appends_opaque_versions_without_latest_inference(tmp_path):
    first_source = sample_csaf()
    first_source["document"]["tracking"]["version"] = "2.1"
    first = import_csaf_document(first_source)
    second_source = sample_csaf()
    second_source["document"]["tracking"]["version"] = "10.0"
    second_source["document"]["tracking"]["revision_history"][-1]["number"] = "10.0"
    second = import_csaf_document(second_source)

    first_result = store_csaf_revision(first, tmp_path)
    second_result = store_csaf_revision(second, tmp_path)

    assert first_result["status"] == second_result["status"] == "stored"
    assert second_result["revision_count"] == 2
    records = [json.loads(path.read_text(encoding="utf-8")) for path in _stored_json_files(tmp_path)]
    assert {record["revision_store"]["version"] for record in records} == {"2.1", "10.0"}
    assert all(
        record["revision_store"]["revision_policy"] == "append_only_opaque_version_no_latest_inference"
        for record in records
    )


def test_revision_store_rejects_same_version_different_content_without_overwriting(tmp_path):
    original = import_csaf_document(sample_csaf())
    store_csaf_revision(original, tmp_path)
    original_file = _stored_json_files(tmp_path)[0]
    original_bytes = original_file.read_bytes()

    changed_source = sample_csaf()
    changed_source["document"]["title"] = "Conflicting content under the same version"
    changed = import_csaf_document(changed_source)
    with pytest.raises(CSAFImportError, match="manual review is required"):
        store_csaf_revision(changed, tmp_path)

    assert len(_stored_json_files(tmp_path)) == 1
    assert original_file.read_bytes() == original_bytes


def test_revision_identity_includes_publisher_namespace(tmp_path):
    first_source = sample_csaf()
    second_source = sample_csaf()
    second_source["document"]["publisher"]["namespace"] = "https://other.example.invalid/security"

    first = store_csaf_revision(import_csaf_document(first_source), tmp_path)
    second = store_csaf_revision(import_csaf_document(second_source), tmp_path)

    assert first["identity_sha256"] != second["identity_sha256"]
    assert len(_stored_json_files(tmp_path)) == 2


def test_revision_store_rejects_tampered_existing_content(tmp_path):
    imported = import_csaf_document(sample_csaf())
    store_csaf_revision(imported, tmp_path)
    stored_path = _stored_json_files(tmp_path)[0]
    record = json.loads(stored_path.read_text(encoding="utf-8"))
    record["source_document"]["document"]["title"] = "tampered"
    stored_path.write_text(json.dumps(record), encoding="utf-8")

    changed_source = sample_csaf()
    changed_source["document"]["tracking"]["version"] = "2.2"
    changed_source["document"]["tracking"]["revision_history"][-1]["number"] = "2.2"
    with pytest.raises(CSAFImportError, match="content digest mismatch"):
        store_csaf_revision(import_csaf_document(changed_source), tmp_path)


def test_cli_revision_store_reports_stored_then_duplicate(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")
    store_dir = tmp_path / "history"

    original_bytes = source.read_bytes()
    assert main([str(source), "--store-dir", str(store_dir)]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["status"] == "stored"
    assert first["source_capture"]["capture_method"] == "local_file_import"
    assert first["source_capture"]["source_file_name"] == "advisory.json"
    first_snapshot = Path(first["path"]).parent / first["source_capture"]["snapshot_file"]
    assert first_snapshot.read_bytes() == original_bytes

    assert main([str(source), "--store-dir", str(store_dir)]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["status"] == "duplicate"
    assert second["source_capture"] == first["source_capture"]
    assert second["metadata_sha256"] == first["metadata_sha256"]


def test_cli_rejects_combining_check_only_with_revision_store(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")

    assert main([str(source), "--check-only", "--store-dir", str(tmp_path / "history")]) == 1
    assert "--check-only cannot be combined" in capsys.readouterr().err



def test_revision_store_rejects_mismatched_index_and_source_identity(tmp_path):
    imported = import_csaf_document(sample_csaf())
    imported["tracking"]["version"] = "99.0"

    with pytest.raises(CSAFImportError, match="does not match source_document"):
        store_csaf_revision(imported, tmp_path)

    assert _stored_json_files(tmp_path) == []


def test_revision_store_fails_closed_when_advisory_lock_exists(tmp_path):
    original = import_csaf_document(sample_csaf())
    stored = store_csaf_revision(original, tmp_path)
    next_source = sample_csaf()
    next_source["document"]["tracking"]["version"] = "2.2"
    next_source["document"]["tracking"]["revision_history"][-1]["number"] = "2.2"
    next_revision = import_csaf_document(next_source)
    (tmp_path / f".{stored['identity_sha256']}.lock").mkdir(parents=True)

    with pytest.raises(CSAFImportError, match="revision store is locked"):
        store_csaf_revision(next_revision, tmp_path)

    assert len(_stored_json_files(tmp_path)) == 1



def test_revision_store_rejects_modified_index_data_before_persistence(tmp_path):
    imported = import_csaf_document(sample_csaf())
    imported["products"][0]["name"] = "tampered derived product name"

    with pytest.raises(CSAFImportError, match="indexed import data does not match source_document"):
        store_csaf_revision(imported, tmp_path)

    assert _stored_json_files(tmp_path) == []


def test_revision_store_detects_tampered_derived_indexes(tmp_path):
    imported = import_csaf_document(sample_csaf())
    store_csaf_revision(imported, tmp_path)
    stored_path = _stored_json_files(tmp_path)[0]
    record = json.loads(stored_path.read_text(encoding="utf-8"))
    record["products"][0]["name"] = "tampered derived product name"
    stored_path.write_text(json.dumps(record), encoding="utf-8")

    next_source = sample_csaf()
    next_source["document"]["tracking"]["version"] = "2.3"
    next_source["document"]["tracking"]["revision_history"][-1]["number"] = "2.3"
    with pytest.raises(CSAFImportError, match="indexed data does not match"):
        store_csaf_revision(import_csaf_document(next_source), tmp_path)



def test_revision_store_preserves_exact_source_bytes_and_capture_provenance(tmp_path):
    source = sample_csaf()
    raw_source = (json.dumps(source, ensure_ascii=False, indent=4) + "\n").encode("utf-8")
    imported = import_csaf_document(load_csaf_json_bytes(raw_source, "vendor-advisory.json"))

    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="vendor-advisory.json",
    )

    assert result["status"] == "stored"
    capture = result["source_capture"]
    assert capture["capture_method"] == "local_file_import"
    assert capture["captured_at"] == "2026-11-01T19:00:00Z"
    assert capture["source_file_name"] == "vendor-advisory.json"
    assert capture["source_bytes_sha256"] == hashlib.sha256(raw_source).hexdigest()
    assert capture["source_bytes_size"] == len(raw_source)

    revision_path = Path(result["path"])
    snapshot_path = revision_path.parent / capture["snapshot_file"]
    assert snapshot_path.read_bytes() == raw_source

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "PASS"
    revision = inspection["advisories"][0]["revisions"][0]
    assert revision["source_capture"]["snapshot_verified"] is True
    assert revision["source_capture"]["captured_at"] == "2026-11-01T19:00:00Z"


def test_revision_store_rejects_capture_bytes_that_do_not_match_import(tmp_path):
    imported = import_csaf_document(sample_csaf())
    changed = sample_csaf()
    changed["document"]["title"] = "Different captured document"
    raw_source = json.dumps(changed).encode("utf-8")

    with pytest.raises(CSAFImportError, match="do not match the imported source_document"):
        store_csaf_revision(
            imported,
            tmp_path,
            source_bytes=raw_source,
            captured_at="2026-11-01T19:00:00Z",
            source_name="advisory.json",
        )

    assert _stored_json_files(tmp_path) == []


def test_revision_store_inspection_detects_tampered_raw_source_snapshot(tmp_path):
    source = sample_csaf()
    raw_source = (json.dumps(source, indent=2) + "\n").encode("utf-8")
    imported = import_csaf_document(load_csaf_json_bytes(raw_source, "advisory.json"))
    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="advisory.json",
    )
    capture = result["source_capture"]
    snapshot_path = Path(result["path"]).parent / capture["snapshot_file"]
    snapshot_path.write_bytes(b"{}")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "raw source snapshot digest or size mismatch" in item["message"]
        for item in inspection["findings"]
    )


def test_revision_store_rejects_unsafe_source_filename(tmp_path):
    imported = import_csaf_document(sample_csaf())
    raw_source = json.dumps(sample_csaf()).encode("utf-8")

    with pytest.raises(CSAFImportError, match="safe basename"):
        store_csaf_revision(
            imported,
            tmp_path,
            source_bytes=raw_source,
            captured_at="2026-11-01T19:00:00Z",
            source_name="../advisory.json",
        )

    assert _stored_json_files(tmp_path) == []



def test_revision_store_records_operator_asserted_retrieval_metadata(tmp_path):
    source = sample_csaf()
    raw_source = (json.dumps(source, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    imported = import_csaf_document(load_csaf_json_bytes(raw_source, "vendor.json"))

    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="vendor.json",
        retrieved_at="2026-11-01T15:30:00-04:00",
        source_url="https://advisories.vendor.example/security/ADV-2026-01",
    )

    assert result["status"] == "stored"
    assert result["source_retrieval"] == {
        "retrieved_at": "2026-11-01T19:30:00Z",
        "source_url": "https://advisories.vendor.example/security/ADV-2026-01",
        "provenance": "operator_asserted",
    }
    record = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    assert record["revision_store"]["source_retrieval"] == result["source_retrieval"]

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "PASS"
    revision = inspection["advisories"][0]["revisions"][0]
    assert revision["source_retrieval"] == result["source_retrieval"]
    assert revision["source_capture"]["snapshot_verified"] is True


@pytest.mark.parametrize("source_url", [
    "http://vendor.example/advisory",
    "https://user:password@vendor.example/advisory",
    "https://vendor.example/advisory?token=secret",
    "https://vendor.example/advisory#section",
    "https://vendor.example/advisory?",
    "https://vendor.example/advisory#",
])
def test_revision_store_rejects_unsafe_retrieval_urls(tmp_path, source_url):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)

    with pytest.raises(CSAFImportError, match="source_url"):
        store_csaf_revision(
            imported,
            tmp_path,
            source_bytes=raw_source,
            captured_at="2026-11-01T19:00:00Z",
            source_name="advisory.json",
            retrieved_at="2026-11-01T19:00:00Z",
            source_url=source_url,
        )

    assert _stored_json_files(tmp_path) == []


@pytest.mark.parametrize("retrieved_at", [
    "2026-11-01T19:00:00",
    "2026-11-01T19:00:00-00:00",
    "2026-11-01T19:00:00.1234567Z",
])
def test_revision_store_rejects_unknown_or_lossy_retrieval_timestamps(tmp_path, retrieved_at):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)

    with pytest.raises(CSAFImportError, match="retrieved_at"):
        store_csaf_revision(
            imported,
            tmp_path,
            source_bytes=raw_source,
            captured_at="2026-11-01T19:00:00Z",
            source_name="advisory.json",
            retrieved_at=retrieved_at,
            source_url="https://vendor.example/advisory",
        )

    assert _stored_json_files(tmp_path) == []


def test_revision_store_requires_retrieval_fields_as_a_pair_and_with_capture(tmp_path):
    imported = import_csaf_document(sample_csaf())

    with pytest.raises(CSAFImportError, match="requires exact local source capture"):
        store_csaf_revision(
            imported, tmp_path, retrieved_at="2026-11-01T19:00:00Z",
            source_url="https://vendor.example/advisory",
        )

    with pytest.raises(CSAFImportError, match="must be supplied together"):
        store_csaf_revision(
            imported, tmp_path,
            source_bytes=json.dumps(sample_csaf()).encode("utf-8"),
            captured_at="2026-11-01T19:00:00Z",
            source_name="advisory.json",
            retrieved_at="2026-11-01T19:00:00Z",
        )

    assert _stored_json_files(tmp_path) == []


def test_revision_store_does_not_silently_drop_distinct_raw_capture_for_duplicate(tmp_path):
    source = sample_csaf()
    compact_bytes = json.dumps(source, separators=(",", ":")).encode("utf-8")
    pretty_bytes = (json.dumps(source, indent=2) + "\n").encode("utf-8")
    imported = import_csaf_document(source)

    store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=compact_bytes,
        captured_at="2026-11-01T19:00:00Z",
        source_name="compact.json",
    )
    with pytest.raises(CSAFImportError, match="different or absent raw source bytes"):
        store_csaf_revision(
            imported,
            tmp_path,
            source_bytes=pretty_bytes,
            captured_at="2026-11-01T19:01:00Z",
            source_name="pretty.json",
        )

    assert len(_stored_json_files(tmp_path)) == 1


def test_revision_store_does_not_silently_replace_retrieval_assertion_on_duplicate(tmp_path):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)
    args = {
        "source_bytes": raw_source,
        "captured_at": "2026-11-01T19:00:00Z",
        "source_name": "advisory.json",
    }
    store_csaf_revision(
        imported, tmp_path, **args,
        retrieved_at="2026-11-01T19:00:00Z",
        source_url="https://vendor.example/advisories/one",
    )

    with pytest.raises(CSAFImportError, match="different or absent retrieval metadata"):
        store_csaf_revision(
            imported, tmp_path, **args,
            retrieved_at="2026-11-01T19:01:00Z",
            source_url="https://vendor.example/advisories/one",
        )

    assert len(_stored_json_files(tmp_path)) == 1


def test_cli_import_records_operator_retrieval_assertion(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")
    store_dir = tmp_path / "history"

    assert main([
        str(source),
        "--store-dir", str(store_dir),
        "--retrieved-at", "2026-11-01T15:30:00-04:00",
        "--source-url", "https://advisories.vendor.example/security/ADV-2026-01",
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["source_retrieval"]["retrieved_at"] == "2026-11-01T19:30:00Z"
    assert result["source_retrieval"]["provenance"] == "operator_asserted"


def test_cli_rejects_partial_or_unstored_retrieval_metadata(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")

    assert main([str(source), "--retrieved-at", "2026-11-01T19:00:00Z"]) == 1
    assert "--retrieved-at and --source-url must be supplied together" in capsys.readouterr().err

    assert main([
        str(source),
        "--retrieved-at", "2026-11-01T19:00:00Z",
        "--source-url", "https://vendor.example/advisory",
    ]) == 1
    assert "require --store-dir" in capsys.readouterr().err



def test_revision_store_inspection_detects_tampered_retrieval_assertion(tmp_path):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)
    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="advisory.json",
        retrieved_at="2026-11-01T19:00:00Z",
        source_url="https://vendor.example/advisory",
    )

    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    record["revision_store"]["source_retrieval"]["provenance"] = "verified"
    revision_path.write_text(json.dumps(record), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "stored revision metadata digest mismatch" in item["message"]
        for item in inspection["findings"]
    )



def test_revision_store_seals_metadata_and_inspector_reports_digest(tmp_path):
    source = sample_csaf()
    raw_source = (json.dumps(source, indent=2) + "\n").encode("utf-8")
    imported = import_csaf_document(load_csaf_json_bytes(raw_source, "advisory.json"))
    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="advisory.json",
        retrieved_at="2026-11-01T18:45:00Z",
        source_url="https://vendor.example/advisory",
    )

    record = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    metadata = record["revision_store"]
    expected = hashlib.sha256(json.dumps(
        {key: value for key, value in metadata.items() if key != "metadata_sha256"},
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")).hexdigest()

    assert result["metadata_integrity_version"] == metadata["metadata_integrity_version"] == 1
    assert result["metadata_sha256"] == expected
    assert metadata["metadata_sha256"] == expected
    inspection = inspect_csaf_store(tmp_path)
    revision = inspection["advisories"][0]["revisions"][0]
    assert inspection["status"] == "PASS"
    assert revision["metadata_integrity"] == "PASS"
    assert revision["metadata_integrity_version"] == 1
    assert revision["metadata_sha256"] == expected


@pytest.mark.parametrize("field", ["source_capture", "source_retrieval"])
def test_revision_store_inspection_detects_valid_metadata_tampering(tmp_path, field):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)
    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="advisory.json",
        retrieved_at="2026-11-01T18:45:00Z",
        source_url="https://vendor.example/advisory",
    )

    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    if field == "source_capture":
        record["revision_store"][field]["captured_at"] = "2026-11-01T19:01:00Z"
    else:
        record["revision_store"][field]["source_url"] = "https://vendor.example/changed"
    revision_path.write_text(json.dumps(record), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "stored revision metadata digest mismatch" in item["message"]
        for item in inspection["findings"]
    )


def test_revision_store_inspection_keeps_legacy_metadata_without_digest_readable(tmp_path):
    source = sample_csaf()
    raw_source = json.dumps(source).encode("utf-8")
    imported = import_csaf_document(source)
    result = store_csaf_revision(
        imported,
        tmp_path,
        source_bytes=raw_source,
        captured_at="2026-11-01T19:00:00Z",
        source_name="legacy-advisory.json",
    )

    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    record["revision_store"].pop("metadata_sha256")
    record["revision_store"].pop("metadata_integrity_version")
    revision_path.write_text(json.dumps(record), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    revision = inspection["advisories"][0]["revisions"][0]
    assert inspection["status"] == "PASS"
    assert revision["metadata_integrity"] == "NOT_PRESENT"
    assert revision["metadata_sha256"] is None



def test_revision_store_inspection_detects_removed_metadata_digest(tmp_path):
    source = sample_csaf()
    imported = import_csaf_document(source)
    result = store_csaf_revision(imported, tmp_path)
    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    record["revision_store"].pop("metadata_sha256")
    revision_path.write_text(json.dumps(record), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "stored revision metadata digest is missing" in item["message"]
        for item in inspection["findings"]
    )



def test_revision_store_inspection_rejects_duplicate_metadata_json_keys(tmp_path):
    source = sample_csaf()
    imported = import_csaf_document(source)
    result = store_csaf_revision(imported, tmp_path)
    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    digest = record["revision_store"]["metadata_sha256"]
    payload = revision_path.read_text(encoding="utf-8")
    needle = f'"metadata_sha256": "{digest}"'
    replacement = f'"metadata_sha256": "{"0" * 64}",\n    {needle}'
    assert needle in payload
    revision_path.write_text(payload.replace(needle, replacement, 1), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "duplicate JSON object key in stored revision" in item["message"]
        for item in inspection["findings"]
    )



@pytest.mark.parametrize("version", [True, 1.0, 2])
def test_revision_store_inspection_rejects_unsupported_metadata_versions(tmp_path, version):
    imported = import_csaf_document(sample_csaf())
    result = store_csaf_revision(imported, tmp_path)
    revision_path = Path(result["path"])
    record = json.loads(revision_path.read_text(encoding="utf-8"))
    record["revision_store"]["metadata_integrity_version"] = version
    revision_path.write_text(json.dumps(record), encoding="utf-8")

    inspection = inspect_csaf_store(tmp_path)
    assert inspection["status"] == "FAIL"
    assert any(
        item["code"] == "REVISION_INVALID"
        and "stored revision metadata integrity version is unsupported" in item["message"]
        for item in inspection["findings"]
    )
