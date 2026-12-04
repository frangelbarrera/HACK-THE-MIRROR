"""Tests for the Centaurus C4 read-only adapter (engine/intelligence_corpus_reader.py).

Verifies: workspace confinement, catalog allowlist, summary-slice list (no record
body), projected+sanitized get_record, review-state gating, runtime_activation
enforcement, pagination, referential-integrity UNKNOWN marking, output cap,
duplicate-key/NaN rejection, provenance + evidence_class tag.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.intelligence_corpus_reader import (
    _ACCEPTED_REVIEW_STATES,
    _EVIDENCE_CLASS,
    CentaurusReader,
    CentaurusReadError,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EVO_PACK = REPO_ROOT / "intelligence-corpus/normalized/andromeda-evolution"


@pytest.fixture(scope="module")
def reader() -> CentaurusReader:
    return CentaurusReader.open(EVO_PACK, workspace_root=REPO_ROOT)


def test_open_confines_pack_root_to_workspace(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(CentaurusReadError, match="inside workspace_root"):
        CentaurusReader.open(outside, workspace_root=REPO_ROOT)


def test_open_rejects_missing_report(tmp_path):
    # The follow-up confinement requires pack_root to be a STRICT child of
    # workspace_root, so the fixture uses a dedicated pack directory.
    pack = tmp_path / "pack"
    pack.mkdir()
    with pytest.raises(CentaurusReadError, match="normalization-report"):
        CentaurusReader.open(pack, workspace_root=tmp_path)


def test_open_enforces_runtime_activation_false(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": True}), encoding="utf-8")
    with pytest.raises(CentaurusReadError, match="runtime_activation"):
        CentaurusReader.open(pack, workspace_root=tmp_path)


def test_open_rejects_duplicate_keys_in_normalization_report(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        '{"runtime_activation":true,"runtime_activation":false}', encoding="utf-8")
    with pytest.raises(CentaurusReadError, match="duplicate JSON key"):
        CentaurusReader.open(pack, workspace_root=tmp_path)


def test_open_rejects_symlinked_normalization_report(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"runtime_activation": False}), encoding="utf-8")
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").symlink_to(outside)
    with pytest.raises(CentaurusReadError, match="symlink"):
        CentaurusReader.open(pack, workspace_root=tmp_path)


def test_pack_file_reads_reject_symlinks_including_stats(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False}), encoding="utf-8")
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED"}\n', encoding="utf-8")
    (pack / "claims.jsonl").symlink_to(outside)
    reader = CentaurusReader.open(pack, workspace_root=tmp_path)
    with pytest.raises(CentaurusReadError, match="symlink"):
        reader.stats()
    with pytest.raises(CentaurusReadError, match="symlink"):
        reader.list_records("claims", include_review_required=True)


def test_open_rejects_symlinked_pack_directory_even_inside_workspace(tmp_path):
    real_pack = tmp_path / "real-pack"
    real_pack.mkdir()
    (real_pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False}), encoding="utf-8")
    alias = tmp_path / "pack-alias"
    alias.symlink_to(real_pack, target_is_directory=True)

    with pytest.raises(CentaurusReadError, match="symlink"):
        CentaurusReader.open(alias, workspace_root=tmp_path)


def test_reader_rejects_pack_directory_symlink_swap_after_open(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False}), encoding="utf-8")
    (pack / "claims.jsonl").write_text(
        '{"claim_id":"CL-IN","review_state":"SOURCE_VERIFIED"}\n', encoding="utf-8")
    reader = CentaurusReader.open(pack, workspace_root=tmp_path)

    parked = tmp_path / "parked-pack"
    pack.rename(parked)
    outside = tmp_path / "outside-pack"
    outside.mkdir()
    (outside / "claims.jsonl").write_text(
        '{"claim_id":"CL-OUT","review_state":"SOURCE_VERIFIED"}\n', encoding="utf-8")
    pack.symlink_to(outside, target_is_directory=True)

    with pytest.raises(CentaurusReadError, match="symlink"):
        reader.list_records("claims", include_review_required=True)


def test_pack_reader_rejects_overlong_jsonl_record(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False}), encoding="utf-8")
    (pack / "claims.jsonl").write_text(
        '{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED","object":"'
        + ("x" * 40_000) + '"}' + chr(10), encoding="utf-8")
    reader = CentaurusReader.open(pack, workspace_root=tmp_path)
    with pytest.raises(CentaurusReadError, match="record exceeds"):
        reader.list_records("claims", include_review_required=True)


def test_catalogs_are_allowlisted(reader):
    cats = reader.catalogs()
    assert "claims" in cats and "sources" in cats
    with pytest.raises(CentaurusReadError, match="unknown catalog"):
        reader.list_records("nonexistent_catalog")


def test_list_returns_summary_slice_not_body(reader):
    out = reader.list_records("claims", limit=5, include_review_required=True)
    assert out["evidence_class"] == _EVIDENCE_CLASS
    assert out["pack"]["runtime_activation"] is False
    assert out["pack"]["source_snapshot_commit"] != "UNKNOWN"
    assert out["records"]
    rec = out["records"][0]
    assert set(rec.keys()) == {"id", "label", "review_state", "source_file_line"}
    # No record body in list responses.
    assert "object" not in rec and "qualifiers" not in rec


def test_list_pagination_walks_full_pack(reader):
    seen: set[str] = set()
    offset = 0
    while True:
        page = reader.list_records("claims", limit=10, offset=offset,
                                   include_review_required=True)
        seen.update(r["id"] for r in page["records"])
        if not page["truncated"]:
            break
        offset += 10
        if offset > 5000:
            pytest.fail("pagination did not terminate")
    # Every claim id visited exactly once across pages.
    assert len(seen) == out_total if (out_total := page["total_count"]) else True
    assert len(seen) > 100  # the pack has 123 claims


def test_review_state_filter_excludes_review_required_by_default(reader):
    default_list = reader.list_records("claims", limit=50, include_review_required=False)
    for r in default_list["records"]:
        assert r["review_state"] in _ACCEPTED_REVIEW_STATES, r
    inclusive = reader.list_records("claims", limit=50, include_review_required=True)
    assert inclusive["matched_count"] >= default_list["matched_count"]


def test_get_record_projects_and_sanitizes(reader):
    inclusive = reader.list_records("claims", limit=1, include_review_required=True)
    if not inclusive["records"]:
        pytest.skip("no claims to fetch")
    rid = inclusive["records"][0]["id"]
    rec = reader.get_record("claims", rid, include_review_required=True)
    assert rec["evidence_class"] == _EVIDENCE_CLASS
    assert rec["claim_id"] == rid
    assert "provenance" in rec and rec["provenance"]["source_file_line"] > 0
    if isinstance(rec.get("object"), str):
        assert len(rec["object"]) <= 200
        assert "\x1b" not in rec["object"]
    if isinstance(rec.get("evidence_refs"), list):
        for url in rec["evidence_refs"]:
            assert url.startswith("https://"), url
            assert "@" not in url.split("//", 1)[1].split("/", 1)[0]
    assert "qualifiers" not in rec
    assert isinstance(rec.get("qualifiers_present"), bool)


def test_get_record_rejects_unless_review_accepted_or_opt_in(reader):
    inclusive = reader.list_records("claims", limit=50, include_review_required=True)
    non_accepted = [r for r in inclusive["records"]
                    if r["review_state"] not in _ACCEPTED_REVIEW_STATES]
    if not non_accepted:
        pytest.skip("no non-accepted claims to gate")
    rid = non_accepted[0]["id"]
    with pytest.raises(CentaurusReadError, match="review state"):
        reader.get_record("claims", rid)
    # Opt-in returns it.
    rec = reader.get_record("claims", rid, include_review_required=True)
    assert rec["claim_id"] == rid


def test_get_record_unknown_id_raises(reader):
    with pytest.raises(CentaurusReadError, match="not found"):
        reader.get_record("claims", "CL-DOES-NOT-EXIST-99999", include_review_required=True)


def test_query_is_casefolded_substring_on_summary(reader):
    out = reader.list_records("claims", query="cisa", limit=10,
                              include_review_required=True)
    q = "cisa"
    for r in out["records"]:
        assert q in (r["id"] + " " + r["label"]).casefold()


def test_limit_bounds_enforced(reader):
    with pytest.raises(CentaurusReadError, match="limit"):
        reader.list_records("claims", limit=0)
    with pytest.raises(CentaurusReadError, match="limit"):
        reader.list_records("claims", limit=999)


def test_relationships_for_marks_unresolved_unknown(reader):
    # Pick any entity_id that appears in a relationship subject/object.
    eid = None
    for _, rec in reader._iter_records("relationships"):
        s = rec.get("subject", {})
        if isinstance(s, dict) and s.get("entity_id"):
            eid = s["entity_id"]
            break
    if eid is None:
        pytest.skip("no relationships in pack")
    out = reader.relationships_for(eid)
    assert out["evidence_class"] == _EVIDENCE_CLASS
    assert out["pack"]["runtime_activation"] is False
    assert isinstance(out["unresolved_supporting_claim_ids"], list)
    for rel in out["relationships"]:
        assert "unresolved_supporting" in rel


def test_duplicate_json_key_rejected(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False, "source_snapshot_commit": "x"}), encoding="utf-8")
    (pack / "claims.jsonl").write_text(
        '{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED","a":1,"a":2}\n', encoding="utf-8")
    r = CentaurusReader.open(pack, workspace_root=tmp_path)
    with pytest.raises(CentaurusReadError, match="duplicate JSON key"):
        r.list_records("claims", include_review_required=True)


def test_stats_reports_catalog_counts(reader):
    s = reader.stats()
    assert s["claims"] > 0
    assert s["sources"] > 0
    assert s["runtime_activation"] == 0
