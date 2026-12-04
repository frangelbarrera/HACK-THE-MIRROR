"""Focused regression tests for the macOS lifecycle records.

These tests validate the macOS 15 (Sequoia), 14 (Sonoma), 13 (Ventura) and
12 (Monterey) records directly and reuse the vendor-neutral shared helpers
(``lifecycle_status_at``, ``select_exact_record``).

The repository-wide ``review_knowledge`` lifecycle gate validates every batch
registered in ``scripts.os_lifecycle.LIFECYCLE_BATCHES`` under its per-batch
publisher and source URL prefixes, and fails closed on unregistered lifecycle
files. This module pins the registry entry for this batch with an explicit
test so the coverage claim can be neither silently narrowed nor silently
widened, and it pins that the four earlier coverage files scope their macOS
gap entries to this batch instead of claiming a total absence.
"""
from __future__ import annotations

from pathlib import Path

from engine.strict_yaml import load_yaml_text
from scripts.os_lifecycle import (
    LIFECYCLE_BATCHES,
    lifecycle_status_at,
    select_exact_record,
    validate_os_lifecycle,
)

ROOT = Path(__file__).resolve().parents[1]
MACOS_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "macos.v1.yaml"
MACOS_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "macos_coverage.v1.yaml"
IOT_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "coverage.v1.yaml"
UBUNTU_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts_coverage.v1.yaml"
SERVER_COVERAGE = (
    ROOT / "knowledge" / "os_lifecycle" / "windows_server_2012r2_2016_coverage.v1.yaml"
)
DEBIAN_COVERAGE = (
    ROOT / "knowledge" / "os_lifecycle" / "debian_stable_oldstable_coverage.v1.yaml"
)
REVIEW_DATE = "2026-11-10"
RELEASES_URL = "https://support.apple.com/en-us/100100"


def _records():
    catalog = load_yaml_text(
        MACOS_CATALOG.read_text(encoding="utf-8"), source=str(MACOS_CATALOG)
    )
    return catalog, {record["id"]: record for record in catalog["records"]}


def test_macos_batch_is_registered_with_apple_publisher():
    """Pin the registry entry so the batch cannot silently leave the gate."""
    batch = LIFECYCLE_BATCHES[4]
    assert batch["lifecycle_path"] == Path("knowledge/os_lifecycle/macos.v1.yaml")
    assert batch["coverage_path"] == Path(
        "knowledge/os_lifecycle/macos_coverage.v1.yaml"
    )
    assert batch["publisher"] == "Apple Inc."
    assert batch["url_prefixes"] == (
        "https://support.apple.com/",
    )


def test_records_pin_exact_generation_identities():
    """One record per exact macOS generation; nothing inferred from family."""
    catalog, by_id = _records()
    assert catalog["reviewed_at"] == REVIEW_DATE
    assert set(by_id) == {
        "APPLE-MACOS-15-SEQUOIA",
        "APPLE-MACOS-14-SONOMA",
        "APPLE-MACOS-13-VENTURA",
        "APPLE-MACOS-12-MONTEREY",
    }
    assert by_id["APPLE-MACOS-15-SEQUOIA"]["product"] == {
        "vendor": "Apple Inc.",
        "name": "macOS 15 (Sequoia)",
        "version": "15",
        "edition": "Desktop",
        "channel": "current",
        "build": "UNKNOWN",
        "architecture": "UNKNOWN",
    }
    assert by_id["APPLE-MACOS-12-MONTEREY"]["product"]["version"] == "12"
    assert by_id["APPLE-MACOS-12-MONTEREY"]["product"]["name"] == "macOS 12 (Monterey)"


def test_apple_does_not_publish_a_fixed_eol_date():
    """The issue explicitly requires UNKNOWN EOL where Apple does not publish one."""
    _, by_id = _records()
    for record in by_id.values():
        assert record["standard_support"]["end_date"] == "UNKNOWN", record["id"]
        assert record["standard_support"]["reported_end_dates"] == [], record["id"]
        assert record["extended_support"]["status"] == "not_offered", record["id"]
        assert record["extended_support"]["end_date"] == "UNKNOWN", record["id"]


def test_recorded_status_matches_the_shared_derivation():
    """The gate derives status from recorded dates; the records must agree."""
    for record in _records()[1].values():
        derived = lifecycle_status_at(record, REVIEW_DATE)
        assert derived == record["lifecycle_status_at_review"], record["id"]
    _, by_id = _records()
    # Apple does not publish an end date, so the shared derivation keeps
    # needs_review for every generation (no announced boundary to derive from).
    for record in by_id.values():
        assert record["lifecycle_status_at_review"] == "needs_review", record["id"]


def test_start_dates_are_the_apple_page_values_verbatim():
    _, by_id = _records()
    assert by_id["APPLE-MACOS-15-SEQUOIA"]["standard_support"]["start_date"] == "2024-09-16"
    assert by_id["APPLE-MACOS-14-SONOMA"]["standard_support"]["start_date"] == "2023-09-26"
    assert by_id["APPLE-MACOS-13-VENTURA"]["standard_support"]["start_date"] == "2022-10-24"
    assert by_id["APPLE-MACOS-12-MONTEREY"]["standard_support"]["start_date"] == "2021-10-25"


def test_observed_last_patch_dates_are_not_promoted_to_boundary_fields():
    """The observed last-security-update date is supplementary context, not EOL."""
    _, by_id = _records()
    for record in by_id.values():
        boundary_values = {
            record["standard_support"]["end_date"],
            record["extended_support"]["end_date"],
        }
        boundary_values.update(
            item["date"]
            for item in record["standard_support"]["reported_end_dates"]
        )
        # The observed last-patch dates must not appear as boundary values.
        for observed_date in ("2026-11-09", "2026-08-06", "2025-08-20", "2024-07-29"):
            assert observed_date not in boundary_values, (
                f"{record['id']}: observed date {observed_date} must not be a boundary"
            )
        # But they should be mentioned in the conditions as supplementary context.
        conditions = "\n".join(record["standard_support"]["conditions"])
        assert "does not publish a fixed end-of-support date" in conditions, record["id"]


def test_select_exact_record_separates_the_four_generations():
    _, by_id = _records()
    records = list(by_id.values())
    full = {
        "vendor": "Apple Inc.",
        "name": "macOS 14 (Sonoma)",
        "version": "14",
        "edition": "Desktop",
        "channel": "current",
    }
    assert select_exact_record(records, full)["id"] == "APPLE-MACOS-14-SONOMA"
    partial = {"vendor": "Apple Inc.", "name": "macOS 14 (Sonoma)"}
    assert select_exact_record(records, partial) is None
    wrong_version = dict(full, version="15")
    assert select_exact_record(records, wrong_version) is None


def test_source_evidence_uses_apple_publisher_and_https_urls():
    _, by_id = _records()
    for record in by_id.values():
        sources = record["source_evidence"]
        assert len(sources) >= 1, record["id"]
        for source in sources:
            assert source["publisher"] == "Apple Inc.", record["id"]
            assert source["url"].startswith("https://support.apple.com/"), record["id"]
            assert source["retrieved_at"] == "2026-11-10", record["id"]


def test_sibling_coverage_files_scope_macos_to_this_batch():
    """The four earlier coverage files must name this batch, not claim total absence."""
    for coverage_path in (IOT_COVERAGE, UBUNTU_COVERAGE, SERVER_COVERAGE, DEBIAN_COVERAGE):
        text = coverage_path.read_text(encoding="utf-8")
        assert "macos.v1.yaml" in text, coverage_path.name
        assert "macOS 15 Sequoia" in text, coverage_path.name
        # The old total-absence wording must be gone.
        assert "macOS generations and Apple security-release timelines." not in text, (
            f"{coverage_path.name}: stale total-absence macOS gap entry"
        )


def test_macos_coverage_file_names_older_generations_as_not_represented():
    text = MACOS_COVERAGE.read_text(encoding="utf-8")
    assert "macOS 11 Big Sur" in text
    assert "macOS 10.15 Catalina" in text
    assert "macOS Server" in text


def test_gate_validates_the_batch_and_names_it_in_findings(tmp_path):
    """A corrupted macOS boundary must fail the gate with the batch name."""
    import shutil

    target = tmp_path / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    for name in (
        "macos.v1.yaml",
        "macos_coverage.v1.yaml",
        "windows_iot_ltsc.v1.yaml",
        "coverage.v1.yaml",
        "ubuntu_lts.v1.yaml",
        "ubuntu_lts_coverage.v1.yaml",
        "windows_server_2012r2_2016.v1.yaml",
        "windows_server_2012r2_2016_coverage.v1.yaml",
        "debian_stable_oldstable.v1.yaml",
        "debian_stable_oldstable_coverage.v1.yaml",
    ):
        shutil.copy(ROOT / "knowledge" / "os_lifecycle" / name, target / name)
    bad = target / "macos.v1.yaml"
    data = load_yaml_text(bad.read_text(encoding="utf-8"), source=str(bad))
    data["records"][0]["standard_support"]["end_date"] = "not-a-date"
    bad.write_text(
        __import__("yaml").safe_dump(data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    findings = validate_os_lifecycle(root=tmp_path)
    macos_findings = [f for f in findings if "macos.v1.yaml" in f[2]]
    assert macos_findings, "gate did not report any finding for the corrupted macOS batch"
    assert any("OS_LIFECYCLE_DATE" in f[1] for f in macos_findings), findings
