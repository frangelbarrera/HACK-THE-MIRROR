"""Focused regression tests for the Debian stable/oldstable lifecycle records.

These tests validate the Debian 13 (trixie) and Debian 12 (bookworm) records
directly and reuse the vendor-neutral shared helpers
(``lifecycle_status_at``, ``select_exact_record``).

The repository-wide ``review_knowledge`` lifecycle gate validates every batch
registered in ``scripts.os_lifecycle.LIFECYCLE_BATCHES`` under its per-batch
publisher and source URL prefixes, and fails closed on unregistered lifecycle
files. This module pins the registry entry for this batch with an explicit
test so the coverage claim can be neither silently narrowed nor silently
widened, and it pins that the three earlier coverage files scope their Debian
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
DEBIAN_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "debian_stable_oldstable.v1.yaml"
DEBIAN_COVERAGE = (
    ROOT / "knowledge" / "os_lifecycle" / "debian_stable_oldstable_coverage.v1.yaml"
)
IOT_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "coverage.v1.yaml"
UBUNTU_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts_coverage.v1.yaml"
SERVER_COVERAGE = (
    ROOT / "knowledge" / "os_lifecycle" / "windows_server_2012r2_2016_coverage.v1.yaml"
)
LIFECYCLE_DIR = ROOT / "knowledge" / "os_lifecycle"
REVIEW_DATE = "2026-11-08"
RELEASES_URL = "https://www.debian.org/releases/"


def _records():
    catalog = load_yaml_text(
        DEBIAN_CATALOG.read_text(encoding="utf-8"), source=str(DEBIAN_CATALOG)
    )
    return catalog, {record["id"]: record for record in catalog["records"]}


def test_debian_batch_is_registered_with_debian_publisher():
    """Pin the registry entry so the batch cannot silently leave the gate."""
    batch = LIFECYCLE_BATCHES[3]
    assert batch["lifecycle_path"] == Path("knowledge/os_lifecycle/debian_stable_oldstable.v1.yaml")
    assert batch["coverage_path"] == Path(
        "knowledge/os_lifecycle/debian_stable_oldstable_coverage.v1.yaml"
    )
    assert batch["publisher"] == "Debian"
    assert batch["url_prefixes"] == (
        "https://www.debian.org/",
        "https://wiki.debian.org/",
    )


def test_records_pin_exact_release_identities():
    """One record per exact release/suite-role; nothing inferred from family."""
    catalog, by_id = _records()
    assert catalog["reviewed_at"] == REVIEW_DATE
    assert set(by_id) == {"DEBIAN-13-TRIXIE-STABLE", "DEBIAN-12-BOOKWORM-OLDSTABLE"}
    assert by_id["DEBIAN-13-TRIXIE-STABLE"]["product"] == {
        "vendor": "Debian",
        "name": "Debian 13 (Trixie)",
        "version": "13",
        "edition": "Distribution",
        "channel": "stable",
        "build": "UNKNOWN",
        "architecture": "UNKNOWN",
    }
    assert by_id["DEBIAN-12-BOOKWORM-OLDSTABLE"]["product"] == {
        "vendor": "Debian",
        "name": "Debian 12 (Bookworm)",
        "version": "12",
        "edition": "Distribution",
        "channel": "oldstable",
        "build": "UNKNOWN",
        "architecture": "UNKNOWN",
    }


def test_recorded_status_matches_the_shared_derivation():
    """The gate derives status from recorded dates; the records must agree."""
    for record in _records()[1].values():
        derived = lifecycle_status_at(record, REVIEW_DATE)
        assert derived == record["lifecycle_status_at_review"], record["id"]
    _, by_id = _records()
    # 2026-11-08 is inside the published standard window of trixie.
    assert by_id["DEBIAN-13-TRIXIE-STABLE"]["lifecycle_status_at_review"] == "mainstream_support"
    # Bookworm LTS is active, but Debian's wiki and handover announcement
    # disagree on the exact start date, so the shared derivation keeps needs_review.
    assert by_id["DEBIAN-12-BOOKWORM-OLDSTABLE"]["lifecycle_status_at_review"] == "needs_review"


def test_boundaries_are_the_page_table_values_verbatim():
    _, by_id = _records()
    trixie = by_id["DEBIAN-13-TRIXIE-STABLE"]
    bookworm = by_id["DEBIAN-12-BOOKWORM-OLDSTABLE"]
    assert trixie["standard_support"]["start_date"] == "2025-08-09"
    assert trixie["standard_support"]["end_date"] == "2028-08-09"
    assert trixie["extended_support"]["start_date"] == "UNKNOWN"
    assert trixie["extended_support"]["end_date"] == "2030-06-30"
    assert bookworm["standard_support"]["start_date"] == "2023-06-10"
    assert bookworm["standard_support"]["end_date"] == "2026-07-11"
    assert bookworm["extended_support"]["status"] == "available"
    assert bookworm["extended_support"]["start_date"] == "NEEDS_REVIEW"
    assert bookworm["extended_support"]["end_date"] == "2028-06-30"

    for record in (trixie, bookworm):
        assert record["standard_support"]["reported_end_dates"] == []
        assert record["extended_support"]["reported_end_dates"] == []
        conditions = "\n".join(
            record["standard_support"]["conditions"]
            + record["extended_support"]["conditions"]
        )
        for fragment in (
            "End of Life (EOL)",
            "End of LTS",
            "End of ELTS",
            "Last Modified",
            "under third-party paid extended LTS support",
        ):
            assert fragment in conditions, (record["id"], fragment)

    assert {
        (item["date"], item["source_url"])
        for item in bookworm["extended_support"]["reported_start_dates"]
    } == {
        ("2026-06-11", "https://wiki.debian.org/LTS/Bookworm"),
        ("2026-07-12", "https://www.debian.org/News/2026/20260712"),
    }
    assert 'Status "Current stable release"' in "\n".join(
        trixie["standard_support"]["conditions"]
    )
    assert 'Status "Current oldstable release"' in "\n".join(
        bookworm["standard_support"]["conditions"]
    )


def test_elts_dates_stay_program_conditions_not_boundary_fields():
    """The ELTS column values must not be normalized into boundary fields."""
    _, by_id = _records()
    elts_by_id = {
        "DEBIAN-13-TRIXIE-STABLE": "2035-06-30",
        "DEBIAN-12-BOOKWORM-OLDSTABLE": "2033-06-30",
    }
    for record_id, elts_date in elts_by_id.items():
        record = by_id[record_id]
        boundary_values = {
            record["standard_support"]["end_date"],
            record["extended_support"]["end_date"],
        }
        boundary_values.update(
            item["date"] for item in record["extended_support"]["reported_end_dates"]
        )
        assert elts_date not in boundary_values, record_id
        conditions = "\n".join(record["extended_support"]["conditions"])
        assert elts_date in conditions, record_id
        assert "not normalized" in conditions or "not\n      normalized" in conditions


def test_page_divergences_are_preserved_without_reconciliation():
    """Prose versus table wording stays verbatim; nothing is silently unified."""
    _, by_id = _records()
    trixie_conditions = "\n".join(
        _records()[1]["DEBIAN-13-TRIXIE-STABLE"]["standard_support"]["conditions"]
    )
    assert "initially released as version 13.0" in trixie_conditions
    assert "version 13.7" in trixie_conditions
    assert by_id["DEBIAN-13-TRIXIE-STABLE"]["product"]["version"] == "13"
    bookworm_conditions = "\n".join(
        by_id["DEBIAN-12-BOOKWORM-OLDSTABLE"]["standard_support"]["conditions"]
    )
    assert "2026-11-08" in bookworm_conditions
    assert "2026-07-11" in bookworm_conditions
    assert "under LTS support" in bookworm_conditions


def test_select_exact_record_separates_the_two_releases():
    _, by_id = _records()
    records = list(by_id.values())
    full = {"vendor": "Debian", "name": "Debian 12 (Bookworm)", "version": "12",
            "edition": "Distribution", "channel": "oldstable"}
    assert select_exact_record(records, full)["id"] == "DEBIAN-12-BOOKWORM-OLDSTABLE"
    partial = {"vendor": "Debian", "name": "Debian 12 (Bookworm)"}
    assert select_exact_record(records, partial) is None
    wrong_channel = dict(full, channel="stable")
    assert select_exact_record(records, wrong_channel) is None


def test_gate_validates_the_batch_and_names_it_in_findings(tmp_path):
    """A corrupted Debian boundary must fail the gate with the batch name."""
    target = tmp_path / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    for path in sorted(LIFECYCLE_DIR.glob("*.v1.yaml")):
        (target / path.name).write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    assert validate_os_lifecycle(tmp_path) == []
    catalog_path = target / DEBIAN_CATALOG.name
    catalog_path.write_text(
        catalog_path.read_text(encoding="utf-8").replace(
            "end_date: '2028-08-09'", "end_date: not-a-date"
        ),
        encoding="utf-8",
    )
    findings = validate_os_lifecycle(tmp_path)
    assert any(
        code == "OS_LIFECYCLE_DATE" and "debian_stable_oldstable.v1.yaml" in message
        for _level, code, message in findings
    )


def test_gate_rejects_non_debian_publisher_in_this_batch(tmp_path):
    """The batch's sources must stay under the Debian publisher and prefix."""
    target = tmp_path / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    for path in sorted(LIFECYCLE_DIR.glob("*.v1.yaml")):
        (target / path.name).write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    catalog_path = target / DEBIAN_CATALOG.name
    catalog_path.write_text(
        catalog_path.read_text(encoding="utf-8").replace(
            "publisher: Debian", "publisher: Microsoft"
        ),
        encoding="utf-8",
    )
    findings = validate_os_lifecycle(tmp_path)
    assert any(
        code == "OS_LIFECYCLE_PUBLISHER" and "debian_stable_oldstable.v1.yaml" in message
        for _level, code, message in findings
    )


def test_sibling_batch_coverage_files_acknowledge_this_batch():
    """Pin cross-batch coverage consistency in both directions.

    When this batch lands, the three earlier coverage files must no longer
    list Debian stable/oldstable as entirely unrepresented; their gap items
    must name this batch file and the exact releases covered, so no pair of
    coverage files contradicts another (documentation-consistency class).
    """
    for coverage_path, sibling_name in (
        (UBUNTU_COVERAGE, "ubuntu_lts_coverage.v1.yaml"),
        (IOT_COVERAGE, "coverage.v1.yaml"),
        (SERVER_COVERAGE, "windows_server_2012r2_2016_coverage.v1.yaml"),
    ):
        coverage = load_yaml_text(
            coverage_path.read_text(encoding="utf-8"), source=str(coverage_path)
        )
        gaps = [item for item in coverage["not_yet_represented"] if "Debian" in item]
        assert gaps, f"{sibling_name} must keep a Debian gap item"
        text = "\n".join(gaps)
        assert "debian_stable_oldstable.v1.yaml" in text, sibling_name
        for scope in ("trixie", "bookworm"):
            assert scope in text, (sibling_name, scope)


def test_debian_coverage_partner_matches_the_catalog():
    catalog, _ = _records()
    coverage = load_yaml_text(
        DEBIAN_COVERAGE.read_text(encoding="utf-8"), source=str(DEBIAN_COVERAGE)
    )
    assert coverage["record_file"] == DEBIAN_CATALOG.name
    assert coverage["exhaustive_claim"] is False
    assert {item["record_id"] for item in coverage["covered_records"]} == set(catalog_ids(catalog))


def catalog_ids(catalog):
    return {record["id"] for record in catalog["records"]}


def test_bookworm_conflicting_lts_start_dates_fail_closed_when_selected(tmp_path):
    target = tmp_path / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    for path in sorted(LIFECYCLE_DIR.glob("*.v1.yaml")):
        (target / path.name).write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    debian_path = target / DEBIAN_CATALOG.name
    original = debian_path.read_text(encoding="utf-8")
    modified = original.replace(
        "    start_date: NEEDS_REVIEW\n    end_date: '2028-06-30'",
        "    start_date: '2026-07-12'\n    end_date: '2028-06-30'",
    )
    assert modified != original
    debian_path.write_text(modified, encoding="utf-8")
    findings = validate_os_lifecycle(tmp_path)
    assert any(
        code == "OS_LIFECYCLE_START_DATE_CONFLICT"
        and "records[1].extended_support" in message
        for _level, code, message in findings
    )
