"""Regression coverage for vendor-scoped CVE product/firmware mappings."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from twin.strict_yaml import load_yaml_text

ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE = ROOT / "knowledge" / "intelligence" / "vulnerabilities"


def _record(filename: str) -> dict[str, Any]:
    path = KNOWLEDGE / filename
    parsed = load_yaml_text(path.read_text(encoding="utf-8"), source=path.name)
    assert isinstance(parsed, dict)
    return parsed


def test_siemens_cpu_1511_mappings_preserve_exact_order_numbers_and_thresholds():
    record = _record("CVE-2025-40943.yaml")
    mapping_block = record["verified_product_firmware_mappings"]
    mappings = mapping_block["mappings"]

    assert mapping_block["source_revision"] == "V1.3, last updated 2026-05-12"
    assert mapping_block["source_url"] == (
        "https://cert-portal.siemens.com/productcert/html/ssa-452276.html"
    )
    assert len(mappings) == 14
    by_catalog = {item["catalog_number"]: item for item in mappings}
    assert len(by_catalog) == len(mappings)

    # No published fix is recorded for this exact MLFB.
    no_fix = by_catalog["6ES7511-1AK00-0AB0"]
    assert no_fix["affected_versions"] == "All versions"
    assert no_fix["fixed_version"] is None
    assert no_fix["mapping_status"] == "explicitly_published_no_fix"

    # Distinct MLFBs in the same product line retain their different thresholds.
    v2 = by_catalog["6ES7511-1AK01-0AB0"]
    assert v2["affected_versions"] == "All versions < V2.9.9"
    assert v2["fixed_version"] == "V2.9.9 or later"
    assert v2["mapping_status"] == "explicitly_published"

    v4 = by_catalog["6ES7511-1AL03-0AB0"]
    assert v4["affected_versions"] == "All versions < V4.1.2"
    assert v4["fixed_version"] == "V4.1.2 or later"
    assert v4["mapping_status"] == "explicitly_published"

    # The curated sub-matrix remains narrow: it must not silently become a
    # family-wide assertion about unlisted S7-1500 CPUs or R/H variants.
    assert all(item["product"].startswith("SIMATIC S7-1500 CPU 1511") for item in mappings)
    assert not any("R/H" in item["product"] for item in mappings)
    assert any(
        "do not infer family-wide applicability" in item
        for item in record["applicability_requirements"]
    )


def test_rockwell_sd1772_keeps_combined_thresholds_unpaired_with_catalog_patterns():
    record = _record("CVE-2026-11317.yaml")
    applicability = record["firmware_applicability"]

    patterns = applicability["catalog_number_patterns_as_published"]
    thresholds = applicability["affected_thresholds_as_published"]
    fixes = applicability["corrected_versions_as_published"]
    assert len(patterns) == 7
    assert len(thresholds) == 3
    assert len(fixes) == 4
    assert applicability["mapping_status"] == "requires_exact_vendor_table_lookup"

    # The source publishes grouped lists, not a per-catalog association table.
    # A future source-backed mapping may add one; this record must not fabricate
    # one by zipping lists or assigning thresholds by list position.
    assert "catalog_number_firmware_mappings" not in applicability
    assert "catalog_number" not in applicability
    assert "firmware_branch_by_catalog" not in applicability
    caveat = applicability["caveat"].casefold()
    assert "combined product row" in caveat
    assert "does not explicitly pair" in caveat
    assert "do not infer" in caveat
    assert any(
        "before setting the twin posture flag" in item.casefold()
        for item in record["applicability_requirements"]
    )
