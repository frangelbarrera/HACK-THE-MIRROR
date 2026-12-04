"""Source-reconciliation regression guards for four reviewed CVE records."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from engine.strict_yaml import load_yaml_text

ROOT = Path(__file__).resolve().parents[1]
CVE_DIR = ROOT / "knowledge" / "intelligence" / "vulnerabilities"


def _record(cve_id: str) -> dict[str, Any]:
    path = CVE_DIR / f"{cve_id}.yaml"
    parsed = load_yaml_text(path.read_text(encoding="utf-8"), source=str(path))
    assert isinstance(parsed, dict)
    return parsed


def test_cve_2021_22681_preserves_vendor_and_nvd_assessments():
    record = _record("CVE-2021-22681")
    scores = record["source_scores"]
    assert scores["vendor_cvss_v3_1"] == 10.0
    assert scores["nvd_cvss_v3_1"] == 9.8
    assert "/S:C/" in scores["vendor_cvss_v3_1_vector"]
    assert "/S:U/" in scores["nvd_cvss_v3_1_vector"]
    assert record["source_classifications"]["nvd"]["cwe"] == "CWE-522"

    controller_row = next(
        row for row in record["affected_products"]
        if row["product"] == "Logix controller families"
    )
    models = controller_row["models"]
    assert "DriveLogix 5730" in models
    assert "FlexLogix 1794-L34" in models
    # PN1550 V1.6 is the primary product matrix; the NVD-only name difference
    # is documented as a caveat instead of being silently merged into it.
    assert "DriveLogix 5560" not in models
    assert any("NVD description also names DriveLogix 5560" in caveat
               for caveat in record["review"]["caveats"])


def test_cve_2025_40943_keeps_pc3_v4_scope_and_excludes_rh_variants():
    record = _record("CVE-2025-40943")
    pc3 = next(
        row for row in record["affected_products"]
        if row["product"] == "SIMATIC ET 200SP Open Controller CPU 1515SP PC3 V4 CPUs"
    )
    assert pc3["affected_versions"] == "All versions"
    assert pc3["fixed_version"] is None
    assert record["vendor_advisory"]["current_revision"] == "1.3"
    assert record["review"]["status"] == "primary_source_cross_checked_partial_product_matrix"
    assert record["review"]["confidence"] == "medium"
    assert any("Revision V1.1 removed S7-1500 R/H CPU variants" in caveat
               for caveat in record["review"]["caveats"])


def test_cve_2025_9066_preserves_both_source_cwe_classifications():
    record = _record("CVE-2025-9066")
    classifications = record["source_classifications"]
    assert classifications["vendor_advisory"]["cwe"] == "CWE-611"
    assert classifications["nvd"]["cwe"] == "CWE-20"
    product = record["affected_products"][0]
    assert product["affected_versions"] == "Version 14 and prior"
    assert "BF30506" in product["corrected_versions"][0]
    assert "V14.103" in product["corrected_versions"][1]
    assert len(product["catalog_numbers"]) == 5


def test_cve_2026_11317_does_not_infer_catalog_firmware_pairings():
    record = _record("CVE-2026-11317")
    applicability = record["firmware_applicability"]
    assert len(applicability["affected_thresholds_as_published"]) == 3
    assert len(applicability["corrected_versions_as_published"]) == 4
    assert len(applicability["catalog_number_patterns_as_published"]) == 7
    assert applicability["mapping_status"] == "requires_exact_vendor_table_lookup"
    assert "Do not infer those pairings" in applicability["caveat"]
    assert record["review"]["status"] == "primary_source_cross_checked_with_mapping_caveat"
    assert record["review"]["confidence"] == "medium"
    assert record.get("automatic_applicability") is not True
