from __future__ import annotations

from pathlib import Path

from knowledge.csaf import import_csaf_document, load_csaf_json

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "csaf"


def test_complete_cisa_hms_networks_advisory_is_preserved_and_indexed():
    source = load_csaf_json(FIXTURE_DIR / "icsa-26-293-01.json")
    imported = import_csaf_document(source)

    expected_cves = {
        "CVE-2026-109576",
        "CVE-2026-101103",
        "CVE-2026-94188",
        "CVE-2026-103672",
        "CVE-2026-110322",
        "CVE-2026-105960",
    }
    expected_products = {"CSAFPID-0001", "CSAFPID-0002"}

    assert imported["advisory_id"] == "ICSA-26-293-01"
    assert imported["publisher"]["name"] == "CISA"
    assert imported["source_document"] == source
    assert imported["integrity"]["product_count"] == 2
    assert imported["integrity"]["vulnerability_count"] == len(expected_cves)
    assert {item["cve"] for item in imported["vulnerabilities"]} == expected_cves
    assert imported["import_policy"]["automatic_applicability"] is False

    products = {item["product_id"]: item for item in imported["products"]}
    assert products["CSAFPID-0001"]["branch_path"][-1]["name"] == "<=5.1.2.1151"
    assert products["CSAFPID-0002"]["branch_path"][-1]["name"] == "<=5.1.2"

    for vulnerability in imported["vulnerabilities"]:
        assert set(vulnerability["product_status"]["known_affected"]) == expected_products
        assert vulnerability["scores"][0]["cvss_v3"]["version"] == "3.1"
        remediation_products = {
            product_id
            for remediation in vulnerability["remediations"]
            for product_id in remediation.get("product_ids", [])
        }
        assert remediation_products == expected_products
