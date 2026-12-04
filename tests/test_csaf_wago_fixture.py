from __future__ import annotations

from pathlib import Path

from knowledge.csaf import import_csaf_document, load_csaf_json

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "csaf"


def test_complete_cisa_wago_advisory_preserves_product_groups_and_relationships():
    source = load_csaf_json(FIXTURE_DIR / "icsa-26-085-01.json")
    imported = import_csaf_document(source)

    assert imported["advisory_id"] == "ICSA-26-085-01"
    assert imported["publisher"]["name"] == "CISA"
    assert imported["source_document"] == source
    assert imported["integrity"] == {
        "product_count": 85,
        "product_group_count": 2,
        "relationship_count": 48,
        "vulnerability_count": 1,
    }
    assert imported["import_policy"]["automatic_applicability"] is False

    groups = {item["group_id"]: item for item in imported["product_groups"]}
    assert len(groups["CSAFGID-0001"]["product_ids"]) == 32
    assert groups["CSAFGID-0001"]["source"]["summary"] == "Affected products"
    assert len(groups["CSAFGID-0002"]["product_ids"]) == 16
    assert groups["CSAFGID-0002"]["source"]["summary"] == "Fixed products"

    assert {item["category"] for item in imported["relationships"]} == {"installed_on"}
    assert len(imported["relationships"]) == 48
    relationship_products = {item["product_id"]: item for item in imported["products"]}
    assert relationship_products["CSAFPID-0038"]["product_identification_helper"] == {
        "model_numbers": ["852-1812"]
    }

    vulnerability = imported["vulnerabilities"][0]
    assert vulnerability["cve"] == "CVE-2026-3587"
    assert len(vulnerability["product_status"]["known_affected"]) == 32
    assert len(vulnerability["product_status"]["fixed"]) == 16
    assert vulnerability["scores"][0]["cvss_v3"]["version"] == "3.1"
    assert vulnerability["scores"][0]["cvss_v3"]["baseScore"] == 10
    assert vulnerability["remediations"][0]["group_ids"] == ["CSAFGID-0001"]
