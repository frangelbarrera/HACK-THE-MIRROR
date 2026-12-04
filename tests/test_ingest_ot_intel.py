import pytest

from scripts.ingest_ot_intel import _validate_reviewed_at, normalize_cve, normalize_kev


def test_reviewed_at_requires_canonical_iso_date():
    assert _validate_reviewed_at("2026-10-29") == "2026-10-29"
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        _validate_reviewed_at("not-a-date")
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        _validate_reviewed_at("2026-2-9")


def test_normalize_cve_json5_preserves_product_versions_and_provenance():
    source = {
        "cveMetadata": {
            "cveId": "CVE-2025-12345",
            "datePublished": "2025-01-01T00:00:00Z",
            "dateUpdated": "2025-01-02T00:00:00Z",
        },
        "containers": {
            "cna": {
                "title": "Example industrial software issue",
                "descriptions": [{"lang": "en", "value": "Example only."}],
                "affected": [{
                    "vendor": "Example",
                    "product": "Controller",
                    "versions": [{"version": "1.0", "status": "affected"}],
                }],
                "references": [{"url": "https://vendor.example/advisory"}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-20"}]}],
            }
        },
    }
    result = normalize_cve(source, "2026-10-29")
    assert result["cve_id"] == "CVE-2025-12345"
    assert result["affected_products"][0]["versions"][0]["version"] == "1.0"
    assert result["references"] == ["https://vendor.example/advisory"]
    assert result["execution_policy"]["automatic_device_actions"] is False


def test_normalize_cve_rejects_non_cve_input():
    with pytest.raises(ValueError):
        normalize_cve({"cveMetadata": {"cveId": "not-a-cve"}}, "2026-10-29")


def test_normalize_kev_keeps_catalog_fact_and_dates():
    result = normalize_kev({
        "catalogVersion": "2026.10",
        "dateReleased": "2026-10-29T00:00:00Z",
        "vulnerabilities": [{
            "cveID": "CVE-2024-12345",
            "vendorProject": "Example",
            "product": "PLC",
            "dateAdded": "2026-01-01",
            "dueDate": "2026-02-01",
            "knownRansomwareCampaignUse": "Unknown",
        }],
    }, "2026-10-29")
    assert result["count"] == 1
    assert result["vulnerabilities"][0]["cve_id"] == "CVE-2024-12345"
    assert result["vulnerabilities"][0]["known_ransomware_use"] == "Unknown"


def test_normalize_kev_rejects_unexpected_shape():
    with pytest.raises(ValueError):
        normalize_kev({"items": []}, "2026-10-29")
