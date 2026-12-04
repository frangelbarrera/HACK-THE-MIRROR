from pathlib import Path

from engine.strict_yaml import load_yaml_text
from scripts import review_knowledge


def test_new_cisa_advisories_are_candidates_not_confirmed_vulnerabilities():
    path = Path(__file__).resolve().parents[1] / "knowledge" / "intelligence" / "advisories.yaml"
    data = load_yaml_text(path.read_text(encoding="utf-8"), source=str(path))
    assert data["advisories"]
    assert all(item["automatic_applicability"] is False for item in data["advisories"])
    candidates = [item for item in data["advisories"] if item["id"] not in {"ICSA-26-295-09", "ICSA-26-295-13"}]
    assert all(item["applicability_status"] == "UNKNOWN" for item in candidates)
    assert all(item["version_matrix_status"] == "PENDING_VENDOR_VALIDATION" for item in candidates)
    siemens = next(item for item in data["advisories"] if item["id"] == "ICSA-26-295-09")
    assert siemens["applicability_status"] == "POTENTIALLY_AFFECTED"
    assert siemens["version_matrix_status"] == "VERIFIED"
    wincc = next(item for item in data["advisories"] if item["id"] == "ICSA-26-295-13")
    assert wincc["applicability_status"] == "POTENTIALLY_AFFECTED"
    assert wincc["version_matrix_status"] == "VERIFIED"


def test_reviewer_blocks_automatic_applicability_without_verified_version_matrix(tmp_path, monkeypatch):
    monkeypatch.setattr(review_knowledge, "INTEL_DIR", tmp_path)
    monkeypatch.setattr(review_knowledge, "ROOT", tmp_path)
    (tmp_path / "products.yaml").write_text(
        "families:\n  - id: TEST-FAMILY\n", encoding="utf-8"
    )
    (tmp_path / "advisories.yaml").write_text(
        "schema_version: 1\nadvisories:\n"
        "  - id: ICSA-26-244-01\n"
        "    title: Test advisory\n"
        "    published_at: '2026-09-01'\n"
        "    product_family_id: TEST-FAMILY\n"
        "    source_ids: [CISA-ICS]\n"
        "    source_url: https://example.invalid/advisory\n"
        "    cve_ids: []\n"
        "    applicability_status: UNKNOWN\n"
        "    version_matrix_status: PENDING_VENDOR_VALIDATION\n"
        "    automatic_applicability: true\n",
        encoding="utf-8",
    )
    findings = []
    review_knowledge._advisory_reviewer(findings, {"CISA-ICS": {"url": "https://example.invalid"}})
    assert any(item.code == "ADVISORY_AUTO_UNVERIFIED" for item in findings)


def test_cisa_icsa_published_dates_are_distinct_from_vendor_advisory_dates():
    from pathlib import Path

    from engine.strict_yaml import load_yaml_text

    path = Path(__file__).resolve().parents[1] / "knowledge/intelligence/advisories.yaml"
    data = load_yaml_text(path.read_text(encoding="utf-8"))
    for advisory_id in ("ICSA-26-295-09", "ICSA-26-295-13"):
        item = next(row for row in data["advisories"] if row["id"] == advisory_id)
        assert item["published_at"] == "2026-10-22"
