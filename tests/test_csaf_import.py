from __future__ import annotations

import json
from pathlib import Path

import pytest

from knowledge.csaf import (
    CSAFImportError,
    import_csaf_document,
    load_csaf_json,
    serialize_csaf_import,
)
from scripts.import_csaf import main


def sample_csaf() -> dict:
    status_ids = [
        "PID-FA", "PID-FF", "PID-FIX", "PID-KA", "PID-KNA",
        "PID-LA", "PID-REC", "PID-UI", "PID-KNF",
    ]
    return {
        "$schema": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "publisher": {
                "category": "vendor", "name": "Example Industrial",
                "namespace": "https://example.invalid/security",
            },
            "title": "Example industrial controller advisory",
            "tracking": {
                "id": "EXAMPLE-OT-2026-001", "status": "final", "version": "2.1",
                "initial_release_date": "2026-01-01T00:00:00Z",
                "current_release_date": "2026-02-01T00:00:00Z",
                "revision_history": [
                    {"date": "2026-01-01T00:00:00Z", "number": "1.0", "summary": "Initial release"},
                    {"date": "2026-02-01T00:00:00Z", "number": "2.1", "summary": "Product matrix updated"},
                ],
                "aliases": ["EX-OT-1"],
                "generator": {"engine": {"name": "Example generator", "version": "1.0"}},
            },
            "notes": [{"category": "summary", "text": "Document-level note"}],
            "references": [{"category": "self", "summary": "Advisory", "url": "https://example.invalid/a"}],
        },
        "product_tree": {
            "branches": [{
                "category": "vendor", "name": "Example Industrial",
                "branches": [{
                    "category": "product_name", "name": "Controller",
                    "branches": [{
                        "category": "product_version", "name": "3.2",
                        "product": {
                            "name": "Controller 3.2", "product_id": "PID-BRANCH",
                            "product_identification_helper": {
                                "model_numbers": ["CTRL-3000"], "skus": ["SKU-3000"],
                            },
                        },
                    }],
                }],
            }],
            "full_product_names": [
                {"product_id": product_id, "name": f"Product {product_id}"}
                for product_id in status_ids
            ],
            "product_groups": [{
                "group_id": "GID-ALL", "product_ids": ["PID-KA", "PID-UI"], "name": "Affected set",
            }],
            "relationships": [{
                "category": "installed_on",
                "full_product_name": {"product_id": "PID-REL", "name": "Controller component"},
                "product_reference": "PID-FA",
                "relates_to_product_reference": "PID-BRANCH",
            }],
        },
        "vulnerabilities": [{
            "cve": "CVE-2026-12345",
            "ids": [{"system_name": "Example", "text": "EX-OT-CVE-1"}],
            "title": "Input validation issue",
            "cwe": {"id": "CWE-20", "name": "Improper Input Validation"},
            "acknowledgments": [{"names": ["Security Researcher"]}],
            "involvements": [{"party": "coordinator", "status": "completed"}],
            "product_status": {
                "first_affected": ["PID-FA"], "first_fixed": ["PID-FF"],
                "fixed": ["PID-FIX"], "known_affected": ["PID-KA"],
                "known_not_affected": ["PID-KNA"], "last_affected": ["PID-LA"],
                "recommended": ["PID-REC"], "under_investigation": ["PID-UI"],
                "known_not_fixed": ["PID-KNF"],
            },
            "scores": [{
                "products": ["PID-KA"],
                "cvss_v3": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": 9.8, "baseSeverity": "CRITICAL",
                },
            }],
            "notes": [{"category": "description", "text": "Vulnerability description"}],
            "references": [{"category": "external", "summary": "Vendor reference", "url": "https://example.invalid/ref"}],
            "remediations": [{
                "category": "vendor_fix", "details": "Install the vendor update",
                "product_ids": ["PID-KA"], "group_ids": ["GID-ALL"],
                "url": "https://example.invalid/fix",
            }],
            "threats": [{
                "category": "exploit_status", "details": "No public exploit information supplied",
                "product_ids": ["PID-UI"], "group_ids": ["GID-ALL"],
            }],
            "flags": [{"label": "component_not_present", "product_ids": ["PID-KNA"]}],
            "discovery_date": "2025-12-01T00:00:00Z",
            "release_date": "2026-01-01T00:00:00Z",
            "vendor_extension": {"untouched": True},
        }],
        "x-vendor-extension": {"preserve": ["this", "entire", "block"]},
    }


def test_complete_source_document_tracking_and_extensions_are_preserved():
    source = sample_csaf()
    imported = import_csaf_document(source)
    assert imported["source_document"] == source
    assert imported["document"] == source["document"]
    assert imported["tracking"] == source["document"]["tracking"]
    assert imported["tracking"]["revision_history"] == source["document"]["tracking"]["revision_history"]
    assert imported["tracking"]["aliases"] == ["EX-OT-1"]
    assert imported["publisher"] == source["document"]["publisher"]


def test_nested_product_tree_helpers_groups_and_relationships_are_indexed():
    imported = import_csaf_document(sample_csaf())
    products = {item["product_id"]: item for item in imported["products"]}
    assert products["PID-BRANCH"]["branch_path"] == [
        {"category": "vendor", "name": "Example Industrial"},
        {"category": "product_name", "name": "Controller"},
        {"category": "product_version", "name": "3.2"},
    ]
    assert products["PID-BRANCH"]["product_identification_helper"]["model_numbers"] == ["CTRL-3000"]
    assert products["PID-KA"]["name"] == "Product PID-KA"
    assert products["PID-REL"]["name"] == "Controller component"
    assert imported["product_groups"][0]["group_id"] == "GID-ALL"
    assert imported["relationships"][0]["product_reference"] == "PID-FA"
    assert imported["integrity"] == {
        "product_count": 11, "product_group_count": 1,
        "relationship_count": 1, "vulnerability_count": 1,
    }


def test_standard_statuses_and_nonstandard_known_not_fixed_extension_are_preserved():
    imported = import_csaf_document(sample_csaf())
    vulnerability = imported["vulnerabilities"][0]
    assert vulnerability["product_status"] == sample_csaf()["vulnerabilities"][0]["product_status"]
    assert set(vulnerability["product_status_product_links"]) == {
        "first_affected", "first_fixed", "fixed", "known_affected",
        "known_not_affected", "last_affected", "recommended", "under_investigation",
    }
    assert vulnerability["product_status_extension_fields"] == ["known_not_fixed"]
    assert vulnerability["product_status_product_links"]["known_affected"][0]["product_id"] == "PID-KA"


def test_cve_cwe_scores_notes_references_remediations_threats_flags_are_retained():
    source_vuln = sample_csaf()["vulnerabilities"][0]
    imported_vuln = import_csaf_document(sample_csaf())["vulnerabilities"][0]
    for field in (
        "cve", "cwe", "acknowledgments", "involvements", "discovery_date", "release_date",
        "scores", "notes", "references", "remediations", "threats", "flags", "source",
    ):
        expected = source_vuln if field == "source" else source_vuln[field]
        assert imported_vuln[field] == expected


def test_product_status_never_becomes_asset_applicability():
    imported = import_csaf_document(sample_csaf())
    assert imported["import_policy"]["automatic_applicability"] is False
    assert imported["import_policy"]["product_status_is_preserved_not_interpreted_as_asset_finding"] is True
    assert "applicability_status" not in imported["vulnerabilities"][0]


@pytest.mark.parametrize("left,right,product_id", [
    ("known_affected", "known_not_affected", "PID-KA"),
    ("first_affected", "fixed", "PID-FA"),
    ("last_affected", "under_investigation", "PID-LA"),
    ("first_fixed", "known_affected", "PID-FF"),
])
def test_contradictory_status_groups_are_rejected(left, right, product_id):
    source = sample_csaf()
    source["vulnerabilities"][0]["product_status"][right] = [product_id]
    with pytest.raises(CSAFImportError, match="contradicts"):
        import_csaf_document(source)


def test_duplicate_product_ids_and_unresolved_product_status_refs_are_rejected():
    source = sample_csaf()
    source["product_tree"]["full_product_names"].append({"product_id": "PID-KA", "name": "Duplicate"})
    with pytest.raises(CSAFImportError, match="defined more than once"):
        import_csaf_document(source)
    source = sample_csaf()
    source["vulnerabilities"][0]["product_status"]["known_affected"] = ["PID-MISSING"]
    with pytest.raises(CSAFImportError, match="undefined product_id"):
        import_csaf_document(source)


def test_tracking_version_must_match_latest_revision_history_number():
    source = sample_csaf()
    history = source["document"]["tracking"]["revision_history"]
    history[-1]["number"] = "999"
    with pytest.raises(CSAFImportError, match="revision_history number"):
        import_csaf_document(source)
    # Restoring consistency imports cleanly.
    history[-1]["number"] = "2.1"
    assert import_csaf_document(source)["tracking"]["version"] == "2.1"


def test_group_ids_duplicates_and_members_are_validated():
    source = sample_csaf()
    source["product_tree"]["product_groups"].append(
        {"group_id": "GID-ALL", "product_ids": ["PID-KA"]}
    )
    with pytest.raises(CSAFImportError, match="defined more than once"):
        import_csaf_document(source)
    source = sample_csaf()
    source["product_tree"]["product_groups"][0]["product_ids"] = ["PID-MISSING"]
    with pytest.raises(CSAFImportError, match="undefined product_id"):
        import_csaf_document(source)
    source = sample_csaf()
    source["vulnerabilities"][0]["threats"][0]["group_ids"] = ["GID-MISSING"]
    with pytest.raises(CSAFImportError, match="undefined group_id"):
        import_csaf_document(source)


def test_relationship_references_and_cycles_are_rejected():
    source = sample_csaf()
    source["product_tree"]["relationships"][0]["product_reference"] = "PID-MISSING"
    with pytest.raises(CSAFImportError, match="undefined product_id"):
        import_csaf_document(source)
    source = sample_csaf()
    source["product_tree"]["relationships"] = [
        {"category": "installed_on", "full_product_name": {"product_id": "PID-R1", "name": "R1"},
         "product_reference": "PID-R2", "relates_to_product_reference": "PID-FA"},
        {"category": "installed_on", "full_product_name": {"product_id": "PID-R2", "name": "R2"},
         "product_reference": "PID-R1", "relates_to_product_reference": "PID-KA"},
    ]
    with pytest.raises(CSAFImportError, match="circular product relationship"):
        import_csaf_document(source)


def test_scores_remediations_threats_and_flags_product_refs_are_checked():
    for field, value in (
        ("scores", [{"products": ["PID-MISSING"]}]),
        ("remediations", [{"product_ids": ["PID-MISSING"]}]),
        ("threats", [{"product_ids": ["PID-MISSING"]}]),
        ("flags", [{"product_ids": ["PID-MISSING"]}]),
    ):
        source = sample_csaf()
        source["vulnerabilities"][0][field] = value
        with pytest.raises(CSAFImportError, match="undefined product_id"):
            import_csaf_document(source)


def test_invalid_document_shape_version_and_empty_revision_history_are_rejected():
    with pytest.raises(CSAFImportError, match="document is required"):
        import_csaf_document({})
    source = sample_csaf()
    source["document"]["csaf_version"] = "2.1"
    with pytest.raises(CSAFImportError, match="only CSAF 2.0 is supported"):
        import_csaf_document(source)
    source = sample_csaf()
    source["document"]["tracking"]["revision_history"] = []
    with pytest.raises(CSAFImportError, match="must not be empty"):
        import_csaf_document(source)


def test_security_advisory_requires_product_status():
    source = sample_csaf()
    del source["vulnerabilities"][0]["product_status"]
    with pytest.raises(CSAFImportError, match="required for csaf_security_advisory"):
        import_csaf_document(source)


def test_vex_requires_one_of_the_vex_product_statuses():
    source = sample_csaf()
    source["document"]["category"] = "csaf_vex"
    source["vulnerabilities"][0]["product_status"] = {
        "first_affected": ["PID-FA"],
        "first_fixed": ["PID-FF"],
    }
    with pytest.raises(CSAFImportError, match="must include a VEX status"):
        import_csaf_document(source)
    source["vulnerabilities"][0]["product_status"] = {"known_affected": ["PID-KA"]}
    assert import_csaf_document(source)["vulnerabilities"][0]["product_status"] == {
        "known_affected": ["PID-KA"]
    }


def test_recommended_status_may_overlap_affected_status():
    source = sample_csaf()
    source["vulnerabilities"][0]["product_status"]["recommended"] = ["PID-KA"]
    imported = import_csaf_document(source)
    assert imported["vulnerabilities"][0]["product_status"]["recommended"] == ["PID-KA"]


def test_duplicate_cvss_version_for_same_product_is_rejected():
    source = sample_csaf()
    source["vulnerabilities"][0]["scores"].append({
        "products": ["PID-KA"],
        "cvss_v3": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "baseScore": 3.5,
            "baseSeverity": "LOW",
        },
    })
    with pytest.raises(CSAFImportError, match="repeats cvss_v3 version 3.1"):
        import_csaf_document(source)


def test_serialization_is_deterministic_and_round_trips():
    first = serialize_csaf_import(import_csaf_document(sample_csaf()))
    second = serialize_csaf_import(import_csaf_document(sample_csaf()))
    assert first == second
    assert json.loads(first) == import_csaf_document(sample_csaf())
    assert first.endswith("\n")


def test_loader_rejects_duplicate_json_keys_and_non_finite_numbers(tmp_path):
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"document": {}, "document": {}}', encoding="utf-8")
    with pytest.raises(CSAFImportError, match="duplicate JSON object key"):
        load_csaf_json(duplicate)
    non_finite = tmp_path / "non-finite.json"
    non_finite.write_text('{"value": NaN}', encoding="utf-8")
    with pytest.raises(CSAFImportError, match="non-JSON numeric constant"):
        load_csaf_json(non_finite)


def test_cli_check_only_and_output_file(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")
    assert main([str(source), "--check-only"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "PASS"
    assert summary["automatic_applicability"] is False
    output = tmp_path / "nested" / "advisory.import.json"
    assert main([str(source), "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["advisory_id"] == "EXAMPLE-OT-2026-001"


def test_cli_does_not_allow_overwriting_input(tmp_path, capsys):
    source = tmp_path / "advisory.json"
    source.write_text(json.dumps(sample_csaf()), encoding="utf-8")
    assert main([str(source), "--output", str(source)]) == 1
    assert "must not overwrite" in capsys.readouterr().err


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "csaf"


@pytest.mark.parametrize(
    "filename,advisory_id,cve_id,expected_products",
    [
        ("siemens-ssa-377139-extract.json", "SSA-377139", "CVE-2026-44414", {"1", "17", "18", "19"}),
        ("siemens-ssa-591731-extract.json", "SSA-591731", "CVE-2026-63350", {"1", "52"}),
    ],
)
def test_real_vendor_csaf_extracts_import_without_losing_ot_identity(
    filename, advisory_id, cve_id, expected_products
):
    source = load_csaf_json(FIXTURE_DIR / filename)
    imported = import_csaf_document(source)

    assert imported["advisory_id"] == advisory_id
    assert imported["publisher"]["name"] == "Siemens ProductCERT"
    assert imported["tracking"]["revision_history"][0]["number"] == "1"
    assert imported["source_document"] == source
    assert imported["import_policy"]["automatic_applicability"] is False

    vulnerability = next(item for item in imported["vulnerabilities"] if item["cve"] == cve_id)
    assert set(vulnerability["product_status"]["known_affected"]) == expected_products
    assert set(vulnerability["product_status_product_links"]["known_affected"][i]["product_id"]
               for i in range(len(expected_products))) == expected_products
    remediation_ids = {
        product_id
        for remediation in vulnerability["remediations"]
        for product_id in remediation.get("product_ids", [])
    }
    assert expected_products <= remediation_ids
    assert vulnerability["scores"][0]["cvss_v3"]["version"] == "3.1"


def test_siemens_edge_extract_preserves_vendor_version_range_semantics():
    source = load_csaf_json(FIXTURE_DIR / "siemens-ssa-377139-extract.json")
    imported = import_csaf_document(source)
    products = {item["product_id"]: item for item in imported["products"]}

    assert products["1"]["branch_path"][-1] == {
        "category": "product_version_range", "name": "vers:all/*"
    }
    assert products["17"]["branch_path"][-1] == {
        "category": "product_version_range", "name": "vers:intdot/<1.26.2.1"
    }
    assert products["18"]["branch_path"][-1]["name"] == "vers:intdot/<1.27.1.1"
    assert products["19"]["branch_path"][-1]["name"] == "vers:intdot/<1.28.0.6"


def test_siemens_s7_extract_preserves_model_numbers_without_inference():
    source = load_csaf_json(FIXTURE_DIR / "siemens-ssa-591731-extract.json")
    imported = import_csaf_document(source)
    products = {item["product_id"]: item for item in imported["products"]}

    assert products["1"]["product_identification_helper"]["model_numbers"] == ["6ES7615-4DF10-0AB0"]
    assert products["52"]["product_identification_helper"]["model_numbers"] == ["6ES7515-2TN03-0AB0"]
    assert products["1"]["branch_path"][-1]["category"] == "product_version_range"
    assert products["52"]["branch_path"][-1]["name"] == "vers:all/*"


@pytest.mark.parametrize(
    "filename,advisory_id,expected_cves,expected_product_count",
    [
        (
            "icsa-26-244-01.json",
            "ICSA-26-244-01",
            {"CVE-2026-9621", "CVE-2026-9622", "CVE-2026-9624", "CVE-2026-9625"},
            1,
        ),
        (
            "icsa-26-244-03.json",
            "ICSA-26-244-03",
            {"CVE-2026-9637"},
            16,
        ),
        (
            "icsa-26-246-04.json",
            "ICSA-26-246-04",
            {"CVE-2026-19471", "CVE-2026-19472"},
            1,
        ),
    ],
)
def test_full_cisa_rockwell_advisories_import_losslessly(
    filename, advisory_id, expected_cves, expected_product_count
):
    source = load_csaf_json(FIXTURE_DIR / filename)
    imported = import_csaf_document(source)

    assert imported["advisory_id"] == advisory_id
    assert imported["publisher"]["name"] == "CISA"
    assert imported["tracking"]["status"] == "final"
    assert imported["source_document"] == source
    assert imported["integrity"]["product_count"] == expected_product_count
    assert imported["integrity"]["vulnerability_count"] == len(expected_cves)
    assert {item["cve"] for item in imported["vulnerabilities"]} == expected_cves
    assert imported["import_policy"]["automatic_applicability"] is False

    for vulnerability in imported["vulnerabilities"]:
        product_ids = vulnerability["product_status"]["known_affected"]
        assert product_ids
        assert len(product_ids) == len(set(product_ids))
        assert len(vulnerability["product_status_product_links"]["known_affected"]) == len(product_ids)
        assert vulnerability["scores"][0]["cvss_v3"]["version"] == "3.1"
        assert vulnerability["remediations"]
        assert vulnerability["references"]


def test_full_cisa_logix_advisory_preserves_16_product_version_branches():
    source = load_csaf_json(FIXTURE_DIR / "icsa-26-244-03.json")
    imported = import_csaf_document(source)
    products = {item["product_id"]: item for item in imported["products"]}

    assert len(products) == 16
    expected_fragments = (
        "ControlLogix 5580 <=V33",
        "ControlLogix 5580 V34.011-V34.014",
        "CompactLogix 5380 V35.011-V35.013",
        "GuardLogix 5580 V36.011-V36.012",
        "Compact GuardLogix 5380 <=V33",
    )
    names = [product["name"] for product in products.values()]
    for fragment in expected_fragments:
        assert any(fragment in name for name in names)


def test_relationship_cycle_check_handles_long_acyclic_chains_without_recursion():
    chain_length = 1100
    for reverse in (False, True):
        source = sample_csaf()
        relationships = []
        product_ids = [f"REL-{index:04d}" for index in range(chain_length)]
        for index, product_id in enumerate(product_ids):
            if reverse:
                target = product_ids[index - 1] if index else "PID-FA"
            else:
                target = product_ids[index + 1] if index < chain_length - 1 else "PID-FA"
            relationships.append({
                "category": "installed_on",
                "full_product_name": {
                    "product_id": product_id,
                    "name": f"Derived product {index}",
                },
                "product_reference": target,
                "relates_to_product_reference": "PID-BRANCH",
            })
        source["product_tree"]["relationships"] = relationships

        imported = import_csaf_document(source)

        assert imported["integrity"]["relationship_count"] == chain_length


def test_importer_rejects_numeric_overflow_and_check_only_does_not_pass(tmp_path, capsys):
    source_text = json.dumps(sample_csaf())
    marker = '"x-vendor-extension": {"preserve": ["this", "entire", "block"]}'
    assert marker in source_text
    source = tmp_path / "overflow.json"
    source.write_text(
        source_text.replace(marker, '"x-vendor-extension": {"score": 1e999}'),
        encoding="utf-8",
    )

    with pytest.raises(CSAFImportError, match="non-finite JSON number"):
        load_csaf_json(source)

    assert main([str(source), "--check-only"]) == 1
    assert "CSAF import failed" in capsys.readouterr().err


def test_importer_rejects_non_finite_numbers_in_python_documents():
    source = sample_csaf()
    source["x-vendor-extension"]["score"] = float("inf")

    with pytest.raises(CSAFImportError, match="non-finite number"):
        import_csaf_document(source)


def test_runtime_validates_category_publisher_status_and_tracking_dates():
    invalid_documents = []

    source = sample_csaf()
    source["document"]["category"] = " invalid "
    invalid_documents.append((source, "document.category"))

    source = sample_csaf()
    del source["document"]["publisher"]["namespace"]
    invalid_documents.append((source, "document.publisher.namespace"))

    source = sample_csaf()
    source["document"]["publisher"]["category"] = "unrecognized"
    invalid_documents.append((source, "document.publisher.category"))

    source = sample_csaf()
    source["document"]["tracking"]["status"] = "published"
    invalid_documents.append((source, "document.tracking.status"))

    source = sample_csaf()
    source["document"]["tracking"]["initial_release_date"] = "2026-02-30T00:00:00Z"
    invalid_documents.append((source, "initial_release_date"))

    source = sample_csaf()
    source["document"]["tracking"]["revision_history"][0]["date"] = "2026-01-01T00:00:00"
    invalid_documents.append((source, "RFC 3339"))

    for document, expected in invalid_documents:
        with pytest.raises(CSAFImportError, match=expected):
            import_csaf_document(document)


def test_runtime_validates_optional_vulnerability_date_fields():
    source = sample_csaf()
    source["vulnerabilities"][0]["discovery_date"] = "not-a-date"

    with pytest.raises(CSAFImportError, match="discovery_date"):
        import_csaf_document(source)
