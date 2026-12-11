import pytest

from scripts.review_knowledge import _cvss_v4_vector_errors, _date_ok, run_review
from twin.models import KNOWN_ATTRIBUTES


def test_reviewer_requires_canonical_review_dates():
    assert _date_ok("2026-10-29") is True
    assert _date_ok("20261029") is False
    assert _date_ok("2026-W44-4") is False


def test_all_curated_knowledge_passes_deterministic_review():
    findings = run_review()
    errors = [item for item in findings if item.level == "ERROR"]
    assert not errors, "\n".join(
        f"{item.path}: {item.code}: {item.message}" for item in errors
    )


@pytest.mark.parametrize(("mutation", "expected_code"), [
    (lambda data: data["domains"][0].update(source_ids=["MISSING-SOURCE"]),
     "TECH_DOMAIN_UNKNOWN_SOURCE"),
    (lambda data: data["domains"][0].update(product_family_ids=["MISSING-FAMILY"]),
     "TECH_DOMAIN_UNKNOWN_PRODUCT"),
    (lambda data: data["domains"][0].update(parent_id="NETWORK-INFRASTRUCTURE"),
     "TECH_DOMAIN_CYCLE"),
    (lambda data: data["policy"].update(automatic_testing=True),
     "TECH_DOMAIN_AUTHORITY_POLICY"),
])
def test_technology_taxonomy_reviewer_rejects_invalid_links_and_authority(
    tmp_path, monkeypatch, mutation, expected_code
):
    import shutil
    from pathlib import Path

    import yaml

    import scripts.review_knowledge as reviewer

    source = Path(__file__).resolve().parents[1] / "knowledge/intelligence"
    shutil.copyfile(source / "products.yaml", tmp_path / "products.yaml")
    data = yaml.safe_load((source / "technology-domains.yaml").read_text())
    mutation(data)
    (tmp_path / "technology-domains.yaml").write_text(
        yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
    )
    registry_data = yaml.safe_load((source / "sources.yaml").read_text())
    registry = {item["id"]: item for item in registry_data["sources"]}
    monkeypatch.setattr(reviewer, "INTEL_DIR", tmp_path)
    findings = []
    reviewer._technology_taxonomy_reviewer(findings, registry)
    assert expected_code in {item.code for item in findings}


def test_product_reviewer_checks_advisories_for_every_family(tmp_path, monkeypatch):
    import yaml

    import scripts.review_knowledge as reviewer

    data = {
        "identity_policy": {
            "required_for_vulnerability_match": [
                "vendor", "product_family", "exact_model_or_catalog_number",
                "firmware_or_software_version",
            ],
        },
        "families": [
            {
                "vendor": "Example",
                "products": ["Controller"],
                "identity_fields": ["model"],
                "advisories": ["CVE-2099-0001"],
            },
            {
                "vendor": "Example",
                "products": ["Gateway"],
                "identity_fields": ["model"],
                "advisories": [],
            },
        ],
    }
    (tmp_path / "products.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(reviewer, "INTEL_DIR", tmp_path)
    findings = []

    reviewer._product_reviewer(findings, set())

    assert any(
        item.code == "PRODUCT_CVE_NOT_CURATED"
        and "CVE-2099-0001" in item.message
        for item in findings
    )


def test_cve_review_flags_are_supported_by_twin_schema():
    expected = {
        "cve_2021_22681_affected",
        "cve_2022_38465_affected",
        "cve_2025_40943_affected",
        "cve_2025_9124_affected",
        "cve_2025_9066_affected",
        "cve_2025_9364_affected",
        "cve_2026_11317_affected",
    }
    assert expected <= set(KNOWN_ATTRIBUTES)


def test_reviewer_rejects_duplicate_yaml_keys(tmp_path):
    from scripts.review_knowledge import _read_yaml

    target = tmp_path / "duplicate.yaml"
    target.write_text("id: one\\nid: two\\n", encoding="utf-8")
    findings = []
    assert _read_yaml(target, findings) is None
    assert any(item.code == "YAML_PARSE" for item in findings)


# ---------------------------------------------------------------------------
# D-1/D-2/D-3: reviewer integration with the shared policy contract
# ---------------------------------------------------------------------------

REVIEW_TREE_CVE = {
    "schema_version": 1,
    "cve_id": "CVE-2099-0003",
    "title": "Reviewer probe vulnerability",
    "reviewed_at": "2026-01-01",
    "summary": "A documented controller vulnerability.",
    "source_scores": {},
    "automatic_applicability": True,
    "review": {
        "status": "primary_sources_cross_checked",
        "confidence": "high",
    },
    "source_ids": ["TEST-SOURCE"],
    "references": ["https://example.invalid/advisory"],
    "mitigations": ["Apply the vendor-approved update."],
    "execution_policy": {
        "exploit_content_included": False,
        "automatic_device_actions": False,
    },
    "knowledge_links": {"posture_record": "VUL-TEST"},
    "affected_products": [{
        "vendor": "Acme",
        "product": "Acme Controller",
        "model": "PLC-900",
        # Rev1: records opting into automatic applicability must carry
        # row-level source refs resolvable in sources.yaml.
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
        },
    }],
}


def _write_review_tree(tmp_path, record):
    import yaml

    intel = tmp_path / "knowledge" / "intelligence"
    (intel / "vulnerabilities").mkdir(parents=True)
    (tmp_path / "knowledge" / "vulns").mkdir(parents=True)
    (intel / "sources.yaml").write_text(
        "sources:\n"
        "  - id: TEST-SOURCE\n"
        "    url: https://example.invalid/advisory\n"
        "    organization: Acme PSIRT\n"
        "    type: vendor_security_advisory\n"
        "  - id: NMAP-DOCS\n"
        "    url: https://example.invalid/nmap\n"
        "    organization: Nmap Project\n"
        "    type: tool_documentation\n"
        "  - id: OTHER-ADVISORY\n"
        "    url: https://example.invalid/other-advisory\n"
        "    organization: Other Vendor PSIRT\n"
        "    type: vendor_security_advisory\n",
        encoding="utf-8",
    )
    (intel / "products.yaml").write_text(
        "identity_policy:\n"
        "  required_for_vulnerability_match:\n"
        "    - vendor\n"
        "    - product_family\n"
        "    - exact_model_or_catalog_number\n"
        "    - firmware_or_software_version\n"
        "families:\n"
        "  - id: FAM-TEST\n"
        "    vendor: Acme\n"
        "    products: [Controller]\n"
        "    identity_fields: [model]\n"
        "    advisories: [CVE-2099-0003]\n",
        encoding="utf-8",
    )
    (intel / "advisories.yaml").write_text(
        "schema_version: 1\n"
        "advisories:\n"
        "  - id: ICSA-26-001-01\n"
        "    title: Reviewer probe advisory\n"
        "    published_at: '2026-01-01'\n"
        "    product_family_id: FAM-TEST\n"
        "    source_url: https://example.invalid/advisory\n"
        "    source_ids: [TEST-SOURCE]\n"
        "    applicability_status: AFFECTED\n"
        "    version_matrix_status: VERIFIED\n"
        "    automatic_applicability: false\n"
        "    cve_ids: [CVE-2099-0003]\n",
        encoding="utf-8",
    )
    (intel / "tools.yaml").write_text(
        "execution_contract:\n"
        "  automatically_executed_by_current_runtime: false\n"
        "  never_interpolate_untrusted_model_text: true\n"
        "tools: []\n",
        encoding="utf-8",
    )

    # Phase-1 reviewers also validate these catalog files. Keep the focused
    # CVE fixture complete so its assertions exercise CVE policy, not missing
    # unrelated catalog artifacts.
    (intel / "protocols.yaml").write_text(yaml.safe_dump({
        "schema_version": 1,
        "coverage_policy": {
            "exhaustive_claim": False,
            "port_match_confirms_vulnerability": False,
            "authorizes_active_testing": False,
        },
        "protocols": [{
            "id": "PROTO-TEST",
            "name": "Test industrial protocol",
            "domain": "industrial_ethernet",
            "layer": "application",
            "transport": "TCP",
            "default_ports": [502],
            "assessment": "Test-only source-attributed protocol record.",
            "reference": "https://example.invalid/protocol",
            "source_ids": ["TEST-SOURCE"],
        }],
    }, sort_keys=False), encoding="utf-8")
    coverage_categories = (
        "operating_system", "plc_language", "logic_format",
        "control_architecture", "engineering_platform", "vendor_platform", "sector",
    )
    (intel / "coverage.yaml").write_text(yaml.safe_dump({
        "schema_version": 1,
        "reviewed_at": "2026-01-01",
        "exhaustive_claim": False,
        "domains": [{
            "id": f"COVERAGE-{index}",
            "category": category,
            "name": f"Test {category}",
            "scope": "Test-only coverage fixture.",
            "reference": "https://example.invalid/coverage",
            "source_ids": ["TEST-SOURCE"],
            "status": "documented",
            "automatic_testing": False,
        } for index, category in enumerate(coverage_categories, start=1)],
    }, sort_keys=False), encoding="utf-8")
    (tmp_path / "knowledge" / "vulns" / "VUL-TEST.yaml").write_text(
        "id: VUL-TEST\nname: Probe posture weakness\nseverity: high\n"
        "kind: protocol\nsummary: Probe posture record.\n",
        encoding="utf-8",
    )
    (intel / "vulnerabilities" / "CVE-2099-0003.yaml").write_text(
        yaml.safe_dump(record, sort_keys=False), encoding="utf-8"
    )


def test_reviewer_passes_final_state_record_with_automatic_opt_in(tmp_path):
    import copy

    from scripts.review_knowledge import run_review

    _write_review_tree(tmp_path, copy.deepcopy(REVIEW_TREE_CVE))
    findings = run_review(root=tmp_path)
    errors = [item for item in findings if item.level == "ERROR"]
    assert not errors, "\n".join(f"{i.code}: {i.message}" for i in errors)


def test_reviewer_flags_automatic_opt_in_with_needs_review(tmp_path):
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["review"]["status"] = "needs_review"
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "AUTO_APPLICABILITY_REVIEW_STATE" in codes


def test_reviewer_flags_automatic_opt_in_with_missing_status(tmp_path):
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["review"].pop("status")
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "AUTO_APPLICABILITY_REVIEW_STATE" in codes


def test_reviewer_flags_contradictory_matrix_rows(tmp_path):
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["automatic_applicability"] = False
    row = record["affected_products"][0]
    row["version_end_excluding"] = "9.9"  # conflicts with version_range 3.0
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    matrix_errors = [
        item for item in findings
        if item.level == "ERROR" and item.code == "PRODUCT_MATRIX"
    ]
    assert matrix_errors, findings
    assert any("ambiguous version bound" in item.message for item in matrix_errors)


def test_reviewer_flags_structured_row_without_source_refs(tmp_path):
    """Rev1: opting into automatic applicability requires row-level evidence."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0].pop("source_refs")
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "AUTO_APPLICABILITY_ROW_EVIDENCE" in codes
    assert any(
        "row-level source_refs is required" in item.message
        for item in findings if item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE"
    )


def test_reviewer_flags_row_source_refs_absent_from_registry(tmp_path):
    """Rev1: row-level source refs must resolve against sources.yaml."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["source_refs"] = ["SSA-DOES-NOT-EXIST"]
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert any(
        "absent from sources.yaml" in item.message
        for item in findings
        if item.level == "ERROR" and item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE"
    )


def test_reviewer_flags_fixed_only_row_without_lower_bound(tmp_path):
    """Rev1: fixed_version as the only structured bound without the
    attestation is a deterministic reviewer error for opt-in records."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
    }
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "AUTO_APPLICABILITY_OPEN_LOWER_BOUND" in codes


def test_reviewer_passes_attested_fixed_only_row_with_evidence(tmp_path):
    """Rev1: attested fixed-only row + resolvable source_refs → no errors."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    errors = [item for item in findings if item.level == "ERROR"]
    assert not errors, "\n".join(f"{i.code}: {i.message}" for i in errors)


def test_reviewer_no_row_evidence_errors_without_opt_in(tmp_path):
    """Rev1: without the opt-in the row-level evidence rule stays silent."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["automatic_applicability"] = False
    record["affected_products"][0].pop("source_refs")
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert not any(item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE" for item in findings)


# ---------------------------------------------------------------------------
# Rev2 (D-7): row-level evidence must be substantive
# ---------------------------------------------------------------------------

def test_reviewer_flags_row_source_refs_of_unauthorized_type(tmp_path):
    """Rev2 (D-7) negative: the id resolves in sources.yaml but its source
    type (tool_documentation) may not back product/versions applicability."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["source_ids"] = ["TEST-SOURCE", "NMAP-DOCS"]
    record["affected_products"][0]["source_refs"] = ["NMAP-DOCS"]
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    type_errors = [
        item for item in findings
        if item.level == "ERROR"
        and item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_TYPE"
    ]
    assert type_errors, findings
    assert any(
        "tool_documentation" in item.message
        and "not authorized as product-applicability evidence" in item.message
        for item in type_errors
    )


def test_reviewer_flags_row_source_refs_absent_from_record_source_ids(tmp_path):
    """Rev2 (D-7) negative: the source is globally valid with an authorized
    type but documents ANOTHER advisory - it is not listed in the record's
    source_ids, so it cannot attest this CVE's applicability."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["source_refs"] = ["OTHER-ADVISORY"]
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    scope_errors = [
        item for item in findings
        if item.level == "ERROR"
        and item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_SCOPE"
    ]
    assert scope_errors, findings
    assert any(
        "OTHER-ADVISORY" in item.message
        and "not listed in the record source_ids" in item.message
        for item in scope_errors
    )


def test_reviewer_flags_unknown_row_source_refs(tmp_path):
    """Rev2 (D-7) negative: a row-level id that does not exist at all."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["source_refs"] = ["GHOST-SOURCE"]
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert any(
        item.level == "ERROR"
        and item.code == "AUTO_APPLICABILITY_ROW_EVIDENCE"
        and "absent from sources.yaml" in item.message
        for item in findings
    )


def test_reviewer_passes_relevant_primary_source_correctly_associated(tmp_path):
    """Rev2 positive control: a relevant primary source (vendor security
    advisory) listed in the record source_ids produces no error."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert not any(
        item.level == "ERROR" and item.code.startswith("AUTO_APPLICABILITY_ROW_EVIDENCE")
        for item in findings
    )


def test_reviewer_flags_unknown_nested_version_range_key(tmp_path):
    """Rev2 (D-6): the reviewer keeps its deterministic VERSION_RANGE_KEYS
    error and now shares the canonical PRODUCT_MATRIX diagnostic with loader,
    comparator and gate."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["version_range"]["introduced_in"] = "1.0"
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "VERSION_RANGE_KEYS" in codes
    assert "PRODUCT_MATRIX" in codes
    assert any(
        "unrecognized version_range key 'introduced_in'" in item.message
        for item in findings
        if item.code == "PRODUCT_MATRIX"
    )


def test_protocol_reviewer_rejects_ports_on_layer_two_protocol(monkeypatch, tmp_path):
    import yaml

    import scripts.review_knowledge as reviewer

    target = tmp_path / "protocols.yaml"
    target.write_text(yaml.safe_dump({
        "schema_version": 1,
        "protocols": [{
            "id": "PROTO-TEST",
            "name": "Test Ethernet L2 protocol",
            "domain": "industrial_ethernet",
            "layer": "ethernet_l2",
            "transport": "ethernet_l2",
            "default_ports": [102],
            "assessment": "Test record.",
            "reference": "https://example.org/spec",
            "source_ids": ["TEST-SOURCE"],
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(reviewer, "INTEL_DIR", tmp_path)
    findings = []
    reviewer._protocol_reviewer(findings, {"TEST-SOURCE": {}})
    assert any(item.code == "PROTOCOL_LAYER_PORT_MISMATCH" for item in findings)


# ---------------------------------------------------------------------------
# LAB-5 follow-up: overlapping identity scopes inside one CVE record
# ---------------------------------------------------------------------------

def test_reviewer_flags_overlapping_identity_scopes(tmp_path):
    """Two exact-product rows with intersecting scopes are a curation defect."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    # The overlap check only compares rows whose identity is product/prefix
    # based; drop the exclusive model discriminator from the base row.
    record["affected_products"][0].pop("model", None)
    record["affected_products"].append({
        "vendor": "Acme",
        "product": "Acme Controller",
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "1.0",
            "version_end_excluding": "2.5",
        },
    })
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    overlaps = [
        item for item in findings
        if item.level == "WARNING" and item.code == "CVE_ROW_SCOPE_OVERLAP"
    ]
    assert len(overlaps) == 1
    assert "affected_products[0] and affected_products[1]" in overlaps[0].message
    assert "fails closed to UNKNOWN" in overlaps[0].message


def test_reviewer_accepts_disjoint_per_branch_rows(tmp_path):
    """The SSA-style branch partition (adjacent exclusive boundaries) is clean."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"].append({
        "vendor": "Acme",
        "product": "Acme Controller",
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "3.0",
            "version_end_excluding": "4.0",
        },
    })
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert not [
        item for item in findings if item.code == "CVE_ROW_SCOPE_OVERLAP"
    ]


def test_reviewer_does_not_compare_different_version_dimensions(tmp_path):
    """Firmware and software-version ranges are not one comparable interval."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    wide = record["affected_products"][0]
    wide.pop("model", None)
    wide["version_range"] = {
        "version_field": "firmware",
        "version_start_including": "1.0",
        "version_end_excluding": "4.0",
    }
    record["affected_products"].append({
        "vendor": "Acme",
        "product": "Acme Controller",
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "software_version",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
        },
    })
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert not [
        item for item in findings if item.code == "CVE_ROW_SCOPE_OVERLAP"
    ]


def test_reviewer_skips_rows_with_disjoint_model_discriminators(tmp_path):
    """Rows scoped to different models cannot match the same inventory asset."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["affected_products"][0]["model"] = "PLC-800"
    record["affected_products"].append({
        "vendor": "Acme",
        "product": "Acme Controller",
        "model": "PLC-900",
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "1.0",
            "version_end_excluding": "2.0",
        },
    })
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert not [
        item for item in findings if item.code == "CVE_ROW_SCOPE_OVERLAP"
    ]


def test_reviewer_flags_overlapping_prefix_and_exact_rows_with_display_label(tmp_path):
    """A descriptive product label must not override its runtime prefix selector."""
    import copy

    from scripts.review_knowledge import run_review

    record = copy.deepcopy(REVIEW_TREE_CVE)
    wide = record["affected_products"][0]
    wide.pop("model", None)
    wide["product"] = "Acme Controller V1.5 through V1.25"
    wide["product_prefix"] = "Acme Controller V1."
    wide["version_range"] = {
        "version_field": "firmware",
        "version_start_including": "1.0",
        "version_end_excluding": "4.0",
    }
    record["affected_products"].append({
        "vendor": "Acme",
        "product": "Acme Controller V1.26",
        "source_refs": ["TEST-SOURCE"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
        },
    })
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert any(
        item.code == "CVE_ROW_SCOPE_OVERLAP" and item.level == "WARNING"
        for item in findings
    )


def test_attack_software_reviewer_accepts_canonical_name_and_alias(tmp_path, monkeypatch):
    import scripts.review_knowledge as reviewer

    folder = tmp_path / "malware-pathology"
    folder.mkdir()
    (folder / "MP-HAVEX.yaml").write_text(
        """
name: Havex
aliases: [Energetic Bear]
references:
  - "MITRE ATT&CK Software S0093 (Backdoor.Oldrea; alias Havex): https://attack.mitre.org/software/S0093/"
""".strip() + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert not [item for item in findings if item.level == "ERROR"], findings


@pytest.mark.parametrize(
    ("software_id", "label", "expected_code"),
    [
        ("S0608", "Industroyer", "ATTACK_SOFTWARE_LABEL_MISMATCH"),
        ("S0029", "Stuxnet", "ATTACK_SOFTWARE_LABEL_MISMATCH"),
        ("S0609", "TRITON", "ATTACK_SOFTWARE_ID_DEPRECATED"),
        ("S9999", "Example", "ATTACK_SOFTWARE_ID_UNKNOWN"),
    ],
)
def test_attack_software_reviewer_rejects_wrong_or_unreviewed_ids(
    tmp_path, monkeypatch, software_id, label, expected_code
):
    import scripts.review_knowledge as reviewer

    folder = tmp_path / "malware-pathology"
    folder.mkdir()
    (folder / "MP-TEST.yaml").write_text(
        f'name: {label}\nreferences:\n'
        f'  - "MITRE ATT&CK Software {software_id} ({label}): '
        f'https://attack.mitre.org/software/{software_id}/"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert expected_code in {item.code for item in findings if item.level == "ERROR"}


def test_attack_software_reviewer_checks_record_identity_when_label_is_absent(
    tmp_path, monkeypatch
):
    import scripts.review_knowledge as reviewer

    folder = tmp_path / "malware-pathology"
    folder.mkdir()
    (folder / "MP-TEST.yaml").write_text(
        "name: Stuxnet\nreferences:\n"
        "  - https://attack.mitre.org/software/S0604/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert "ATTACK_SOFTWARE_RECORD_MISMATCH" in {
        item.code for item in findings if item.level == "ERROR"
    }


def test_attack_software_reviewer_uses_campaign_title_and_source_registry_metadata(
    tmp_path, monkeypatch
):
    import scripts.review_knowledge as reviewer

    (tmp_path / "campaign.yaml").write_text(
        "record_id: CAMPAIGN-TEST\n"
        "title: Historical campaign associated with BlackEnergy\n"
        "references:\n"
        "  - https://attack.mitre.org/software/S0089/\n",
        encoding="utf-8",
    )
    (tmp_path / "intelligence").mkdir()
    (tmp_path / "intelligence" / "sources.yaml").write_text(
        "sources:\n"
        "  - id: MITRE-ATTACK-S0089\n"
        "    type: malware_profile\n"
        "    url: https://attack.mitre.org/software/S0089/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert not [item for item in findings if item.level == "ERROR"], findings


def test_attack_software_reviewer_rejects_source_registry_id_mismatch(
    tmp_path, monkeypatch
):
    import scripts.review_knowledge as reviewer

    (tmp_path / "intelligence").mkdir()
    (tmp_path / "intelligence" / "sources.yaml").write_text(
        "sources:\n"
        "  - id: MITRE-ATTACK-S0029\n"
        "    type: malware_profile\n"
        "    url: https://attack.mitre.org/software/S0089/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert "ATTACK_SOFTWARE_SOURCE_MISMATCH" in {
        item.code for item in findings if item.level == "ERROR"
    }


def test_reviewer_knowledge_check_compares_compatible_identity_selectors():
    """Identity overlap respects vendor, prefix precedence and discriminators."""
    from scripts.review_knowledge import _identity_selectors_compatible

    wide = {
        "vendor": "Acme",
        "product": "Widget V1.5 through V1.25",
        "product_prefix": "Widget V1.",
    }
    exact = {"vendor": "Acme", "product": "Widget V1.26"}
    other_line = {"vendor": "Acme", "product": "Widget V2.26"}
    other_vendor = {"vendor": "Other", "product": "Widget V1.26"}

    assert _identity_selectors_compatible(wide, exact) is True
    assert _identity_selectors_compatible(exact, other_line) is False
    assert _identity_selectors_compatible(exact, other_vendor) is False
    assert _identity_selectors_compatible(
        {"vendor": "Acme", "product": "A", "model": "M1"},
        {"vendor": "Acme", "product": "A", "model": "M1"},
    ) is True
    assert _identity_selectors_compatible(
        {"vendor": "Acme", "product": "A", "model": "M1"},
        {"vendor": "Acme", "product": "A", "model": "M2"},
    ) is False
    assert _identity_selectors_compatible(
        {"vendor": "Acme", "product": "A", "catalog_numbers": ["X", "Y"]},
        {"vendor": "Acme", "product": "A", "catalog_numbers": ["Y", "Z"]},
    ) is True


def test_attack_software_reviewer_rejects_unrelated_record_with_matching_sources_row(
    tmp_path, monkeypatch
):
    import scripts.review_knowledge as reviewer

    (tmp_path / "unrelated.yaml").write_text(
        "name: Unrelated malware family\n"
        "sources:\n"
        "  - id: MITRE-ATTACK-S0089\n"
        "    type: malware_profile\n"
        "    url: https://attack.mitre.org/software/S0089/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reviewer, "KB_DIR", tmp_path)
    findings = []
    reviewer._attack_software_reviewer(findings)
    assert "ATTACK_SOFTWARE_RECORD_MISMATCH" in {
        item.code for item in findings if item.level == "ERROR"
    }


def test_technique_effects_reviewer_flags_out_of_range_values(tmp_path, monkeypatch):
    """#108: the gate fails closed on effect parameters the state engine
    would reject at runtime, and passes in-range data."""
    import scripts.review_knowledge as rk

    tech_dir = tmp_path / "attack-techniques"
    tech_dir.mkdir()
    bad = (
        "id: T9999\nname: out of range\n"
        "state_effects:\n"
        "- op: modify_parameter\n"
        "  params:\n"
        "    parameter: alarm_high\n"
        "    value: 9999.0\n"
    )
    (tech_dir / "T9999-bad.yaml").write_text(bad, encoding="utf-8")
    findings: list[rk.Finding] = []
    monkeypatch.setattr(rk, "KB_DIR", tmp_path)
    rk._technique_effects_reviewer(findings)
    codes = {item.code for item in findings if item.level == "ERROR"}
    assert "STATE_EFFECT_BOUNDS" in codes

    good = (
        "id: T9999\nname: in range\n"
        "state_effects:\n"
        "- op: modify_parameter\n"
        "  params:\n"
        "    parameter: alarm_high\n"
        "    value: 100.0\n"
    )
    (tech_dir / "T9999-bad.yaml").write_text(good, encoding="utf-8")
    findings.clear()
    rk._technique_effects_reviewer(findings)
    assert not [item for item in findings if item.level == "ERROR"]


CVSS_V4_WITH_SAFETY = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/"
    "SC:H/SI:H/SA:H/MSI:S/MSA:S/S:P"
)


def test_cvss_v4_vector_accepts_provider_safety_and_environmental_safety():
    assert _cvss_v4_vector_errors(CVSS_V4_WITH_SAFETY) == []


@pytest.mark.parametrize("vector", [
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:H/SI:H",
    CVSS_V4_WITH_SAFETY + "/S:N",
    CVSS_V4_WITH_SAFETY.replace("/S:P", "/S:Y"),
    CVSS_V4_WITH_SAFETY + "/E:A",
])
def test_cvss_v4_vector_rejects_missing_duplicate_invalid_or_out_of_order_metrics(vector):
    assert _cvss_v4_vector_errors(vector)


def test_reviewer_accepts_source_attributed_cvss_v4_vector(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["source_scores"] = {
        "vendor_cvss_v4_0": 9.4,
        "vendor_cvss_v4_0_vector": CVSS_V4_WITH_SAFETY,
    }
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    cvss_findings = [item for item in findings if item.code.startswith("CVSS_V4")]
    assert not cvss_findings, "\n".join(item.message for item in cvss_findings)


def test_reviewer_flags_orphan_cve_posture_record(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    _write_review_tree(tmp_path, record)
    orphan = tmp_path / "knowledge" / "vulns" / "VUL-CVE-2099-0004.yaml"
    orphan.write_text(
        "id: VUL-CVE-2099-0004\nname: Orphan CVE posture record\n"
        "severity: high\nkind: protocol\nsummary: No CVE claims this record.\n",
        encoding="utf-8",
    )
    findings = run_review(root=tmp_path)
    assert any(item.code == "POSTURE_ORPHAN" for item in findings)


def test_reviewer_flags_multiple_cve_claims_for_one_posture_record(tmp_path):
    import copy

    import yaml

    first = copy.deepcopy(REVIEW_TREE_CVE)
    first["knowledge_links"]["posture_record"] = "VUL-CVE-2099-0003"
    _write_review_tree(tmp_path, first)
    posture = tmp_path / "knowledge" / "vulns" / "VUL-CVE-2099-0003.yaml"
    posture.write_text(
        "id: VUL-CVE-2099-0003\nname: Shared posture record\n"
        "severity: high\nkind: protocol\nsummary: Claimed by two CVEs.\n",
        encoding="utf-8",
    )
    second = copy.deepcopy(first)
    second["cve_id"] = "CVE-2099-0004"
    second["title"] = "Second reviewer probe vulnerability"
    cve_dir = tmp_path / "knowledge" / "intelligence" / "vulnerabilities"
    (cve_dir / "CVE-2099-0004.yaml").write_text(
        yaml.safe_dump(second, sort_keys=False), encoding="utf-8"
    )
    findings = run_review(root=tmp_path)
    assert any(item.code == "POSTURE_DUPLICATE_CLAIM" for item in findings)


def test_cvss_v4_vectors_are_valid_and_publisher_vectors_are_explicit():
    from pathlib import Path

    import yaml

    findings = run_review()
    missing = {
        item.path.rsplit("/", 1)[-1]
        for item in findings if item.code == "CVSS_V4_VECTOR_MISSING"
    }
    invalid = [item for item in findings if item.code in {
        "CVSS_V4_VECTOR", "CVSS_V4_VECTOR_SCORE"
    }]
    # Rockwell's CNA vectors are published through the CVE/NVD records and
    # are retained with explicit publisher attribution in the four records.
    assert not missing
    assert not invalid, "\n".join(item.message for item in invalid)

    expected = {
        "CVE-2025-9066": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
        "CVE-2025-9124": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
        "CVE-2025-9364": "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVE-2026-11317": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
    }
    root = Path(__file__).resolve().parents[1]
    for cve_id, expected_vector in expected.items():
        record_path = root / "knowledge" / "intelligence" / "vulnerabilities" / f"{cve_id}.yaml"
        record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
        scores = record["source_scores"]
        assert scores["vendor_cvss_v4_0"] == 8.7
        assert scores["vendor_cvss_v4_0_vector"] == expected_vector
        assert "NVD" in record["source_ids"]
        assert "CNA submission" in scores["note"]

def test_reviewer_flags_cve_posture_id_that_points_to_a_different_cve(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["knowledge_links"]["posture_record"] = "VUL-CVE-2099-0004"
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert any(item.code == "POSTURE_ID_MISMATCH" for item in findings)


def test_reviewer_flags_non_string_cve_posture_link(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["knowledge_links"]["posture_record"] = ["VUL-TEST"]
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    assert any(item.code == "POSTURE_LINK_TYPE" for item in findings)


def test_reviewer_flags_posture_id_that_does_not_match_filename(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["knowledge_links"]["posture_record"] = "VUL-CVE-2099-0003"
    _write_review_tree(tmp_path, record)
    posture = tmp_path / "knowledge" / "vulns" / "VUL-CVE-2099-0003.yaml"
    posture.write_text(
        "id: VUL-CVE-2099-0004\nname: Mismatched posture id\n"
        "severity: high\nkind: protocol\nsummary: Filename mismatch probe.\n",
        encoding="utf-8",
    )
    findings = run_review(root=tmp_path)
    assert any(item.code == "POSTURE_ID_FILENAME" for item in findings)


def test_reviewer_flags_missing_posture_target(tmp_path):
    import copy

    record = copy.deepcopy(REVIEW_TREE_CVE)
    record["knowledge_links"]["posture_record"] = "VUL-MISSING-TARGET"
    _write_review_tree(tmp_path, record)
    findings = run_review(root=tmp_path)
    targets = [item for item in findings if item.code == "POSTURE_TARGET"]
    assert targets
    assert all(item.level == "ERROR" for item in targets)
    codes = {item.code for item in findings}
    assert "POSTURE_ID_MISMATCH" not in codes
    assert "POSTURE_LINK_TYPE" not in codes
    assert "POSTURE_ORPHAN" not in codes
