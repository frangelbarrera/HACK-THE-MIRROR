"""Knowledge base integrity tests."""

from __future__ import annotations

import pytest

from engine.kb import KBError, KnowledgeBase

EXPECTED_TECHNIQUES = {
    # Inhibit Response Function
    "T0809", "T0814", "T0816", "T0835", "T0838", "T0878", "T0881", "T1691", "T1695",
    # Impair Process Control
    "T0806", "T0836", "T1692", "T1693",
    # Impact
    "T0815", "T0826", "T0827", "T0831", "T0832", "T0837", "T0879", "T0880", "T0882",
    # Collection / Discovery / C2 / Lateral
    "T0801", "T0802", "T0811", "T0830", "T0840", "T0843", "T0845", "T0846", "T0852",
    "T0861", "T0868", "T0869", "T0877", "T0888",
    # Entry / execution / persistence / privilege
    "T0821", "T0822", "T0848", "T0851", "T0858", "T0859", "T0866", "T0873", "T0886",
    "T0889", "T0890", "T1694", "T1701",
}
EXPECTED_PROFILES = {
    "MP-STUXNET", "MP-INDUSTROYER", "MP-INDUSTROYER2", "MP-TRITON",
    "MP-PIPEDREAM", "MP-FROSTYGOOP", "MP-HAVEX", "MP-BLACKENERGY",
    "MP-COSMICENERGY", "MP-FUXNET",
}
# IDs that are DEPRECATED/REVOKED in current ATT&CK for ICS and must never return.
FORBIDDEN_TECHNIQUES = {"T0812", "T0855", "T0856"}

VALID_TECH_BODY = (
    "id: {tid}\nname: X\ntactic: Impact\ndescription: x\n"
    "detection_sensors: [network_ids]\nimpact_categories: [Loss of Control]\n"
    "chain_role: impact\n"
)


def test_kb_loads_from_repo(knowledge):
    assert set(knowledge.techniques) == EXPECTED_TECHNIQUES
    assert set(knowledge.malware_profiles) == EXPECTED_PROFILES
    assert len(knowledge.playbooks) >= 6
    assert len(knowledge.vulns) >= 10
    assert len(knowledge.protocols) >= 6


def test_technology_taxonomy_loads_source_linked_domains_and_exact_family_ids(knowledge):
    assert len(knowledge.technology_domains) == 31
    assert len(knowledge.product_family_ids) == 76
    assert knowledge.technology_domains["ANDROID-PLATFORMS"].parent_id == "MOBILE-PLATFORMS"
    assert knowledge.technology_domains["LINUX-PLATFORMS"].parent_id == "ENDPOINT-PLATFORMS"
    assert "PHOENIX-PLCnext" in knowledge.product_family_ids
    assert "PHOENIX-PLCnext" in knowledge.technology_domains[
        "INDUSTRIAL-ENGINEERING-SOFTWARE"
    ].product_family_ids


def test_technology_taxonomy_rejects_unknown_references_and_cycles(tmp_path):
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    source_file = root / "knowledge/intelligence/sources.yaml"
    product_file = root / "knowledge/intelligence/products.yaml"
    taxonomy = yaml.safe_load(
        (root / "knowledge/intelligence/technology-domains.yaml").read_text()
    )
    cases = [
        ("source", lambda data: data["domains"][0].update(source_ids=["MISSING-SOURCE"]),
         "unknown source"),
        ("family", lambda data: data["domains"][0].update(product_family_ids=["MISSING-FAMILY"]),
         "unknown product family"),
        ("parent", lambda data: data["domains"][0].update(parent_id="MISSING-DOMAIN"),
         "unknown parent"),
        ("cycle", lambda data: data["domains"][0].update(parent_id="NETWORK-INFRASTRUCTURE"),
         "cycle"),
    ]
    for label, mutate, expected in cases:
        data = yaml.safe_load(yaml.safe_dump(taxonomy))
        mutate(data)
        path = tmp_path / f"{label}.yaml"
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        kb = KnowledgeBase()
        kb._load_source_registry(source_file)
        kb._load_technology_domains(path, product_file)
        with pytest.raises(KBError, match=expected):
            kb.cross_validate()


def test_technology_taxonomy_rejects_authorizing_policy(tmp_path):
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    data = yaml.safe_load(
        (root / "knowledge/intelligence/technology-domains.yaml").read_text()
    )
    data["policy"]["automatic_testing"] = True
    path = tmp_path / "technology-domains.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    kb = KnowledgeBase()
    kb._load_source_registry(root / "knowledge/intelligence/sources.yaml")
    with pytest.raises(KBError, match="automatic authority flags false"):
        kb._load_technology_domains(path, root / "knowledge/intelligence/products.yaml")


@pytest.mark.parametrize(("mutation", "expected"), [
    (lambda data: data.pop("reviewed_at"), "reviewed_at must be YYYY-MM-DD"),
    (lambda data: data.update(reviewed_at="2026-13-01"), "reviewed_at must be YYYY-MM-DD"),
    (lambda data: data["policy"].pop("rules"), "policy.rules must be a non-empty list"),
    (lambda data: data["policy"].update(rules=[" "]), "policy.rules must be a non-empty list"),
])
def test_technology_taxonomy_rejects_missing_review_metadata(tmp_path, mutation, expected):
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    data = yaml.safe_load(
        (root / "knowledge/intelligence/technology-domains.yaml").read_text()
    )
    mutation(data)
    path = tmp_path / "technology-domains.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    kb = KnowledgeBase()
    kb._load_source_registry(root / "knowledge/intelligence/sources.yaml")
    with pytest.raises(KBError, match=expected):
        kb._load_technology_domains(path, root / "knowledge/intelligence/products.yaml")


def test_technology_context_uses_only_declared_catalog_domains(knowledge):
    from engine.orchestrator.technology_context import (
        TechnologyContextError,
        build_technology_context,
    )
    from twin.models import DigitalTwin

    def make_twin(domain_id):
        return DigitalTwin.from_dict({
            "meta": {"name": "Synthetic taxonomy context", "simulation": True},
            "zones": [{"id": "Z-OT", "kind": "OT"}],
            "assets": [{
                "id": "PLC-PRIVATE-01", "type": "PLC", "zone": "Z-OT",
                "vendor": "Private Vendor", "ip": "192.0.2.25",
                "technology_domain_ids": [domain_id],
            }],
        })

    context = build_technology_context(
        make_twin("PLC-AND-CONTROL-SYSTEMS"), knowledge
    )
    assert {item["id"] for item in context} == {
        "INDUSTRIAL-AND-BUILDING-CONTROL",
        "PLC-AND-CONTROL-SYSTEMS",
    }
    assert all(item["basis"] == "explicit_simulation_twin_declaration" for item in context)
    assert all(item["applicability"] == "not_established" for item in context)
    assert all("product_family_ids" not in item and "asset_id" not in item for item in context)
    assert "PLC-PRIVATE-01" not in str(context)
    assert "192.0.2.25" not in str(context)
    assert "Private Vendor" not in str(context)

    with pytest.raises(TechnologyContextError, match="not in the catalog"):
        build_technology_context(make_twin("UNLISTED-DOMAIN"), knowledge)


def test_impact_focus_orders_known_and_extended_categories_deterministically():
    from types import SimpleNamespace

    from engine.reporting.models import _impact_focus

    context = SimpleNamespace(
        technique_results=(),
        malware_results=(
            SimpleNamespace(
                susceptibility="partial",
                impact_categories=(
                    "lateral_movement",
                    "credential_exposure",
                    "Loss of View",
                ),
            ),
        ),
    )
    assert _impact_focus(context) == [
        "Loss of View",
        "credential_exposure",
        "lateral_movement",
    ]


def test_blackenergy_behaviors_map_to_existing_ics_techniques(knowledge):
    profile = knowledge.malware_profiles["MP-BLACKENERGY"]
    behaviors = {behavior.id: set(behavior.techniques) for behavior in profile.behaviors}

    assert {"T1694", "T0859"} <= behaviors["BE-CREDENTIAL-COLLECTION"]
    assert {"T0809", "T0814"} <= behaviors["BE-KILLDISK"]


def test_deprecated_technique_ids_absent(knowledge):
    """T0812/T0855/T0856 are revoked in current ATT&CK for ICS - they must not return."""
    assert not (set(knowledge.techniques) & FORBIDDEN_TECHNIQUES)


def test_every_technique_declares_chain_role(knowledge):
    from engine.kb import CHAIN_ROLES

    for tech in knowledge.techniques.values():
        assert tech.chain_role in CHAIN_ROLES, tech.id


def test_protocol_catalog_cross_validates(knowledge):
    """Every protocol warning/enable references an existing technique."""
    for proto in knowledge.protocols.values():
        assert proto.protocol
        for warning in proto.posture_warnings:
            assert warning.enables
            for tech_id in warning.enables:
                assert tech_id in knowledge.techniques, (proto.id, tech_id)


def test_modbus_protocol_has_lab_event_map(knowledge):
    proto = knowledge.protocol_for("modbus-tcp")
    assert proto is not None
    codes = {c for m in proto.lab_event_map for c in m.function_codes}
    assert {3, 6, 16} <= codes
    for mapping in proto.lab_event_map:
        for tech_id in mapping.techniques:
            assert tech_id in knowledge.techniques


def test_every_technique_declares_sensors_and_effects(knowledge):
    from twin.state import STATE_OPS

    for tech in knowledge.techniques.values():
        assert tech.detection_sensors, tech.id
        for effect in tech.state_effects:
            assert effect.op in STATE_OPS, (tech.id, effect.op)


def test_stuxnet_view_spoofing_maps_to_T0832(knowledge):
    """The screen-spoofing behavior maps to Manipulation of View, not AiTM."""
    behavior = next(b for b in knowledge.malware_profiles["MP-STUXNET"].behaviors if b.id == "B2")
    assert "T0832" in behavior.techniques
    assert "T0830" not in behavior.techniques


def test_technique_impact_categories_valid(knowledge):
    from engine.kb import IMPACT_CATEGORIES

    for tech in knowledge.techniques.values():
        for impact in tech.impact_categories:
            assert impact in IMPACT_CATEGORIES, tech.id


def test_malware_profiles_have_behaviors(knowledge):
    for profile in knowledge.malware_profiles.values():
        assert profile.behaviors, profile.id
        for behavior in profile.behaviors:
            assert behavior.techniques, f"{profile.id}/{behavior.id}"


def test_playbook_triggers_evaluate(water_twin, knowledge):
    from engine.predicates import predicates_match

    matched = [
        pb.id for pb in knowledge.playbooks.values()
        if predicates_match(pb.trigger, water_twin, source=pb.id)
    ]
    assert "PB-MODBUS-OPEN-WRITE" in matched
    assert "PB-SAFETY-REACHABLE" in matched


def test_vulns_declare_valid_merges(knowledge):
    for vuln in knowledge.vulns.values():
        if vuln.merge_with:
            assert vuln.merge_with.startswith("P-"), vuln.id


def test_stuxnet_b1_is_same_asset_conjunction(knowledge, water_twin):
    """B1 requires ONE PLC with engineering protocol AND logic acceptance."""
    from engine.predicates import evaluate_predicates

    b1 = knowledge.malware_profiles["MP-STUXNET"].behaviors[0]
    groups = evaluate_predicates(b1.requires, water_twin, source="test:stuxnet-b1")
    assets = {a for g in groups for a in g.assets}
    assert "PLC-02" in assets
    assert "PLC-01" not in assets  # PLC-01 does not accept remote logic download


def test_dangling_technique_reference_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9000-bad.yaml").write_text(
        VALID_TECH_BODY.format(tid="T9000")
    )
    (tmp_path / "playbooks").mkdir()
    (tmp_path / "playbooks" / "PB-BAD.yaml").write_text(
        "id: PB-BAD\nname: Bad\nseverity: high\n"
        "trigger:\n  - any_asset: {type: [PLC]}\n"
        "recommend:\n  techniques: [T9999]\n"
        "rationale: x\n"
    )
    with pytest.raises(KBError, match="unknown technique T9999"):
        KnowledgeBase.load(tmp_path)


def test_missing_required_field_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9001-bad.yaml").write_text("id: T9001\nname: Incomplete\n")
    with pytest.raises(KBError, match="missing required field"):
        KnowledgeBase.load(tmp_path)


def test_missing_detection_sensors_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9002-bad.yaml").write_text(
        "id: T9002\nname: NoSensors\ntactic: Impact\ndescription: x\n"
        "impact_categories: [Loss of Control]\nchain_role: impact\n"
    )
    with pytest.raises(KBError, match="detection_sensors"):
        KnowledgeBase.load(tmp_path)


def test_missing_chain_role_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9005-bad.yaml").write_text(
        "id: T9005\nname: NoRole\ntactic: Impact\ndescription: x\n"
        "detection_sensors: [network_ids]\nimpact_categories: [Loss of Control]\n"
    )
    with pytest.raises(KBError, match="chain_role"):
        KnowledgeBase.load(tmp_path)


def test_unknown_state_op_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9003-bad.yaml").write_text(
        "id: T9003\nname: BadOp\ntactic: Impact\ndescription: x\n"
        "detection_sensors: [network_ids]\nimpact_categories: [Loss of Control]\n"
        "state_effects:\n  - op: launch_missiles\n"
    )
    with pytest.raises(KBError, match="unknown state op"):
        KnowledgeBase.load(tmp_path)


def test_invalid_merge_with_rejected(tmp_path):
    (tmp_path / "attack-techniques").mkdir()
    (tmp_path / "attack-techniques" / "T9004-ok.yaml").write_text(
        VALID_TECH_BODY.format(tid="T9004")
    )
    (tmp_path / "vulns").mkdir()
    (tmp_path / "vulns" / "VUL-BAD.yaml").write_text(
        "id: VUL-BAD\nname: Bad\nseverity: high\nkind: protocol\n"
        "applicability:\n  - any_asset: {service_protocol: [modbus-tcp]}\n"
        "summary: x\nmerge_with: T0856\n"
    )
    with pytest.raises(KBError, match="merge_with must reference a probe"):
        KnowledgeBase.load(tmp_path)


# ---------------------------------------------------------------------------
# D-1/D-2: CVE intelligence loader gates (review.status + canonical matrices)
# ---------------------------------------------------------------------------

def _cve_record(**overrides):
    record = {
        "schema_version": 1,
        "cve_id": "CVE-2099-0002",
        "title": "Loader probe vulnerability",
        "summary": "A documented controller vulnerability.",
        "automatic_applicability": False,
        "review": {
            "status": "primary_sources_cross_checked",
            "confidence": "high",
        },
        "affected_products": [{
            "vendor": "Acme",
            "product": "Acme Controller",
            "model": "PLC-900",
            "version_range": {
                "version_field": "firmware",
                "version_start_including": "2.0",
                "version_end_excluding": "3.0",
            },
        }],
    }
    record.update(overrides)
    return record


VALID_SOURCES_YAML = (
    "sources:\n"
    "  - id: SSA-1234\n"
    "    url: https://example.invalid/advisory\n"
    "    organization: Acme PSIRT\n"
    "    type: vendor_security_advisory\n"
    "  - id: NMAP-DOCS\n"
    "    url: https://example.invalid/nmap\n"
    "    organization: Nmap Project\n"
    "    type: tool_documentation\n"
    "  - id: OTHER-ADVISORY\n"
    "    url: https://example.invalid/other\n"
    "    organization: Other Vendor PSIRT\n"
    "    type: vendor_security_advisory\n"
)


def _load_single_cve(tmp_path, record, *, sources=None):
    intel = tmp_path / "intelligence" / "vulnerabilities"
    intel.mkdir(parents=True, exist_ok=True)
    import yaml

    if sources is not None:
        (tmp_path / "intelligence" / "sources.yaml").write_text(
            sources, encoding="utf-8"
        )
    (intel / "CVE-2099-0002.yaml").write_text(
        yaml.safe_dump(record, sort_keys=False), encoding="utf-8"
    )
    return KnowledgeBase.load(tmp_path)


def test_loader_accepts_recognized_review_status(tmp_path):
    kb = _load_single_cve(tmp_path, _cve_record())
    assert set(kb.cve_intelligence) == {"CVE-2099-0002"}


def test_loader_accepts_every_recognized_review_status(tmp_path):
    for status in (
        "needs_review",
        "primary_source_cross_checked_partial_product_matrix",
        "primary_source_cross_checked_with_mapping_caveat",
    ):
        record = _cve_record()
        record["review"]["status"] = status
        kb = _load_single_cve(tmp_path, record)
        assert kb.cve_intelligence["CVE-2099-0002"].data["review"]["status"] == status


def test_loader_rejects_missing_review_status(tmp_path):
    record = _cve_record()
    record["review"].pop("status")
    with pytest.raises(KBError, match="review.status must be a recognized review state"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_unknown_review_status(tmp_path):
    record = _cve_record()
    record["review"]["status"] = "vendor_blog_summary"
    with pytest.raises(KBError, match="not a recognized review state|'vendor_blog_summary'"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_contradictory_top_level_and_nested_bounds(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_end_excluding"] = "9.9"
    with pytest.raises(KBError, match="ambiguous version bound"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_all_versions_affected_combined_with_bounds(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"]["all_versions_affected"] = True
    with pytest.raises(KBError, match="all_versions_affected=true conflicts"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_unconsumed_row_keys(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["versions"] = "2.0 to 3.0"
    with pytest.raises(KBError, match="declared but never consumed"):
        _load_single_cve(tmp_path, record)


def test_loader_accepts_descriptive_top_level_fixed_version(tmp_path):
    """Real-corpus style descriptive text stays loadable; it is never a limit."""
    record = _cve_record()
    row = record["affected_products"][0]
    row.pop("version_range")
    row["fixed_version"] = "V3.0 or later"
    row["affected_versions"] = "All versions before V3.0"
    kb = _load_single_cve(tmp_path, record)
    assert kb.cve_intelligence["CVE-2099-0002"].data["affected_products"][0]["fixed_version"] == "V3.0 or later"


def test_loader_accepts_row_level_source_refs(tmp_path):
    """Rev1: row-level source_refs is a known, optional row key."""
    record = _cve_record()
    record["affected_products"][0]["source_refs"] = ["SSA-1234"]
    kb = _load_single_cve(tmp_path, record)
    assert kb.cve_intelligence["CVE-2099-0002"].data["affected_products"][0]["source_refs"] == ["SSA-1234"]


def test_loader_rejects_malformed_source_refs(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["source_refs"] = "SSA-1234"
    with pytest.raises(KBError, match="source_refs must be a non-empty list"):
        _load_single_cve(tmp_path, record)


def test_loader_accepts_attested_fixed_version_only_row(tmp_path):
    """Rev1: the all_earlier_versions_affected attestation is valid on
    fixed_version-only rows."""
    record = _cve_record()
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    kb = _load_single_cve(tmp_path, record)
    assert kb.cve_intelligence["CVE-2099-0002"].data["affected_products"][0][
        "version_range"
    ]["all_earlier_versions_affected"] is True


def test_loader_rejects_attestation_with_start_bound(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "version_start_including": "2.0",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    with pytest.raises(
        KBError,
        match="requires version_range.fixed_version as the only structured bound",
    ):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_attestation_without_fixed_version(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "all_earlier_versions_affected": True,
    }
    with pytest.raises(
        KBError,
        match="requires version_range.fixed_version as the only structured bound",
    ):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_non_boolean_attestation(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": "yes",
    }
    with pytest.raises(KBError, match="all_earlier_versions_affected must be a boolean"):
        _load_single_cve(tmp_path, record)


# ---------------------------------------------------------------------------
# Rev2 (D-6): unknown keys nested inside version_range fail closed everywhere
# ---------------------------------------------------------------------------

def test_loader_rejects_unknown_nested_version_range_key(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"]["introduced_in"] = "1.0"
    with pytest.raises(KBError, match="unrecognized version_range key 'introduced_in'"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_unknown_nested_key_coexisting_with_valid_bounds(tmp_path):
    """The rejection is not softened by otherwise interpretable bounds."""
    record = _cve_record()
    record["affected_products"][0]["version_range"]["min_affected"] = "3.2"
    with pytest.raises(KBError, match="declared but never consumed"):
        _load_single_cve(tmp_path, record)


def test_loader_accepts_all_canonical_nested_keys(tmp_path):
    record = _cve_record()
    record["affected_products"][0]["version_range"] = {
        "version_field": "firmware",
        "version_scheme": "numeric",
        "version_start_including": "2.0",
        "version_end_excluding": "3.0",
    }
    kb = _load_single_cve(tmp_path, record)
    assert kb.cve_intelligence["CVE-2099-0002"].data["affected_products"][0][
        "version_range"
    ]["version_scheme"] == "numeric"


# ---------------------------------------------------------------------------
# Rev2 (D-7): substantive row-level source evidence on opt-in records
# ---------------------------------------------------------------------------

def _optin_record():
    record = _cve_record()
    record["automatic_applicability"] = True
    record["source_ids"] = ["SSA-1234"]
    record["affected_products"][0]["source_refs"] = ["SSA-1234"]
    return record


def test_loader_rejects_optin_row_ref_absent_from_registry(tmp_path):
    """D-7 negative: an id that does not exist in sources.yaml."""
    record = _optin_record()
    record["affected_products"][0]["source_refs"] = ["SSA-DOES-NOT-EXIST"]
    with pytest.raises(KBError, match="does not resolve against sources.yaml"):
        _load_single_cve(tmp_path, record, sources=VALID_SOURCES_YAML)


def test_loader_rejects_optin_row_ref_without_registry(tmp_path):
    """D-7 negative: declared refs without any sources.yaml cannot resolve."""
    record = _optin_record()
    with pytest.raises(KBError, match="does not resolve against sources.yaml"):
        _load_single_cve(tmp_path, record)


def test_loader_rejects_optin_row_ref_of_tool_documentation_type(tmp_path):
    """D-7 negative: the id exists but its type (tool_documentation) is not
    authorized to back product/versions applicability."""
    record = _optin_record()
    record["source_ids"] = ["SSA-1234", "NMAP-DOCS"]
    record["affected_products"][0]["source_refs"] = ["NMAP-DOCS"]
    with pytest.raises(KBError, match="tool_documentation.*not authorized"):
        _load_single_cve(tmp_path, record, sources=VALID_SOURCES_YAML)


def test_loader_rejects_optin_row_ref_absent_from_record_source_ids(tmp_path):
    """D-7 negative: globally valid, authorized source of ANOTHER advisory."""
    record = _optin_record()
    record["affected_products"][0]["source_refs"] = ["OTHER-ADVISORY"]
    with pytest.raises(KBError, match="not listed in the record source_ids"):
        _load_single_cve(tmp_path, record, sources=VALID_SOURCES_YAML)


def test_loader_accepts_optin_row_with_authorized_associated_source(tmp_path):
    """D-7 positive control: relevant primary source, correctly associated."""
    kb = _load_single_cve(tmp_path, _optin_record(), sources=VALID_SOURCES_YAML)
    assert kb.source_registry["SSA-1234"]["type"] == "vendor_security_advisory"
    assert kb.cve_intelligence["CVE-2099-0002"].data["affected_products"][0][
        "source_refs"
    ] == ["SSA-1234"]


def test_loader_ignores_source_ref_substance_without_opt_in(tmp_path):
    """Without the opt-in there is no promotion path, so the substantive
    evidence contract stays silent (the record still loads)."""
    record = _cve_record()
    record["source_ids"] = ["SSA-1234"]
    record["affected_products"][0]["source_refs"] = ["NMAP-DOCS"]
    kb = _load_single_cve(tmp_path, record, sources=VALID_SOURCES_YAML)
    assert "CVE-2099-0002" in kb.cve_intelligence


def test_loader_rejects_automatic_record_without_row_source_refs(tmp_path):
    record = _cve_record(automatic_applicability=True)
    record["source_ids"] = ["SSA-1234"]
    with pytest.raises(KBError, match="row-level source_refs is required"):
        _load_single_cve(tmp_path, record, sources=VALID_SOURCES_YAML)


def test_kb_entry_byte_cap(tmp_path, monkeypatch):
    import engine.kb as kb_module

    monkeypatch.setattr(kb_module, "_MAX_ENTRY_BYTES", 16)
    big = tmp_path / "oversized.yaml"
    big.write_text("id: " + "x" * 64 + "\n", encoding="utf-8")
    with pytest.raises(KBError, match="byte limit"):
        kb_module._read_yaml(big)
