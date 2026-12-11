import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INTEL = ROOT / "knowledge" / "intelligence"


def read_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_intelligence_cve_records_have_sources_and_safe_validation():
    paths = sorted((INTEL / "vulnerabilities").glob("CVE-*.yaml"))
    assert len(paths) >= 7
    for path in paths:
        record = read_yaml(path)
        assert re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", record["cve_id"])
        assert record["reviewed_at"]
        assert record.get("affected_products") or record.get("affected_product_families")
        assert record.get("validation") or record.get("applicability_requirements")
        assert record["mitigations"]
        assert record["references"]
        policy = record.get("execution_policy") or record.get("assessment_policy")
        assert policy
        assert policy.get("exploit_content_included", policy.get("payload_included")) is False
        assert all(item.startswith("https://") for item in record["references"])


def test_each_intelligence_cve_has_a_posture_record():
    mapping = {
        "CVE-2021-22681": "VUL-CVE-2021-22681",
        "CVE-2022-38465": "VUL-CVE-2022-38465",
        "CVE-2025-40943": "VUL-CVE-2025-40943",
        "CVE-2025-9124": "VUL-CVE-2025-9124",
        "CVE-2025-9066": "VUL-CVE-2025-9066",
        "CVE-2025-9364": "VUL-CVE-2025-9364",
        "CVE-2026-11317": "VUL-CVE-2026-11317",
        "CVE-2026-44414": "VUL-CVE-2026-44414",
        "CVE-2026-44415": "VUL-CVE-2026-44415",
        "CVE-2026-59241": "VUL-CVE-2026-59241",
    }
    for path in sorted((INTEL / "vulnerabilities").glob("CVE-*.yaml")):
        record = read_yaml(path)
        posture = ROOT / "knowledge" / "vulns" / (mapping[record["cve_id"]] + ".yaml")
        assert posture.is_file()
        assert read_yaml(posture)["id"] == mapping[record["cve_id"]]


def test_tool_catalog_is_data_not_execution_authority():
    catalog = read_yaml(INTEL / "tools.yaml")
    assert catalog["execution_contract"]["automatically_executed_by_current_runtime"] is False
    assert catalog["execution_contract"]["never_interpolate_untrusted_model_text"] is True
    tools = {item["id"]: item for item in catalog["tools"]}
    assert {"NMAP", "WIRESHARK-TSHARK", "TCPDUMP", "ZEEK", "GREENBONE-OPENVAS"} <= set(tools)
    for tool in catalog["tools"]:
        for profile in tool.get("profiles", []):
            if profile["mode"] != "offline_analysis":
                assert profile["default_enabled"] is False
                assert "prerequisites" in profile
                assert "effect" in profile


def test_protocol_registry_contains_major_ot_protocols():
    registry = read_yaml(INTEL / "protocols.yaml")
    ids = {item["id"] for item in registry["protocols"]}
    assert {"MODBUS-TCP", "S7COMM", "ETHERNET-IP", "OPC-UA", "IEC-60870-5-104", "DNP3"} <= ids


def test_product_catalog_requires_exact_identity_for_matching():
    catalog = read_yaml(INTEL / "products.yaml")
    assert {"vendor", "product_family", "exact_model_or_catalog_number", "firmware_or_software_version"} <= set(
        catalog["identity_policy"]["required_for_vulnerability_match"]
    )
    assert len(catalog["families"]) >= 6


def test_technology_domain_catalog_is_versioned_source_linked_and_non_authorizing():
    taxonomy = read_yaml(INTEL / "technology-domains.yaml")
    sources = {item["id"] for item in read_yaml(INTEL / "sources.yaml")["sources"]}
    product_families = {
        item["id"] for item in read_yaml(INTEL / "products.yaml")["families"]
    }
    domains = taxonomy["domains"]
    domain_map = {item["id"]: item for item in domains}

    assert taxonomy["schema_version"] == 1
    assert taxonomy["policy"]["descriptive_only"] is True
    for key in (
        "automatic_product_matching", "automatic_vulnerability_matching",
        "automatic_technique_applicability", "automatic_testing",
        "assessment_authorization", "asset_identity_evidence",
    ):
        assert taxonomy["policy"][key] is False
    assert len(domain_map) == len(domains) == 31
    assert {family for item in domains for family in item["product_family_ids"]} == product_families
    for item in domains:
        assert item["source_ids"]
        assert set(item["source_ids"]) <= sources
        assert item["status"] in {"documented", "partial"}
        if item["parent_id"] is not None:
            assert item["parent_id"] in domain_map
    assert "ANDROID-SECURITY-BULLETINS" in sources


def test_protocol_registry_records_are_source_attributed_and_layer_accurate():
    registry = read_yaml(INTEL / "protocols.yaml")
    source_ids = {item["id"] for item in read_yaml(INTEL / "sources.yaml")["sources"]}
    protocols = registry["protocols"]
    assert len(protocols) >= 20
    assert registry["coverage_policy"]["exhaustive_claim"] is False
    assert registry["coverage_policy"]["port_match_confirms_vulnerability"] is False
    assert registry["coverage_policy"]["authorizes_active_testing"] is False
    assert len({item["id"] for item in protocols}) == len(protocols)
    for item in protocols:
        assert item["source_ids"]
        assert set(item["source_ids"]) <= source_ids
        assert item["reference"].startswith("https://")
        assert item["assessment"]
        if item.get("layer") in {"ethernet_l2", "serial"}:
            assert not item.get("default_ports")


def test_protocol_coverage_includes_distinct_ot_domains():
    registry = read_yaml(INTEL / "protocols.yaml")
    domains = {item.get("domain") for item in registry["protocols"]}
    # fieldbus covers the serial fieldbus families (PROFIBUS DP and
    # PROFINET DP variants catalogued with domain: fieldbus) (#141 item 10)
    assert {"telecontrol", "substation", "industrial_ethernet", "process_instrumentation",
            "building_automation", "industrial_messaging", "fieldbus"} <= domains


def test_cross_domain_coverage_is_source_linked_and_non_authorizing():
    catalog = read_yaml(INTEL / "coverage.yaml")
    source_ids = {item["id"] for item in read_yaml(INTEL / "sources.yaml")["sources"]}
    records = catalog["domains"]
    counts = {}
    for record in records:
        counts[record["category"]] = counts.get(record["category"], 0) + 1
        assert record["source_ids"]
        assert set(record["source_ids"]) <= source_ids
        assert record["reference"].startswith("https://")
        assert record["automatic_testing"] is False
        assert record["status"] in {"documented", "partial", "needs_review"}
    assert catalog["exhaustive_claim"] is False
    assert len({record["id"] for record in records}) == len(records)
    assert counts["operating_system"] >= 4
    assert counts["plc_language"] >= 4
    assert counts["logic_format"] >= 2
    assert counts["control_architecture"] >= 1
    assert counts["engineering_platform"] >= 1
    assert counts["vendor_platform"] >= 8
    assert counts["sector"] >= 5
