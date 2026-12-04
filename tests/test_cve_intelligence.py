from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from engine.cve_intelligence import assess_cve_intelligence
from engine.orchestrator.agent import Orchestrator
from engine.reporting.models import build_assessment
from twin.models import Asset


def _wincc_twin(base, version: str = "V8.0 Update 10"):
    asset = Asset(
        id="WCC-TEST",
        name="SIMATIC WinCC",
        type="HMI",
        zone=next(iter(base.zones)),
        vendor="Siemens",
        product="SIMATIC WinCC V8.0",
        software_version=version,
    )
    return replace(base, assets={asset.id: asset})


def _promotion_fixture(base, *, automatic=True, confidence="high",
                       version_field="firmware", model="PLC-900"):
    asset = Asset(
        id="PLC-PROMOTE",
        name="Acme Controller",
        type="PLC",
        zone=next(iter(base.zones)),
        vendor="Acme",
        product="Acme Controller",
        model=model or "unknown",
        catalog_number="AC-900",
        firmware="2.2",
    )
    record = {
        "cve_id": "CVE-2099-0001",
        "title": "Test controller vulnerability",
        "summary": "A documented controller vulnerability.",
        "automatic_applicability": automatic,
        # D-1 policy: automatic promotion requires the final review state
        # (primary_sources_cross_checked) on top of high confidence.
        "review": {"status": "primary_sources_cross_checked", "confidence": confidence},
        "source_ids": ["TEST-SOURCE"],
        "references": ["https://example.invalid/advisory"],
        "mitigations": ["Apply the vendor-approved update."],
        "knowledge_links": {"posture_record": "VUL-TEST", "attack_techniques": []},
        "affected_products": [{
            "vendor": "Acme",
            "product": "Acme Controller",
            **({"model": model} if model else {}),
            # Rev1: records opting into automatic promotion must carry
            # row-level source_refs on every structured row.
            "source_refs": ["TEST-SOURCE"],
            "version_range": {
                **({"version_field": version_field} if version_field else {}),
                "version_start_including": "2.0",
                "version_end_excluding": "3.0",
            },
        }],
    }
    entry = SimpleNamespace(
        data=record,
        source_path="intelligence/vulnerabilities/CVE-2099-0001.yaml",
        source_sha256="a" * 64,
    )
    posture = SimpleNamespace(severity="high", techniques=("T0889",))
    twin = replace(base, assets={asset.id: asset})
    kb = SimpleNamespace(
        cve_intelligence={"CVE-2099-0001": entry},
        vulns={"VUL-TEST": posture},
        # Rev2 (D-7): the gate resolves row-level source_refs against the
        # source registry carried by the knowledge base.
        source_registry={
            "TEST-SOURCE": {
                "id": "TEST-SOURCE",
                "type": "vendor_security_advisory",
                "organization": "Acme PSIRT",
                "url": "https://example.invalid/advisory",
            },
            "NMAP-DOCS": {
                "id": "NMAP-DOCS",
                "type": "tool_documentation",
                "organization": "Nmap Project",
                "url": "https://example.invalid/nmap",
            },
            "OTHER-ADVISORY": {
                "id": "OTHER-ADVISORY",
                "type": "vendor_security_advisory",
                "organization": "Other Vendor PSIRT",
                "url": "https://example.invalid/other-advisory",
            },
        },
    )
    return twin, kb


def test_knowledge_base_loads_cve_intelligence_separately(knowledge):
    assert len(knowledge.cve_intelligence) == 10
    assert "CVE-2026-59241" in knowledge.cve_intelligence
    entry = knowledge.cve_intelligence["CVE-2026-59241"]
    assert entry.source_path.endswith("CVE-2026-59241.yaml")
    assert len(entry.source_sha256) == 64
    registry_path = (
        Path(__file__).resolve().parents[1]
        / "knowledge"
        / "intelligence"
        / "sources.yaml"
    )
    assert knowledge.source_registry_path == "intelligence/sources.yaml"
    assert knowledge.source_registry_sha256 == hashlib.sha256(
        registry_path.read_bytes()
    ).hexdigest()
    # Registry re-reviewed 2026-11-24 together with the schema v2 source
    # contract round; the pinned date guards the reviewed
    # registry the tests actually exercise.
    assert knowledge.source_registry_reviewed_at == "2026-11-24"
    source_path = (
        Path(__file__).resolve().parents[1]
        / "knowledge"
        / "intelligence"
        / "vulnerabilities"
        / "CVE-2026-59241.yaml"
    )
    assert entry.source_sha256 == hashlib.sha256(source_path.read_bytes()).hexdigest()
    assert entry.data["automatic_applicability"] is False
    assert "CVE-2026-59241" not in knowledge.vulns


def test_wincc_matrix_creates_traceable_affected_candidate_but_not_finding(
    water_twin, knowledge
):
    twin = _wincc_twin(water_twin)
    assessments, findings = assess_cve_intelligence(twin, knowledge)

    item = next(
        result for result in assessments
        if result.cve_id == "CVE-2026-59241" and result.asset_id == "WCC-TEST"
    )
    assert item.status == "AFFECTED"
    assert item.product_rows == (2,)
    assert item.version_field == "software_version"
    assert item.installed_version == "V8.0 Update 10"
    assert len(item.identity_sha256) == 64
    assert len(item.source_sha256) == 64
    assert item.source_registry_sha256 == knowledge.source_registry_sha256
    assert item.source_registry_path == "intelligence/sources.yaml"
    assert item.source_registry_reviewed_at == "2026-11-24"
    assert {
        (source["source_id"], source["scope"], source["product_row"])
        for source in item.source_evidence
    } == {
        ("SIEMENS-SSA-550198", "record", None),
        ("CISA-ICS", "record", None),
    }
    assert all(source["resolution"] == "resolved" for source in item.source_evidence)
    assert all(source["url"].startswith("https://") for source in item.source_evidence)
    serialized = item.to_dict()
    assert serialized["source_evidence"] == [dict(source) for source in item.source_evidence]
    assert item.promotion_eligible is False
    assert any("automatic_applicability" in blocker for blocker in item.promotion_blockers)
    assert findings == []


def test_wincc_fixed_update_is_retained_as_fixed_evidence(water_twin, knowledge):
    twin = _wincc_twin(water_twin, "V8.0 Update 11")
    assessments, findings = assess_cve_intelligence(twin, knowledge)

    item = next(
        result for result in assessments
        if result.cve_id == "CVE-2026-59241" and result.asset_id == "WCC-TEST"
    )
    assert item.status == "FIXED"
    assert item.promotion_eligible is False
    assert findings == []


def test_unknown_installed_version_remains_potential_not_promoted(water_twin, knowledge):
    twin = _wincc_twin(water_twin, "unknown")
    assessments, findings = assess_cve_intelligence(twin, knowledge)

    item = next(
        result for result in assessments
        if result.cve_id == "CVE-2026-59241" and result.asset_id == "WCC-TEST"
    )
    assert item.status == "POTENTIALLY_AFFECTED"
    assert item.promotion_eligible is False
    assert findings == []


def test_unrelated_product_does_not_create_cve_candidate(water_twin, knowledge):
    twin = _wincc_twin(water_twin, "V8.0 Update 10")
    asset = twin.assets["WCC-TEST"]
    twin = replace(
        twin,
        assets={"WCC-TEST": replace(asset, product="Unrelated HMI")},
    )
    assessments, findings = assess_cve_intelligence(twin, knowledge)
    assert not any(
        item.cve_id == "CVE-2026-59241" and item.asset_id == "WCC-TEST"
        for item in assessments
    )
    assert findings == []


def test_explicit_exact_identity_and_version_gates_promote_finding(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    assessments, findings = assess_cve_intelligence(twin, kb)

    assert len(assessments) == 1
    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is True
    assert assessments[0].promotion_blockers == ()
    evidence = assessments[0].source_evidence
    assert len(evidence) == 2
    record_source = next(item for item in evidence if item["scope"] == "record")
    row_source = next(item for item in evidence if item["scope"] == "affected_product_row")
    assert record_source["source_id"] == "TEST-SOURCE"
    assert record_source["product_row"] is None
    assert row_source["source_id"] == "TEST-SOURCE"
    assert row_source["product_row"] == 1
    assert row_source["organization"] == "Acme PSIRT"
    assert row_source["type"] == "vendor_security_advisory"
    assert row_source["url"] == "https://example.invalid/advisory"
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "CVE:CVE-2099-0001:PLC-PROMOTE"
    assert finding.severity == "high"
    assert any("source record SHA-256" in item for item in finding.evidence)
    assert finding.extra["source_sha256"] == "a" * 64
    assert finding.extra["source_evidence"] == [dict(item) for item in evidence]


@pytest.mark.parametrize(
    ("automatic", "confidence", "version_field", "model", "expected_blocker"),
    [
        (False, "high", "firmware", "PLC-900", "automatic_applicability"),
        (True, "medium", "firmware", "PLC-900", "confidence must be high"),
        (True, "high", None, "PLC-900", "version_field must explicitly select"),
        (True, "high", "firmware", None, "exact identity requires"),
    ],
)
def test_promotion_fails_closed_when_any_gate_is_missing(
    water_twin, automatic, confidence, version_field, model, expected_blocker
):
    twin, kb = _promotion_fixture(
        water_twin,
        automatic=automatic,
        confidence=confidence,
        version_field=version_field,
        model=model,
    )
    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is False
    assert any(expected_blocker in item for item in assessments[0].promotion_blockers)
    assert findings == []



def test_promotion_requirements_must_exist_on_the_same_product_matrix_row(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    exact_row = dict(record["affected_products"][0])
    exact_row["version_range"] = dict(exact_row["version_range"])
    exact_row["version_range"].pop("version_field")
    version_row = dict(exact_row)
    version_row.pop("model")
    version_row["version_range"] = dict(version_row["version_range"])
    version_row["version_range"]["version_field"] = "firmware"
    record["affected_products"] = [exact_row, version_row]

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is False
    assert any("same affected_products row" in item for item in assessments[0].promotion_blockers)
    assert findings == []


def test_product_prefix_is_not_accepted_as_exact_identity_for_promotion(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    row = kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0]
    row["product_prefix"] = "Acme Cont"
    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is False
    assert any("exact identity requires" in item for item in assessments[0].promotion_blockers)
    assert findings == []


def test_identity_matched_conflicting_matrix_rows_fail_closed(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    conflicting = dict(record["affected_products"][0])
    conflicting["version_range"] = dict(conflicting["version_range"])
    conflicting["version_range"]["version_scheme"] = "unsupported-scheme"
    record["affected_products"].append(conflicting)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    assert "conflicting identity-matched" in assessments[0].reason
    assert assessments[0].promotion_eligible is False
    assert findings == []





def test_unrelated_unknown_row_does_not_hide_identity_matched_out_of_range_row(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    asset = twin.assets["PLC-PROMOTE"]
    twin = replace(twin, assets={"PLC-PROMOTE": replace(asset, firmware="1.0")})
    record = kb.cve_intelligence["CVE-2099-0001"].data
    record["affected_products"].append({
        "vendor": "Other Vendor",
        "product": "Other Controller",
        "version_field": "unsupported_field",
        "version_range": {"version_start_including": "1.0"},
    })

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert len(assessments) == 1
    assert assessments[0].status == "NOT_AFFECTED"
    assert assessments[0].product_rows == (1,)
    assert "outside version_start_including" in assessments[0].reason
    assert findings == []

def test_unknown_product_is_retained_only_with_partial_vendor_identity(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    asset = twin.assets["PLC-PROMOTE"]
    twin = replace(
        twin,
        assets={"PLC-PROMOTE": replace(asset, product="unknown")},
    )

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert len(assessments) == 1
    assert assessments[0].status == "UNKNOWN"
    assert assessments[0].promotion_eligible is False
    assert any("identity was not confirmed" in item for item in assessments[0].promotion_blockers)
    assert findings == []


def test_assets_without_related_vendor_identity_do_not_create_cve_noise(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    asset = twin.assets["PLC-PROMOTE"]
    twin = replace(
        twin,
        assets={
            "PLC-PROMOTE": replace(
                asset, vendor="unknown", product="unknown", model="unknown",
                catalog_number="unknown",
            )
        },
    )

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments == []
    assert findings == []

def test_out_of_range_identity_match_retains_product_row_and_reason(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    asset = twin.assets["PLC-PROMOTE"]
    twin = replace(twin, assets={"PLC-PROMOTE": replace(asset, firmware="1.0")})

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert len(assessments) == 1
    assert assessments[0].status == "NOT_AFFECTED"
    assert assessments[0].product_rows == (1,)
    assert "outside version_start_including" in assessments[0].reason
    assert assessments[0].promotion_eligible is False
    assert findings == []

def test_nested_version_range_overrides_top_level_version_selector(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    asset = twin.assets["PLC-PROMOTE"]
    twin = replace(
        twin,
        assets={
            "PLC-PROMOTE": replace(
                asset, software_version="2.2", firmware="not-a-version"
            )
        },
    )
    row = kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0]
    row["version_field"] = "firmware"
    row["version_range"]["version_field"] = "software_version"

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].version_field == "software_version"
    assert assessments[0].installed_version == "2.2"
    assert assessments[0].promotion_eligible is True
    assert len(findings) == 1


def test_assessment_exposes_source_review_and_inventory_identity(water_twin, knowledge):
    twin = _wincc_twin(water_twin)
    assessments, _findings = assess_cve_intelligence(twin, knowledge)
    item = next(
        result for result in assessments
        if result.cve_id == "CVE-2026-59241" and result.asset_id == "WCC-TEST"
    )

    assert item.record_type == "vendor_advisory"
    assert item.review_confidence == "high"
    assert item.review_status == "primary_sources_cross_checked"
    assert item.automatic_applicability is False
    assert item.asset_identity["vendor"] == "Siemens"
    assert item.asset_identity["product"] == "SIMATIC WinCC V8.0"


def test_orchestrator_includes_cve_assessments_in_json_and_markdown_reports(
    water_twin, knowledge, tmp_path
):
    twin = _wincc_twin(water_twin)
    result = Orchestrator(
        twin=twin,
        kb=knowledge,
        report_dir=tmp_path / "report",
    ).run()

    assert result.exit_code == 0
    assessment = build_assessment(result.context, tool_version="test")
    cve = assessment["cve_intelligence"]
    assert cve["records_loaded"] == 10
    item = next(
        entry for entry in cve["assessments"]
        if entry["cve_id"] == "CVE-2026-59241" and entry["asset_id"] == "WCC-TEST"
    )
    assert item["status"] == "AFFECTED"
    assert item["promotion_eligible"] is False
    assert cve["promoted_finding_count"] == 0
    markdown = result.report_md.read_text(encoding="utf-8")
    assert "CVE intelligence applicability" in markdown
    assert "vendor=Siemens" in markdown
    assert "confidence=high" in markdown
    assert item["asset_identity"]["product"] == "SIMATIC WinCC V8.0"
    assert item["record_type"] == "vendor_advisory"


# ---------------------------------------------------------------------------
# D-1: review.status promotion policy (shared contract in engine.cve_policy)
# ---------------------------------------------------------------------------

def _status_variant(base, status, *, confidence="high"):
    twin, kb = _promotion_fixture(base, confidence=confidence)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    if status is None:
        record["review"].pop("status", None)
    else:
        record["review"]["status"] = status
    return twin, kb


@pytest.mark.parametrize(
    "status",
    [
        "needs_review",
        "primary_source_cross_checked_partial_product_matrix",
        "primary_source_cross_checked_with_mapping_caveat",
    ],
)
def test_intermediate_review_states_block_automatic_promotion(water_twin, status):
    twin, kb = _status_variant(water_twin, status)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is False
    assert any(
        "does not authorize automatic promotion" in item
        for item in assessments[0].promotion_blockers
    )
    assert findings == []


def test_missing_review_status_blocks_promotion(water_twin):
    twin, kb = _status_variant(water_twin, None)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].promotion_eligible is False
    assert any(
        "review.status is missing" in item
        for item in assessments[0].promotion_blockers
    )
    assert findings == []


def test_unrecognized_review_status_blocks_promotion(water_twin):
    twin, kb = _status_variant(water_twin, "vendor_blog_summary")

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].promotion_eligible is False
    assert any(
        "not a recognized review state" in item
        for item in assessments[0].promotion_blockers
    )
    assert findings == []


def test_final_review_state_with_high_confidence_and_opt_in_promotes(water_twin):
    twin, kb = _status_variant(water_twin, "primary_sources_cross_checked")

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].promotion_eligible is True
    assert assessments[0].promotion_blockers == ()
    assert len(findings) == 1
    assert findings[0].id == "CVE:CVE-2099-0001:PLC-PROMOTE"


def test_high_confidence_alone_is_not_treated_as_approval(water_twin):
    """D-1: confidence=high without a review.status must never promote."""
    twin, kb = _status_variant(water_twin, None)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    assert record["review"]["confidence"] == "high"

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].promotion_eligible is False
    assert findings == []


# ---------------------------------------------------------------------------
# D-2/D-3: canonical affected_products normalization at the promotion gate
# ---------------------------------------------------------------------------

def _rewrite_single_row(kb, row):
    record = kb.cve_intelligence["CVE-2099-0001"].data
    record["affected_products"] = [row]
    return record


def test_top_level_version_bounds_are_consumed_and_can_promote(water_twin):
    """Isolated top-level bounds are legacy aliases: the comparator and the
    promotion gate must both consume them (no declared-but-unconsumed matrix)."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    bounds = row.pop("version_range")
    row["version_field"] = bounds["version_field"]
    row["version_start_including"] = bounds["version_start_including"]
    row["version_end_excluding"] = bounds["version_end_excluding"]
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is True
    assert len(findings) == 1


def test_nested_all_versions_affected_with_top_level_bound_is_rejected(water_twin):
    """all_versions_affected=true plus a boundary in ANY location is a
    contradiction: never AFFECTED, never promoted."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    bounds = row.pop("version_range")
    row["version_field"] = bounds["version_field"]
    row["version_end_excluding"] = bounds["version_end_excluding"]
    row["version_range"] = {"all_versions_affected": True}
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "rejected by canonical normalization" in joined
    assert "all_versions_affected=true conflicts with explicit version boundaries" in joined
    assert findings == []


def test_top_level_all_versions_affected_with_nested_bounds_is_rejected(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["all_versions_affected"] = True
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "rejected by canonical normalization" in joined
    assert findings == []


def test_conflicting_top_level_and_nested_bounds_are_rejected(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    # version_range.version_end_excluding stays "3.0"; the top-level alias
    # disagrees -> ambiguous declaration, the row must be rejected.
    row["version_end_excluding"] = "9.9"
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "ambiguous version bound 'version_end_excluding'" in joined
    assert findings == []


def test_descriptive_top_level_fixed_version_is_never_a_structured_limit(water_twin):
    """Real-corpus texts like "V3.0 or later" are descriptive only: they must
    not satisfy the machine-readable scope gate nor become numeric bounds."""
    twin, kb = _promotion_fixture(water_twin)
    row = {
        "vendor": "Acme",
        "product": "Acme Controller",
        "model": "PLC-900",
        "fixed_version": "V3.0 or later",
        "affected_versions": "All versions before V3.0",
    }
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "POTENTIALLY_AFFECTED"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "structured version boundary or all_versions_affected=true is required" in joined
    assert findings == []


def test_uninterpretable_nested_bound_blocks_promotion(water_twin):
    """A boundary the comparator cannot parse must also fail the gate (D-3)."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["version_range"] = dict(row["version_range"])
    row["version_range"]["version_end_excluding"] = "not-a-version"
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "not interpretable by the comparator" in joined
    assert findings == []


def test_fixed_version_only_open_lower_bound_is_capped_and_blocked(water_twin):
    """Rev1: version_range.fixed_version as the ONLY structured boundary is a
    fix statement, not an assertion that all earlier versions are affected.
    Versions below are capped at POTENTIALLY_AFFECTED and promotion is
    blocked until the curator declares version_start_* or attests
    all_earlier_versions_affected: true."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["version_range"] = {"version_field": "firmware", "fixed_version": "3.0"}
    _rewrite_single_row(kb, row)

    below = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="2.9")
    })
    assessments, findings = assess_cve_intelligence(below, kb)
    assert assessments[0].status == "POTENTIALLY_AFFECTED"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "fixed_version is the only structured version bound" in joined
    assert findings == []

    at_fixed = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="3.0")
    })
    assessments, findings = assess_cve_intelligence(at_fixed, kb)
    assert assessments[0].status == "FIXED"
    assert assessments[0].promotion_eligible is False
    assert findings == []


def test_attested_fixed_version_only_promotes(water_twin):
    """Rev1: with the explicit all_earlier_versions_affected attestation and
    row-level source_refs, a fixed_version-only row keeps the formal (-inf,
    fixed) semantics and can promote."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    _rewrite_single_row(kb, row)

    below = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="2.9")
    })
    assessments, findings = assess_cve_intelligence(below, kb)
    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is True
    assert len(findings) == 1


def test_attested_fixed_version_only_without_row_evidence_is_blocked(water_twin):
    """Rev1: the attestation authorizes the (-inf, fixed) semantics, but the
    promotion path still demands row-level source_refs evidence."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row.pop("source_refs")
    row["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "row-level source_refs is required" in joined
    assert findings == []


def test_structured_row_without_source_refs_blocks_automatic_promotion(water_twin):
    """Rev1: the record-level review state is necessary but not sufficient;
    every structured row must cite row-level evidence."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row.pop("source_refs")
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "row-level source_refs is required" in joined
    assert findings == []


def test_row_evidence_not_required_without_opt_in(water_twin):
    """Rev1: without the automatic_applicability opt-in the missing row-level
    evidence must not add noise on top of the closed opt-in gate."""
    twin, kb = _promotion_fixture(water_twin, automatic=False)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row.pop("source_refs")
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    joined = " | ".join(assessments[0].promotion_blockers)
    assert "row-level source_refs is required" not in joined
    assert "record must explicitly set automatic_applicability: true" in joined
    assert findings == []


def test_unrecognized_row_key_is_declared_but_never_consumed_rejection(water_twin):
    """D-3: a declared-but-unconsumed version matrix must be rejected, not
    silently ignored by comparator and promotion."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["versions"] = "2.0 to 3.0"
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "declared but never consumed" in joined
    assert findings == []


# ---------------------------------------------------------------------------
# Rev2 (D-6): unknown keys nested inside version_range can never promote
# ---------------------------------------------------------------------------

def test_unknown_nested_version_range_key_blocks_promotion(water_twin):
    """Rev2 (D-6): a valid-bounds row carrying an unconsumed nested key is
    rejected by the canonical normalization, so the comparator yields UNKNOWN
    and the promotion gate blocks with the same diagnostic."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["version_range"] = {
        "version_field": "firmware",
        "version_start_including": "2.0",
        "version_end_excluding": "3.0",
        "introduced_in": "1.0",
    }
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "UNKNOWN"
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "rejected by canonical normalization" in joined
    assert "unrecognized version_range key 'introduced_in'" in joined
    assert findings == []


# ---------------------------------------------------------------------------
# Rev2 (D-7): row-level source_refs must be substantive evidence
# ---------------------------------------------------------------------------

def test_row_evidence_tool_documentation_type_blocks_promotion(water_twin):
    """D-7 negative: NMAP-DOCS resolves in sources.yaml but its
    tool_documentation type is not authorized as applicability evidence."""
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    record["source_ids"] = ["TEST-SOURCE", "NMAP-DOCS"]
    row = dict(record["affected_products"][0])
    row["source_refs"] = ["NMAP-DOCS"]
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].promotion_eligible is False
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "tool_documentation" in joined
    assert "not authorized as product-applicability evidence" in joined
    assert findings == []


def test_row_evidence_unresolvable_ref_blocks_promotion(water_twin):
    """D-7 negative: an id that does not exist in sources.yaml."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["source_refs"] = ["SSA-DOES-NOT-EXIST"]
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    joined = " | ".join(assessments[0].promotion_blockers)
    assert "does not resolve against sources.yaml" in joined
    assert findings == []


def test_row_evidence_source_of_another_advisory_blocks_promotion(water_twin):
    """D-7 negative: the source is globally valid with an authorized type but
    belongs to another advisory (absent from the record source_ids)."""
    twin, kb = _promotion_fixture(water_twin)
    row = dict(kb.cve_intelligence["CVE-2099-0001"].data["affected_products"][0])
    row["source_refs"] = ["OTHER-ADVISORY"]
    _rewrite_single_row(kb, row)

    assessments, findings = assess_cve_intelligence(twin, kb)

    joined = " | ".join(assessments[0].promotion_blockers)
    assert "not listed in the record source_ids" in joined
    assert findings == []


def test_relevant_primary_source_row_retains_promotion(water_twin):
    """Rev2 positive control: a valid row whose row-level evidence is a
    relevant primary source (vendor security advisory) correctly associated
    with the CVE record keeps the promotion path open."""
    twin, kb = _promotion_fixture(water_twin)
    assessments, findings = assess_cve_intelligence(twin, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is True
    assert assessments[0].promotion_blockers == ()
    assert len(findings) == 1


# ---------------------------------------------------------------------------
# Rev2 mandatory integration: the strongest legitimate-looking row must never
# produce a formal finding when its evidence is irrelevant or its version
# matrix carries an unconsumed nested key.
# ---------------------------------------------------------------------------

def _mandatory_profile_row(record):
    """Exact identity + interpretable fixed_version bound + attestation."""
    row = dict(record["affected_products"][0])
    row["version_range"] = {
        "version_field": "firmware",
        "fixed_version": "3.0",
        "all_earlier_versions_affected": True,
    }
    return row


def test_integrated_profile_with_irrelevant_source_never_promotes(water_twin):
    """Mandatory integration (D-7): exact identity, interpretable bounds,
    automatic_applicability, final review state, high confidence,
    all_earlier_versions_affected and an irrelevant row source_refs
    (tool documentation) can never produce a formal finding."""
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    record["source_ids"] = ["TEST-SOURCE", "NMAP-DOCS"]
    row = _mandatory_profile_row(record)
    row["source_refs"] = ["NMAP-DOCS"]
    _rewrite_single_row(kb, row)

    below = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="2.9")
    })
    assessments, findings = assess_cve_intelligence(below, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is False
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "tool_documentation" in joined
    assert "not authorized as product-applicability evidence" in joined
    assert findings == []


def test_integrated_profile_with_unknown_nested_key_never_promotes(water_twin):
    """Mandatory integration (D-6): the same strongest legitimate-looking row
    carrying an unknown key inside version_range can never produce a formal
    finding - the row is rejected by the shared normalization contract."""
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    row = _mandatory_profile_row(record)
    row["version_range"]["branch_scope"] = "maintenance-branch-2"
    _rewrite_single_row(kb, row)

    below = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="2.9")
    })
    assessments, findings = assess_cve_intelligence(below, kb)

    assert assessments[0].status == "UNKNOWN"
    assert assessments[0].promotion_eligible is False
    joined = " | ".join(assessments[0].promotion_blockers)
    assert "unrecognized version_range key 'branch_scope'" in joined
    assert findings == []


def test_integrated_profile_with_relevant_source_still_promotes(water_twin):
    """Mandatory integration positive control: the attested fixed_version-only
    row with a relevant, correctly associated primary source keeps the formal
    promotion path."""
    twin, kb = _promotion_fixture(water_twin)
    record = kb.cve_intelligence["CVE-2099-0001"].data
    row = _mandatory_profile_row(record)
    row["source_refs"] = ["TEST-SOURCE"]
    _rewrite_single_row(kb, row)

    below = replace(twin, assets={
        "PLC-PROMOTE": replace(twin.assets["PLC-PROMOTE"], firmware="2.9")
    })
    assessments, findings = assess_cve_intelligence(below, kb)

    assert assessments[0].status == "AFFECTED"
    assert assessments[0].promotion_eligible is True
    assert assessments[0].promotion_blockers == ()
    assert len(findings) == 1



def test_unresolved_source_ids_remain_visible_in_assessment(water_twin):
    twin, kb = _promotion_fixture(water_twin)
    kb.source_registry.pop("TEST-SOURCE")
    assessments, findings = assess_cve_intelligence(twin, kb)

    assert len(assessments) == 1
    item = assessments[0]
    assert item.promotion_eligible is False
    assert any("does not resolve against sources.yaml" in blocker
               for blocker in item.promotion_blockers)
    assert len(item.source_evidence) == 2
    assert all(source["resolution"] == "unresolved" for source in item.source_evidence)
    assert all(source["url"] == "" for source in item.source_evidence)
    assert findings == []
