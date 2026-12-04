"""LAB-5 regression tests: CVE applicability across branch-scoped rows.

Regression coverage for the conflict-gate asymmetry documented in
``docs/audit/2026-11-02-lab-evaluation.md`` (LAB-5). A vendor matrix may
combine a wide prefix row (a legacy version branch) with exact per-line rows
(newer branches with vendor-published fixed versions). Those rows have
PROVABLY DISJOINT affected-version scopes, so a NOT_AFFECTED-by-version
verdict from one row is branch-scoped silence, never contradicting evidence
for a version that lives in another row's branch. Genuine contradictions
(overlapping scopes, unprovable scopes, FIXED verdicts, all-versions rows)
must keep failing closed to UNKNOWN.
"""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from conftest import KNOWLEDGE_DIR, LABS_DIR

from engine.applicability import (
    ApplicabilityStatus,
    evaluate_cve_applicability,
    row_affected_version_scope,
    version_scopes_comparable,
    version_scopes_disjoint,
)
from engine.cve_intelligence import assess_cve_intelligence
from engine.cve_matrix import normalize_product_row
from engine.kb import KnowledgeBase
from twin.adapters.yaml_loader import load_twin
from twin.models import Asset

MULTI_VENDOR_LAB = LABS_DIR / "multi_vendor_utility_lab.yaml"
ARM64_CVES = ("CVE-2026-44414", "CVE-2026-44415")
EDGE_PREFIX = "Industrial Edge Device Kit - arm64 "


# ---------------------------------------------------------------------------
# Scope algebra (engine.applicability)
# ---------------------------------------------------------------------------

def _scope(version_range: dict) -> tuple | None:
    row = {"vendor": "Acme", "product": "Acme Controller", "version_range": version_range}
    return row_affected_version_scope(normalize_product_row(row))


def test_scope_of_wide_and_exact_rows_in_curated_records():
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    for cve_id in ARM64_CVES:
        rows = kb.cve_intelligence[cve_id].data["affected_products"]
        wide = row_affected_version_scope(normalize_product_row(rows[0]))
        line27 = row_affected_version_scope(normalize_product_row(rows[2]))
        assert wide is not None and line27 is not None
        # Wide row: [V1.5.0, V1.26.0); exact V1.27 row: [V1.27.0, V1.27.1-1)
        assert wide.lower == ((1, 5, 0), True)
        assert wide.upper == ((1, 26, 0), False)
        assert line27.lower == ((1, 27, 0), True)
        assert line27.upper == ((1, 27, 1, 1), False)
        assert version_scopes_disjoint(wide, line27)


@pytest.mark.parametrize("left,right,expected", [
    # Adjacent branches sharing an exclusive/inclusive boundary: disjoint.
    ({"version_end_excluding": "1.26.0", "version_start_including": "1.5.0"},
     {"version_start_including": "1.26.0"}, True),
    # Shared boundary claimed inclusively by both rows: overlap (conservative).
    ({"version_end_including": "1.26.0", "version_start_including": "1.5.0"},
     {"version_start_including": "1.26.0"}, False),
    # Overlapping middles: never disjoint.
    ({"version_start_including": "1.0", "version_end_excluding": "4.0"},
     {"version_start_including": "1.0", "version_end_excluding": "2.0"}, False),
    # Nested ranges: overlap.
    ({"version_start_including": "1.0", "version_end_excluding": "3.0"},
     {"version_start_including": "2.0", "version_end_excluding": "2.5"}, False),
    # Strictly ordered ranges without a shared point: disjoint.
    ({"version_end_excluding": "2.0"},
     {"version_start_including": "3.0", "version_end_including": "4.0"}, True),
    # Open upper side vs a bounded branch fully inside it: overlap.
    ({"version_start_including": "1.0"},
     {"version_start_including": "5.0", "version_end_excluding": "6.0"}, False),
])
def test_scope_disjointness_boundaries(left, right, expected):
    left_scope, right_scope = _scope(left), _scope(right)
    assert left_scope is not None and right_scope is not None
    assert version_scopes_disjoint(left_scope, right_scope) is expected


@pytest.mark.parametrize("version_range", [
    # all_versions_affected claims everything: never provably disjoint.
    {"all_versions_affected": True},
    # No structured bounds: scope unknown.
    {},
    # Unparsable boundary: comparator would return UNKNOWN, scope unprovable.
    {"version_start_including": "1.0", "version_end_excluding": "not-a-version"},
    # Unsupported scheme: the comparator never runs numeric algebra on it.
    {"version_scheme": "vendor-magic", "version_start_including": "1.0"},
    # Empty/contradictory range: comparator flags it, scope stays unprovable.
    {"version_start_including": "3.0", "version_end_including": "2.0"},
])
def test_unprovable_scopes_return_none(version_range):
    assert _scope(version_range) is None

def test_scope_disjointness_requires_same_version_field_and_scheme():
    software = _scope({
        "version_field": "software_version",
        "version_scheme": "numeric",
        "version_start_including": "3.0",
        "version_end_excluding": "4.0",
    })
    firmware = _scope({
        "version_field": "firmware",
        "version_scheme": "numeric",
        "version_start_including": "1.0",
        "version_end_excluding": "2.0",
    })
    other_scheme = _scope({
        "version_field": "software_version",
        "version_scheme": "siemens-dotted-hyphen",
        "version_start_including": "1.0",
        "version_end_excluding": "2.0",
    })
    assert software is not None and firmware is not None and other_scheme is not None
    assert not version_scopes_comparable(software, firmware)
    assert not version_scopes_disjoint(software, firmware)
    assert not version_scopes_comparable(software, other_scheme)
    assert not version_scopes_disjoint(software, other_scheme)


def test_semantically_equal_bounds_use_exclusive_intersection():
    lower = _scope({
        "version_start_including": "1.2.0",
        "version_start_excluding": "1.2",
        "version_end_excluding": "2.0",
    })
    upper = _scope({
        "version_start_including": "1.0",
        "version_end_including": "2.0.0",
        "version_end_excluding": "2.0",
    })
    assert lower is not None and lower.lower == ((1, 2), False)
    assert upper is not None and upper.upper == ((2, 0), False)


def test_scope_of_rejected_row_is_none():
    row = {"vendor": "Acme", "product": "Acme Controller",
           "version_range": {"version_start_including": "1.0", "bogus_bound": "2.0"}}
    norm = normalize_product_row(row)
    assert norm.rejected
    assert row_affected_version_scope(norm) is None


def test_fixed_only_row_scope_is_open_lower():
    scope = _scope({"fixed_version": "2.5"})
    assert scope is not None
    assert scope.lower is None
    assert scope.upper == ((2, 5), False)


# ---------------------------------------------------------------------------
# Real curated records: exact-line verdicts recover, wide row unchanged
# ---------------------------------------------------------------------------

def _edge_asset(asset_id: str, line: str, version: str) -> Asset:
    return Asset(
        id=asset_id,
        name=f"Edge Device {line}",
        type="GATEWAY",
        zone="Z-OT",
        vendor="Siemens",
        product=f"{EDGE_PREFIX}{line}",
        software_version=version,
        firmware=version,
    )


@pytest.mark.parametrize("cve_id", ARM64_CVES)
def test_exact_line_assets_are_affected_again(cve_id):
    """V1.26/V1.27/V1.28 assets get the vendor's exact-line verdicts back."""
    twin = load_twin(MULTI_VENDOR_LAB)
    assets = {
        "EDGE-V126": _edge_asset("EDGE-V126", "V1.26", "V1.26.1-0"),
        "EDGE-V127": _edge_asset("EDGE-V127", "V1.27", "V1.27.0-2"),
        "EDGE-V128": _edge_asset("EDGE-V128", "V1.28", "V1.28.0-5"),
    }
    lab = replace(twin, assets=assets)
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    assessments, promoted = assess_cve_intelligence(lab, kb)
    by_asset = {a.asset_id: a for a in assessments if a.cve_id == cve_id}
    assert by_asset["EDGE-V126"].status == "AFFECTED"
    assert by_asset["EDGE-V126"].product_rows == (2,)
    assert by_asset["EDGE-V127"].status == "AFFECTED"
    assert by_asset["EDGE-V127"].product_rows == (3,)
    assert by_asset["EDGE-V128"].status == "AFFECTED"
    assert by_asset["EDGE-V128"].product_rows == (4,)
    # These records do not opt into automatic applicability: status improves,
    # promotion behavior must not change.
    assert not [f for f in promoted if f.id.endswith(":EDGE-V127")]


@pytest.mark.parametrize("cve_id", ARM64_CVES)
def test_fixed_boundaries_of_exact_lines_unchanged(cve_id):
    """Devices at the vendor-published fixed versions stay FIXED."""
    twin = load_twin(MULTI_VENDOR_LAB)
    assets = {
        "EDGE-V126F": _edge_asset("EDGE-V126F", "V1.26", "V1.26.2-1"),
        "EDGE-V127F": _edge_asset("EDGE-V127F", "V1.27", "V1.27.1-1"),
        "EDGE-V128F": _edge_asset("EDGE-V128F", "V1.28", "V1.28.0-6"),
    }
    lab = replace(twin, assets=assets)
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    assessments, _ = assess_cve_intelligence(lab, kb)
    by_asset = {a.asset_id: a for a in assessments if a.cve_id == cve_id}
    assert by_asset["EDGE-V126F"].status == "FIXED"
    assert by_asset["EDGE-V127F"].status == "FIXED"
    assert by_asset["EDGE-V128F"].status == "FIXED"


@pytest.mark.parametrize("cve_id", ARM64_CVES)
def test_legacy_branch_keeps_wide_row_verdict(cve_id):
    """V1.20 (legacy branch, no fix planned) is still AFFECTED via row 1."""
    twin = load_twin(MULTI_VENDOR_LAB)
    lab = replace(twin, assets={"EDGE-V120": _edge_asset("EDGE-V120", "V1.20", "V1.20")})
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    assessments, _ = assess_cve_intelligence(lab, kb)
    own = [a for a in assessments if a.asset_id == "EDGE-V120" and a.cve_id == cve_id]
    assert len(own) == 1
    assert own[0].status == "AFFECTED"
    assert own[0].product_rows == (1,)


@pytest.mark.parametrize("cve_id", ARM64_CVES)
def test_wide_row_boundaries_respected(cve_id):
    """V1.25.9 (last legacy release) AFFECTED; V1.4.0 below start NOT_AFFECTED."""
    twin = load_twin(MULTI_VENDOR_LAB)
    lab = replace(twin, assets={
        "EDGE-V259": _edge_asset("EDGE-V259", "V1.25", "V1.25.9"),
        "EDGE-V140": _edge_asset("EDGE-V140", "V1.4", "V1.4.0"),
    })
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    assessments, _ = assess_cve_intelligence(lab, kb)
    by_asset = {a.asset_id: a for a in assessments if a.cve_id == cve_id}
    assert by_asset["EDGE-V259"].status == "AFFECTED"
    assert by_asset["EDGE-V259"].product_rows == (1,)
    assert by_asset["EDGE-V140"].status == "NOT_AFFECTED"


@pytest.mark.parametrize("cve_id", ARM64_CVES)
def test_matrix_level_and_assessment_level_agree(cve_id):
    """Single-interpretation contract: matrix matcher and assessment agree."""
    twin = load_twin(MULTI_VENDOR_LAB)
    asset = _edge_asset("EDGE-DEV-01", "V1.27", "V1.27.0-2")
    lab = replace(twin, assets={"EDGE-DEV-01": asset})
    kb = KnowledgeBase.load(KNOWLEDGE_DIR)
    assessments, _ = assess_cve_intelligence(lab, kb)
    assessment = next(a for a in assessments if a.asset_id == "EDGE-DEV-01" and a.cve_id == cve_id)
    matrix = evaluate_cve_applicability(asset, kb.cve_intelligence[cve_id].data)
    assert matrix.status is ApplicabilityStatus.AFFECTED
    assert assessment.status == "AFFECTED"
    assert "conflicting identity-matched" not in assessment.reason


# ---------------------------------------------------------------------------
# Synthetic matrices: fail-closed semantics that must not weaken
# ---------------------------------------------------------------------------

def _synthetic_kb(record: dict) -> SimpleNamespace:
    entry = SimpleNamespace(
        data=record,
        source_path="intelligence/vulnerabilities/CVE-2099-0001.yaml",
        source_sha256="a" * 64,
    )
    posture = SimpleNamespace(severity="high", techniques=("T0889",))
    return SimpleNamespace(
        cve_intelligence={"CVE-2099-0001": entry},
        vulns={"VUL-TEST": posture},
        source_registry={
            "TEST-SOURCE": {
                "id": "TEST-SOURCE",
                "type": "vendor_security_advisory",
                "organization": "Acme PSIRT",
                "url": "https://example.invalid/advisory",
            },
        },
    )


def _row(product: str = "Acme Controller", start=None, end=None, end_including=None,
         fixed=None, prefix=None, **extra) -> dict:
    row: dict = {"vendor": "Acme", "source_refs": ["TEST-SOURCE"]}
    if prefix is not None:
        row["product_prefix"] = prefix
    else:
        row["product"] = product
    version_range: dict = {}
    if start is not None:
        version_range["version_start_including"] = start
    if end is not None:
        version_range["version_end_excluding"] = end
    if end_including is not None:
        version_range["version_end_including"] = end_including
    if fixed is not None:
        version_range["fixed_version"] = fixed
    if version_range:
        row["version_range"] = version_range
    row.update(extra)
    return row


def _assess(water_twin, asset: Asset, rows: list[dict]):
    record = {
        "cve_id": "CVE-2099-0001",
        "title": "Synthetic conflict-gate probe",
        "summary": "A documented controller vulnerability.",
        "review": {"status": "needs_review", "confidence": "medium"},
        "source_ids": ["TEST-SOURCE"],
        "references": ["https://example.invalid/advisory"],
        "mitigations": ["Apply the vendor-approved update."],
        "execution_policy": {"exploit_content_included": False,
                             "automatic_device_actions": False},
        "knowledge_links": {"posture_record": "VUL-TEST", "attack_techniques": []},
        "affected_products": rows,
    }
    lab = replace(water_twin, assets={asset.id: asset})
    assessments, _ = assess_cve_intelligence(lab, _synthetic_kb(record))
    own = [a for a in assessments if a.asset_id == asset.id]
    assert len(own) == 1
    return own[0]


def _controller(water_twin, version: str) -> Asset:
    return Asset(
        id="PLC-PROBE",
        name="Acme Controller",
        type="PLC",
        zone=next(iter(water_twin.zones)),
        vendor="Acme",
        product="Acme Controller",
        software_version=version,
        firmware=version,
    )


def test_overlapping_scoped_rows_fail_closed(water_twin):
    """Genuine contradiction: scopes overlap, one row denies the version."""
    asset = _controller(water_twin, "3.0")
    assessment = _assess(water_twin, asset, [
        _row(start="1.0", end="4.0"),
        _row(start="1.0", end="2.0"),
    ])
    assert assessment.status == "UNKNOWN"
    assert "conflicting identity-matched" in assessment.reason
    assert set(assessment.product_rows) == {1, 2}


def test_shared_inclusive_boundary_stays_conservative(water_twin):
    """Two rows claiming the shared boundary inclusively overlap at it."""
    asset = _controller(water_twin, "3.0")
    assessment = _assess(water_twin, asset, [
        _row(start="2.0", end="4.0"),
        _row(start="1.0", end_including="2.0"),
    ])
    assert assessment.status == "UNKNOWN"


def test_adjacent_disjoint_branches_resolve_affected(water_twin):
    """The vendor-matrix pattern in miniature: disjoint branches agree."""
    asset = _controller(water_twin, "2.5")
    assessment = _assess(water_twin, asset, [
        _row(start="2.0", end="4.0"),
        _row(start="1.0", end="2.0"),
    ])
    assert assessment.status == "AFFECTED"
    assert assessment.product_rows == (1,)


def test_unprovable_candidate_scope_fails_closed(water_twin):
    """A row whose bounds the comparator cannot parse stays conflicting."""
    asset = _controller(water_twin, "2.5")
    assessment = _assess(water_twin, asset, [
        _row(start="2.0", end="4.0"),
        _row(start="1.0", end="not-a-version"),
    ])
    assert assessment.status == "UNKNOWN"


def test_fixed_row_conflicts_even_with_disjoint_scope(water_twin):
    """FIXED verdicts are positive assertions: never exempt from the gate."""
    asset = _controller(water_twin, "3.5")
    assessment = _assess(water_twin, asset, [
        _row(start="3.0", end="4.0"),
        _row(fixed="2.0", all_earlier_versions_affected=True),
    ])
    assert assessment.status == "UNKNOWN"


def test_all_versions_row_keeps_conservative_unknown(water_twin):
    """An all-versions row cannot be proven disjoint from anything."""
    asset = _controller(water_twin, "3.0")
    assessment = _assess(water_twin, asset, [
        _row(all_versions_affected=True),
        _row(start="1.0", end="2.0"),
    ])
    assert assessment.status == "UNKNOWN"


def test_potentially_affected_row_conflicts(water_twin):
    """Identity-matched rows without bounds stay conflicting (no scope)."""
    asset = _controller(water_twin, "2.5")
    assessment = _assess(water_twin, asset, [
        _row(start="2.0", end="4.0"),
        _row(),
    ])
    assert assessment.status == "UNKNOWN"


def test_prefix_wide_row_and_disjoint_exact_row(water_twin):
    """Prefix row (wide branch) + disjoint exact row: exact verdict wins."""
    asset = replace(_controller(water_twin, "3.0"), product="Acme Controller V3")
    assessment = _assess(water_twin, asset, [
        _row(prefix="Acme Controller V", start="1.0", end="2.0"),
        _row(product="Acme Controller V3", start="3.0", end="4.0"),
    ])
    assert assessment.status == "AFFECTED"
    assert assessment.product_rows == (2,)


def test_disjoint_numeric_ranges_on_different_version_fields_fail_closed(water_twin):
    asset = replace(
        _controller(water_twin, "3.5"),
        software_version="3.5",
        firmware="2.5",
    )
    assessment = _assess(water_twin, asset, [
        _row(start="3.0", end="4.0", version_field="software_version"),
        _row(start="1.0", end="2.0", version_field="firmware"),
    ])
    assert assessment.status == "UNKNOWN"
    assert "conflicting identity-matched" in assessment.reason


def test_disjoint_numeric_ranges_on_different_schemes_fail_closed(water_twin):
    asset = replace(
        _controller(water_twin, "3.5"),
        software_version="3.5",
        firmware="3.5",
    )
    assessment = _assess(water_twin, asset, [
        _row(start="3.0", end="4.0", version_scheme="numeric"),
        _row(
            start="1.0",
            end="2.0",
            version_scheme="siemens-dotted-hyphen",
        ),
    ])
    assert assessment.status == "UNKNOWN"
    assert "conflicting identity-matched" in assessment.reason
