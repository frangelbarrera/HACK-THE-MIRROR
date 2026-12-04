from engine.applicability import ApplicabilityStatus, evaluate_applicability

CRITERIA = {
    "vendor": "Acme", "model": "PLC-900",
    "version_start_including": "2.0", "version_end_excluding": "2.5",
    "fixed_version": "2.5",
}


def test_exact_identity_and_version_are_affected():
    result = evaluate_applicability(
        {"vendor": "ACME", "model": "PLC-900", "version": "2.4.1"}, CRITERIA)
    assert result.status is ApplicabilityStatus.AFFECTED


def test_fixed_version_is_reported_fixed_at_exclusive_upper_boundary():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "version": "2.5"}, CRITERIA)
    assert result.status is ApplicabilityStatus.FIXED


def test_missing_version_is_only_potential():
    result = evaluate_applicability({"vendor": "Acme", "model": "PLC-900"}, CRITERIA)
    assert result.status is ApplicabilityStatus.POTENTIALLY_AFFECTED


def test_identity_mismatch_is_not_affected():
    result = evaluate_applicability(
        {"vendor": "Other", "model": "PLC-900", "version": "2.2"}, CRITERIA)
    assert result.status is ApplicabilityStatus.NOT_AFFECTED


def test_missing_identity_is_unknown():
    result = evaluate_applicability({"model": "PLC-900", "version": "2.2"}, CRITERIA)
    assert result.status is ApplicabilityStatus.UNKNOWN


def test_unsupported_vendor_version_format_fails_closed():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "version": "R2-SP1"}, CRITERIA)
    assert result.status is ApplicabilityStatus.POTENTIALLY_AFFECTED


def test_typed_twin_asset_uses_explicit_product_and_firmware_identity():
    from engine.applicability import evaluate_twin_asset
    from twin.models import Asset

    asset = Asset(
        id="PLC-TEST", name="Test PLC", type="PLC", zone="OT",
        vendor="Acme", product="Controller", model="X1",
        hardware_revision="A", firmware="1.2.3",
    )
    result = evaluate_twin_asset(asset, {
        "vendor": "Acme", "product": "Controller", "model": "X1",
        "hardware_revision": "A", "version_start_including": "1.0",
        "version_end_excluding": "2.0",
    })
    assert result.status is ApplicabilityStatus.AFFECTED


def test_typed_twin_asset_unknown_product_fails_closed():
    from engine.applicability import evaluate_twin_asset
    from twin.models import Asset

    asset = Asset(id="PLC-TEST", name="Test PLC", type="PLC", zone="OT",
                  vendor="Acme", model="X1", firmware="1.2.3")
    result = evaluate_twin_asset(asset, {"vendor": "Acme", "product": "Controller",
                                         "version_start_including": "1.0"})
    assert result.status is ApplicabilityStatus.UNKNOWN


def test_siemens_iedk_vendor_cve_files_drive_version_applicability():
    from pathlib import Path

    from engine.applicability import evaluate_cve_applicability
    from engine.strict_yaml import load_yaml_text
    from twin.models import Asset

    root = Path(__file__).resolve().parents[1] / "knowledge" / "intelligence" / "vulnerabilities"
    for cve_id in ("CVE-2026-44414", "CVE-2026-44415"):
        record = load_yaml_text((root / f"{cve_id}.yaml").read_text(encoding="utf-8"))
        vulnerable = Asset(id="IEDK-VULN", name="IEDK", type="RTU", zone="OT",
            vendor="Siemens", product="Industrial Edge Device Kit - arm64 V1.26",
            software_version="V1.26.1")
        fixed = Asset(id="IEDK-FIXED", name="IEDK", type="RTU", zone="OT",
            vendor="Siemens", product="Industrial Edge Device Kit - arm64 V1.26",
            software_version="V1.26.2-1")
        unknown = Asset(id="IEDK-UNKNOWN", name="IEDK", type="RTU", zone="OT",
            vendor="Siemens", product="Industrial Edge Device Kit - arm64 V1.26")
        assert evaluate_cve_applicability(vulnerable, record).status is ApplicabilityStatus.AFFECTED
        assert evaluate_cve_applicability(fixed, record).status is ApplicabilityStatus.FIXED
        assert evaluate_cve_applicability(unknown, record).status is ApplicabilityStatus.POTENTIALLY_AFFECTED


def test_siemens_update_version_scheme_respects_fixed_update():
    from engine.applicability import evaluate_applicability

    affected = evaluate_applicability(
        {"vendor": "Siemens", "product": "SIMATIC WinCC V8.0", "version": "V8.0 Update 10"},
        {"vendor": "Siemens", "product": "SIMATIC WinCC V8.0",
         "version_scheme": "siemens-update", "version_start_including": "V8.0 Update 0",
         "version_end_excluding": "V8.0 Update 11", "fixed_version": "V8.0 Update 11"})
    fixed = evaluate_applicability(
        {"vendor": "Siemens", "product": "SIMATIC WinCC V8.0", "version": "V8.0 Update 11"},
        {"vendor": "Siemens", "product": "SIMATIC WinCC V8.0",
         "version_scheme": "siemens-update", "version_start_including": "V8.0 Update 0",
         "version_end_excluding": "V8.0 Update 11", "fixed_version": "V8.0 Update 11"})
    assert affected.status is ApplicabilityStatus.AFFECTED
    assert fixed.status is ApplicabilityStatus.FIXED


def test_real_wincc_cve_matrix_matches_vulnerable_and_fixed_updates():
    from pathlib import Path

    from engine.applicability import evaluate_cve_applicability
    from engine.strict_yaml import load_yaml_text
    from twin.models import Asset

    path = Path(__file__).resolve().parents[1] / "knowledge/intelligence/vulnerabilities/CVE-2026-59241.yaml"
    record = load_yaml_text(path.read_text(encoding="utf-8"))
    vulnerable = Asset(id="WCC-1", name="WinCC", type="HMI", zone="OT",
        vendor="Siemens", product="SIMATIC WinCC V8.0", software_version="V8.0 Update 10")
    fixed = Asset(id="WCC-2", name="WinCC", type="HMI", zone="OT",
        vendor="Siemens", product="SIMATIC WinCC V8.0", software_version="V8.0 Update 11")
    assert evaluate_cve_applicability(vulnerable, record).status is ApplicabilityStatus.AFFECTED
    assert evaluate_cve_applicability(fixed, record).status is ApplicabilityStatus.FIXED


def test_catalog_number_requires_exact_identity_and_missing_is_unknown():
    criteria = {"vendor": "Acme", "model": "PLC-X", "catalog_numbers": ["1756-L83E"],
                "version_start_including": "2.0", "version_end_excluding": "3.0"}
    matched = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-X", "catalog_number": "1756-L83E", "version": "2.1"},
        criteria)
    missing = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-X", "version": "2.1"}, criteria)
    mismatch = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-X", "catalog_number": "1756-L81E", "version": "2.1"},
        criteria)
    assert matched.status is ApplicabilityStatus.AFFECTED
    assert missing.status is ApplicabilityStatus.UNKNOWN
    assert mismatch.status is ApplicabilityStatus.NOT_AFFECTED


def test_explicit_catalog_glob_and_model_list_match():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-X2", "catalog_number": "1756-L83E"},
        {"vendor": "Acme", "models": ["PLC-X1", "PLC-X2"],
         "catalog_number_patterns": ["1756-L8*"], "all_versions_affected": True})
    assert result.status is ApplicabilityStatus.AFFECTED


def test_contradictory_version_bounds_fail_closed():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "version": "2.2"},
        {"vendor": "Acme", "model": "PLC-900", "version_start_including": "3.0",
         "version_end_excluding": "2.0"})
    assert result.status is ApplicabilityStatus.UNKNOWN


def test_version_field_selects_firmware_over_software_version():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "software_version": "9.0", "firmware": "2.2"},
        {"vendor": "Acme", "model": "PLC-900", "version_field": "firmware",
         "version_start_including": "2.0", "version_end_excluding": "3.0"})
    assert result.status is ApplicabilityStatus.AFFECTED


def test_asset_from_dict_loads_catalog_number():
    from twin.models import Asset
    asset = Asset.from_dict({"id": "PLC-1", "type": "PLC", "zone": "OT",
                             "catalog_number": "1756-L83E"}, 0)
    assert asset.catalog_number == "1756-L83E"


def test_cve_matrix_propagates_catalog_and_model_identity():
    from engine.applicability import evaluate_cve_applicability
    from twin.models import Asset

    record = {"affected_products": [{
        "vendor": "Acme", "product": "Controller", "models": ["PLC-X2"],
        "catalog_numbers": ["1756-L83E"],
        "version_range": {"version_start_including": "2.0",
                          "version_end_excluding": "3.0"}
    }]}
    matched = Asset(id="A1", name="PLC", type="PLC", zone="OT", vendor="Acme",
                    product="Controller", model="PLC-X2", catalog_number="1756-L83E",
                    software_version="2.1")
    wrong_catalog = Asset(id="A2", name="PLC", type="PLC", zone="OT", vendor="Acme",
                          product="Controller", model="PLC-X2", catalog_number="1756-L81E",
                          software_version="2.1")
    assert evaluate_cve_applicability(matched, record).status is ApplicabilityStatus.AFFECTED
    assert evaluate_cve_applicability(wrong_catalog, record).status is ApplicabilityStatus.NOT_AFFECTED


def test_combined_inclusive_and_exclusive_bounds_detect_empty_range():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "version": "2.5"},
        {"vendor": "Acme", "model": "PLC-900",
         "version_start_excluding": "3.0", "version_end_including": "3.0"})
    assert result.status is ApplicabilityStatus.UNKNOWN


def test_equal_lower_bounds_keep_exclusive_semantics():
    result = evaluate_applicability(
        {"vendor": "Acme", "model": "PLC-900", "version": "2.0"},
        {"vendor": "Acme", "model": "PLC-900",
         "version_start_including": "2.0", "version_start_excluding": "2.0",
         "version_end_including": "3.0"})
    assert result.status is ApplicabilityStatus.NOT_AFFECTED


def test_cve_matrix_propagates_explicit_firmware_version_selector():
    from engine.applicability import evaluate_cve_applicability
    from twin.models import Asset

    record = {"affected_products": [{
        "vendor": "Acme", "product": "Controller",
        "version_field": "firmware",
        "version_range": {"version_start_including": "2.0",
                          "version_end_excluding": "3.0"}
    }]}
    asset = Asset(id="A3", name="PLC", type="PLC", zone="OT", vendor="Acme",
                  product="Controller", software_version="9.0", firmware="2.2")
    result = evaluate_cve_applicability(asset, record)
    assert result.status is ApplicabilityStatus.AFFECTED


def test_unknown_software_version_falls_back_to_firmware_case_insensitively():
    from engine.applicability import evaluate_twin_asset
    from twin.models import Asset

    asset = Asset(id="PLC-CASE", name="PLC", type="PLC", zone="OT",
                  vendor="Acme", product="Controller", model="PLC-X",
                  software_version="UNKNOWN", firmware="2.2")
    result = evaluate_twin_asset(asset, {
        "vendor": "Acme", "product": "Controller", "model": "PLC-X",
        "version_start_including": "2.0", "version_end_excluding": "3.0"
    })
    assert result.status is ApplicabilityStatus.AFFECTED


def test_hardware_revision_mismatch_and_missing_revision_fail_closed():
    criteria = {
        "vendor": "Acme", "product": "Controller", "hardware_revision": "A",
        "version_start_including": "2.0", "version_end_excluding": "3.0",
    }
    mismatch = evaluate_applicability(
        {"vendor": "Acme", "product": "Controller", "hardware_revision": "B", "version": "2.1"},
        criteria,
    )
    missing = evaluate_applicability(
        {"vendor": "Acme", "product": "Controller", "version": "2.1"},
        criteria,
    )
    assert mismatch.status is ApplicabilityStatus.NOT_AFFECTED
    assert missing.status is ApplicabilityStatus.UNKNOWN


def test_asset_positional_constructor_remains_backward_compatible():
    from twin.models import Asset

    asset = Asset(
        "PLC-POS", "Legacy positional PLC", "PLC", "OT", "Acme", "X1",
        "1.2.3", "Controller", "A", "2.0", "192.0.2.10",
        ("modbus-tcp",), (), {}, "legacy positional description",
    )
    assert asset.description == "legacy positional description"
    assert asset.catalog_number == "unknown"


def test_all_versions_affected_does_not_bypass_contradictory_bounds():
    result = evaluate_applicability(
        {"vendor": "Acme", "product": "Controller", "version": "1.5"},
        {
            "vendor": "Acme",
            "product": "Controller",
            "all_versions_affected": True,
            "version_start_including": "3.0",
            "version_end_excluding": "2.0",
        },
    )
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "contradictory" in result.reason


def test_all_versions_affected_requires_vendor_and_product_identity():
    vendor_only = evaluate_applicability(
        {"vendor": "Acme", "product": "Unrelated PLC", "version": "1.0"},
        {"vendor": "Acme", "all_versions_affected": True},
    )
    product_without_vendor = evaluate_applicability(
        {"vendor": "Acme", "product": "Controller", "version": "1.0"},
        {"product": "Controller", "all_versions_affected": True},
    )
    assert vendor_only.status is ApplicabilityStatus.UNKNOWN
    assert product_without_vendor.status is ApplicabilityStatus.UNKNOWN


def test_contradictory_bounds_are_reported_even_when_asset_version_is_unknown():
    result = evaluate_applicability(
        {"vendor": "Acme", "product": "Controller", "version": "not-a-version"},
        {
            "vendor": "Acme",
            "product": "Controller",
            "version_start_including": "3.0",
            "version_end_excluding": "2.0",
        },
    )
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "contradictory" in result.reason


# ---------------------------------------------------------------------------
# D-2/D-3: canonical CVE row normalization in the comparator
# ---------------------------------------------------------------------------

def _cve_asset(**overrides):
    from twin.models import Asset

    fields = {
        "id": "A9", "name": "PLC", "type": "PLC", "zone": "OT",
        "vendor": "Acme", "product": "Controller",
        "model": "PLC-900", "software_version": "9.0", "firmware": "2.2",
    }
    fields.update(overrides)
    return Asset(**fields)


def test_cve_row_consumes_isolated_top_level_bounds():
    """Legacy top-level bounds must be interpreted by the comparator too."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_field": "firmware",
        "version_start_including": "2.0", "version_end_excluding": "3.0",
    }
    result = evaluate_cve_product_applicability(_cve_asset(), row)
    assert result.status is ApplicabilityStatus.AFFECTED
    assert result.matched_identity is True


def test_cve_row_rejects_contradictory_top_level_and_nested_bounds():
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_end_excluding": "9.9",
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0", "version_end_excluding": "3.0",
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "rejected" in result.reason
    assert "ambiguous version bound" in result.reason
    assert result.matched_identity is True


def test_cve_row_rejects_all_versions_affected_with_bounds_across_locations():
    from engine.applicability import evaluate_cve_product_applicability

    nested_first = evaluate_cve_product_applicability(_cve_asset(), {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_end_excluding": "3.0",
        "version_range": {"version_field": "firmware", "all_versions_affected": True},
    })
    top_first = evaluate_cve_product_applicability(_cve_asset(), {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "all_versions_affected": True,
        "version_range": {
            "version_field": "firmware", "version_end_excluding": "3.0",
        },
    })
    for result in (nested_first, top_first):
        assert result.status is ApplicabilityStatus.UNKNOWN
        assert "all_versions_affected=true conflicts" in result.reason


def test_cve_row_treats_top_level_fixed_version_as_descriptive_text():
    """"V3.0 or later" style text never becomes a version boundary."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "fixed_version": "V3.0 or later",
        "affected_versions": "All versions before V3.0",
    }
    result = evaluate_cve_product_applicability(_cve_asset(), row)
    assert result.status is ApplicabilityStatus.POTENTIALLY_AFFECTED
    assert "no version range is declared" in result.reason


def test_cve_row_fixed_version_only_structured_bound_semantics():
    """Rev1: version_range.fixed_version alone is capped - the fix boundary
    is not, by itself, a declaration that all earlier versions are affected."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {"version_field": "firmware", "fixed_version": "3.0"},
    }
    below = evaluate_cve_product_applicability(_cve_asset(firmware="2.9"), row)
    at = evaluate_cve_product_applicability(_cve_asset(firmware="3.0"), row)
    assert below.status is ApplicabilityStatus.POTENTIALLY_AFFECTED
    assert "fixed_version is the only structured bound" in below.reason
    assert at.status is ApplicabilityStatus.FIXED


def test_cve_row_attested_fixed_version_only_keeps_affected_semantics():
    """Rev1: with the explicit attestation the (-inf, fixed) semantics holds."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "fixed_version": "3.0",
            "all_earlier_versions_affected": True,
        },
    }
    below = evaluate_cve_product_applicability(_cve_asset(firmware="2.9"), row)
    at = evaluate_cve_product_applicability(_cve_asset(firmware="3.0"), row)
    assert below.status is ApplicabilityStatus.AFFECTED
    assert at.status is ApplicabilityStatus.FIXED


def test_cve_row_rejects_all_earlier_attestation_with_start_bound():
    """Rev1: the attestation is only valid on fixed_version-only rows."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0",
            "fixed_version": "3.0",
            "all_earlier_versions_affected": True,
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(firmware="2.9"), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "requires version_range.fixed_version as the only structured bound" in result.reason


def test_cve_row_rejects_all_earlier_attestation_without_fixed():
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "all_earlier_versions_affected": True,
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(firmware="2.9"), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "requires version_range.fixed_version as the only structured bound" in result.reason


def test_cve_row_rejects_non_boolean_all_earlier_attestation():
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "fixed_version": "3.0",
            "all_earlier_versions_affected": "yes",
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(firmware="2.9"), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "all_earlier_versions_affected must be a boolean" in result.reason


def test_cve_row_source_refs_are_known_and_validated():
    """Rev1: row-level source_refs is a known key; malformed values reject."""
    from engine.applicability import evaluate_cve_product_applicability

    good = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "source_refs": ["SSA-1234"],
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0", "version_end_excluding": "3.0",
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(), good)
    assert result.status is ApplicabilityStatus.AFFECTED

    bad = dict(good, source_refs="SSA-1234")
    result = evaluate_cve_product_applicability(_cve_asset(), bad)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "source_refs must be a non-empty list" in result.reason


def test_cve_row_rejects_unknown_version_evidence_key():
    """D-3: declared-but-unconsumed keys must not silently disappear."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "versions": "2.0 to 3.0",
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0", "version_end_excluding": "3.0",
        },
    }
    result = evaluate_cve_product_applicability(_cve_asset(), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "declared but never consumed" in result.reason


def test_cve_row_selector_precedence_documented_not_rejected():
    """Selectors: nested version_range takes precedence (documented rule)."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_field": "firmware",
        "version_range": {
            "version_field": "software_version",
            "version_start_including": "2.0", "version_end_excluding": "3.0",
        },
    }
    result = evaluate_cve_product_applicability(
        _cve_asset(software_version="2.2"), row
    )
    assert result.status is ApplicabilityStatus.AFFECTED


def test_cve_row_rejects_unknown_nested_version_range_key():
    """Rev2 (D-6): unknown keys nested inside version_range are rejected by
    the canonical normalization - the comparator must consume the same
    diagnostic as loader, gate and reviewer, never interpret around them."""
    from engine.applicability import evaluate_cve_product_applicability
    from engine.cve_matrix import normalize_product_row

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
            "introduced_in": "1.0",
        },
    }
    norm = normalize_product_row(row)
    assert norm.rejected
    assert any(
        "unrecognized version_range key 'introduced_in' is declared but never consumed"
        in issue
        for issue in norm.errors
    )
    result = evaluate_cve_product_applicability(_cve_asset(firmware="2.2"), row)
    assert result.status is ApplicabilityStatus.UNKNOWN
    assert "unrecognized version_range key 'introduced_in'" in result.reason


def test_cve_row_unknown_nested_key_cannot_restrict_or_extend_range():
    """Rev2 (D-6): a nested key that would restrict the interval if honored
    can neither restrict it (it is not consumed) nor leave the row usable -
    the row fails closed as UNKNOWN instead of staying AFFECTED."""
    from engine.applicability import evaluate_cve_product_applicability

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
            "min_affected": "3.2",
        },
    }
    inside = evaluate_cve_product_applicability(_cve_asset(firmware="2.2"), row)
    outside = evaluate_cve_product_applicability(_cve_asset(firmware="3.3"), row)
    assert inside.status is ApplicabilityStatus.UNKNOWN
    assert outside.status is ApplicabilityStatus.UNKNOWN
    assert "unrecognized version_range key 'min_affected'" in inside.reason


def test_cve_row_accepts_every_canonical_version_range_key():
    """Rev2 (D-6) control: all canonical keys stay valid inside version_range."""
    from engine.applicability import evaluate_cve_product_applicability
    from engine.cve_matrix import VERSION_RANGE_KEYS, normalize_product_row

    row = {
        "vendor": "Acme", "product": "Controller", "model": "PLC-900",
        "version_range": {
            "version_field": "firmware",
            "version_scheme": "numeric",
            "version_start_including": "2.0",
            "version_end_excluding": "3.0",
        },
    }
    norm = normalize_product_row(row)
    assert not norm.rejected, norm.errors
    assert set(VERSION_RANGE_KEYS) == {
        "version_field", "version_scheme", "all_versions_affected",
        "version_start_including", "version_start_excluding",
        "version_end_including", "version_end_excluding", "fixed_version",
        "all_earlier_versions_affected",
    }
    assert evaluate_cve_product_applicability(
        _cve_asset(firmware="2.2"), row
    ).status is ApplicabilityStatus.AFFECTED
