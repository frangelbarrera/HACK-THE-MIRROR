import pytest

from scripts.sync_attack_ics import build_report, bundle_url, extract_technique_ids


def _pattern(identifier, **extra):
    return {
        "type": "attack-pattern",
        "external_references": [{"source_name": "mitre-attack", "external_id": identifier}],
        **extra,
    }


def test_pinned_bundle_url_is_release_specific():
    assert bundle_url("20.0").endswith("/ics-attack/ics-attack-20.0.json")
    with pytest.raises(ValueError):
        bundle_url("latest")


def test_extract_technique_ids_excludes_deprecated_and_revoked():
    bundle = {"objects": [
        _pattern("T0801"),
        _pattern("T0802", x_mitre_deprecated=True),
        _pattern("T0803", revoked=True),
        {"type": "malware", "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}]},
    ]}
    active, retired = extract_technique_ids(bundle)
    assert active == {"T0801"}
    assert retired == {"T0802", "T0803"}


def test_report_identifies_local_drift_without_modifying_data():
    bundle = {"objects": [_pattern("T0801"), _pattern("T0802"), _pattern("T0803", revoked=True)]}
    report = build_report(bundle, {"T0801", "T0803", "T0999"}, "20.0", b"fixture")
    assert report["missing_locally"] == ["T0802"]
    assert report["local_not_active_upstream"] == ["T0803", "T0999"]
    assert report["local_marked_retired_upstream"] == ["T0803"]
    assert report["automatic_updates"] is False


def test_invalid_stix_root_fails_closed():
    with pytest.raises(ValueError, match="objects array"):
        extract_technique_ids({"type": "bundle"})
