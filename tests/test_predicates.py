"""Predicate language (v2) tests: AND semantics, same-asset conjunction, any_of."""

from __future__ import annotations

import pytest

from engine.predicates import (
    PredicateError,
    evaluate_predicates,
    matched_assets,
    predicates_match,
)


def test_type_and_protocol_match(water_twin):
    preds = [{"any_asset": {"type": ["PLC"], "protocol": ["modbus-tcp"]}}]
    ids = set(matched_assets(preds, water_twin))
    assert {"PLC-01", "PLC-02"} <= ids


def test_attribute_subset_semantics(water_twin):
    preds = [{"any_asset": {"attributes": {"unauthenticated_write": True}}}]
    ids = set(matched_assets(preds, water_twin))
    assert ids == {"PLC-01", "PLC-02"}


def test_reachability_predicate(water_twin):
    preds = [
        {
            "any_asset": {
                "type": ["PLC"],
                "attributes": {"unauthenticated_write": True},
                "reachable_from_zone_kind": ["IT"],
            }
        }
    ]
    assert predicates_match(preds, water_twin)


def test_top_level_list_is_and_not_or(water_twin):
    """Two independent items must BOTH hold - alternatives use any_of explicitly."""
    preds = [
        {"any_asset": {"type": ["SIS"]}},                 # satisfied (SIS-01)
        {"any_asset": {"type": ["DOMAIN_CONTROLLER"]}},   # NOT satisfied
    ]
    assert matched_assets(preds, water_twin) == []
    assert predicates_match(preds, water_twin) is False


def test_any_of_expresses_alternatives(water_twin):
    preds = [
        {
            "any_of": [
                {"any_asset": {"type": ["SIS"]}},
                {"any_asset": {"type": ["DOMAIN_CONTROLLER"]}},
            ]
        }
    ]
    assert "SIS-01" in matched_assets(preds, water_twin)


def test_all_asset_requires_same_asset(water_twin):
    """The Stuxnet B1 fix: one PLC must carry BOTH protocol and attribute."""
    preds = [
        {
            "all_asset": [
                {"type": ["PLC"], "protocol": ["modbus-tcp"]},
                {"type": ["PLC"], "attributes": {"accepts_remote_logic_download": True}},
            ]
        }
    ]
    # only PLC-02 declares accepts_remote_logic_download
    ids = set(matched_assets(preds, water_twin))
    assert ids == {"PLC-02"}


def test_all_asset_fails_when_conditions_spread_across_assets(water_twin):
    """No single asset has BOTH attributes -> predicate set fails (no cross-asset AND)."""
    preds = [
        {
            "all_asset": [
                {"attributes": {"spoofable_display_values": True}},
                {"attributes": {"accepts_remote_logic_download": True}},
            ]
        }
    ]
    assert matched_assets(preds, water_twin) == []


def test_service_catalog_predicates(water_twin):
    preds = [{"all_asset": [{"service_protocol": ["modbus-tcp"], "service_auth": ["none"]}]}]
    ids = set(matched_assets(preds, water_twin))
    assert {"PLC-01", "PLC-02", "SIS-01"} <= ids


def test_zone_key_predicate(water_twin):
    preds = [{"any_asset": {"zone": ["Z-SAFETY"]}}]
    ids = set(matched_assets(preds, water_twin))
    assert ids == {"SIS-01"}


def test_unknown_query_key_rejected(water_twin):
    with pytest.raises(PredicateError, match="unknown query keys"):
        evaluate_predicates([{"any_asset": {"nmap": True}}], water_twin)


def test_unknown_service_auth_is_not_positive_evidence(water_twin):
    with pytest.raises(PredicateError, match="service_auth=unknown"):
        evaluate_predicates(
            [{"any_asset": {"service_protocol": ["modbus-tcp"], "service_auth": ["unknown"]}}],
            water_twin,
        )


def test_malformed_predicate_rejected(water_twin):
    with pytest.raises(PredicateError):
        evaluate_predicates([{"some_asset": {}}], water_twin)
    with pytest.raises(PredicateError):
        evaluate_predicates([{"any_asset": {}, "extra": 1}], water_twin)
    with pytest.raises(PredicateError):
        evaluate_predicates([{"all_asset": []}], water_twin)
    with pytest.raises(PredicateError):
        evaluate_predicates([{"any_of": [{"bogus": {}}]}], water_twin)


def test_no_match_returns_empty(water_twin):
    preds = [{"any_asset": {"type": ["DOMAIN_CONTROLLER"]}}]
    assert evaluate_predicates(preds, water_twin) == []


def test_service_direction_predicate(water_twin):
    preds = [{"all_asset": [{"type": ["ENGINEERING_STATION"],
                             "service_direction": ["connects"]}]}]
    assert matched_assets(preds, water_twin) == ["EWS-01"]


def test_vendor_and_model_predicate(water_twin):
    preds = [{"any_asset": {"vendor": ["openplc"]}}]  # case-insensitive
    assert set(matched_assets(preds, water_twin)) == {"PLC-01", "PLC-02"}
    preds = [{"any_asset": {"model": ["viewpanel 15"]}}]
    assert matched_assets(preds, water_twin) == ["HMI-01"]


def test_invalid_service_direction_rejected(water_twin):
    with pytest.raises(PredicateError, match="service_direction"):
        evaluate_predicates([{"any_asset": {"service_direction": ["sideways"]}}], water_twin)


def test_os_attribute_posture(water_twin):
    preds = [{"all_asset": [{"type": ["ENGINEERING_STATION"],
                             "attributes": {"os": "windows-7-embedded"}}]}]
    assert matched_assets(preds, water_twin) == ["EWS-01"]
