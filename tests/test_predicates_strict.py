import pytest

from engine.predicates import PredicateError, evaluate_predicates


def test_has_ip_rejects_string_boolean(water_twin):
    with pytest.raises(PredicateError, match="has_ip must be a YAML boolean"):
        evaluate_predicates([{"any_asset": {"has_ip": "false"}}], water_twin)


@pytest.mark.parametrize("port", [0, -1, 65536, "502", True])
def test_service_port_rejects_invalid_types_and_ranges(water_twin, port):
    with pytest.raises(PredicateError, match="service_port"):
        evaluate_predicates([{"any_asset": {"service_port": port}}], water_twin)
