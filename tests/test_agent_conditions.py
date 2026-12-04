import pytest

from engine.agent.conditions import ConditionError, evaluate_condition, validate_condition


def test_nested_conditions_and_paths():
    ctx = {"facts": {"protocol": "modbus-tcp", "port": 502, "tags": ["plc", "lab"]}}
    assert evaluate_condition({"all": [
        {"path": "facts.protocol", "op": "eq", "value": "modbus-tcp"},
        {"any": [{"path": "facts.port", "op": "gte", "value": 500},
                 {"not": {"path": "facts.tags", "op": "contains", "value": "production"}}]},
    ]}, ctx)


def test_missing_path_and_exists():
    assert not evaluate_condition({"path": "facts.secret", "op": "eq", "value": "x"}, {"facts": {}})
    assert evaluate_condition({"path": "facts.secret", "op": "exists", "value": False}, {"facts": {}})
    assert evaluate_condition({"path": "facts.secret", "op": "exists"}, {"facts": {"secret": None}})


def test_bad_nested_condition_not_hidden_by_short_circuit():
    with pytest.raises(ConditionError, match="unsupported operator"):
        evaluate_condition({"all": [{"path": "facts.x", "op": "eq", "value": 1},
            {"path": "facts.y", "op": "eval", "value": "1"}]}, {"facts": {}})


def test_strict_keys_and_types():
    with pytest.raises(ConditionError):
        validate_condition({"all": [], "ignored": True})
    with pytest.raises(ConditionError):
        validate_condition({"path": "x", "op": "exists", "value": "false"})
    with pytest.raises(ConditionError):
        validate_condition({"path": "x", "op": "eq"})
    assert not evaluate_condition({"path": "facts.flag", "op": "gt", "value": 0}, {"facts": {"flag": True}})
