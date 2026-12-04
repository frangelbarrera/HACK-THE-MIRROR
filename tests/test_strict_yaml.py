import pytest

from engine.strict_yaml import load_yaml_text


def test_duplicate_yaml_key_rejected():
    with pytest.raises(ValueError, match="duplicate key"):
        load_yaml_text("asset:\n  vendor: A\n  vendor: B\n", source="fixture.yaml")


def test_nested_duplicate_yaml_key_rejected():
    with pytest.raises(ValueError, match="duplicate key"):
        load_yaml_text("assets:\n  - id: PLC-1\n    id: PLC-2\n")


def test_distinct_yaml_keys_allowed():
    assert load_yaml_text("vendor: ACME\nmodel: PLC-1\n") == {"vendor": "ACME", "model": "PLC-1"}


def test_deeply_nested_yaml_rejected_as_value_error():
    # A hostile document nested thousands of levels deep makes the parser
    # raise RecursionError (a RuntimeError). It must surface as the normal
    # ValueError contract, not crash the ingesting process.
    hostile = "a: " + "[" * 5000 + "]" * 5000
    with pytest.raises(ValueError, match="nested too deeply|exceeded|recursion"):
        load_yaml_text(hostile, source="hostile.yaml")
