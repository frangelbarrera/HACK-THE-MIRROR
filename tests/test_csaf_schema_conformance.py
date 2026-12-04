from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "csaf"
SCHEMA_PATH = FIXTURE_DIR / "csaf_json_schema.json"

OASIS_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CVSS_VERSIONS = ("2.0", "3.0", "3.1")


def _cvss_contract(version: str) -> dict:
    """Offline minimal resolver contract, not a copy of FIRST's full schemas."""
    if version == "2.0":
        vector_pattern = r"^("
        vector_pattern += r"(AV:[NAL]|AC:[LMH]|Au:[MSN]|[CIA]:[NPC]|E:(U|POC|F|H|ND)|"
        vector_pattern += r"RL:(OF|TF|W|U|ND)|RC:(UC|UR|C|ND)|CDP:(N|L|LM|MH|H|ND)|"
        vector_pattern += r"TD:(N|L|M|H|ND)|[CIA]R:(L|M|H|ND))/)*"
        vector_pattern += r"(AV:[NAL]|AC:[LMH]|Au:[MSN]|[CIA]:[NPC]|E:(U|POC|F|H|ND)|"
        vector_pattern += r"RL:(OF|TF|W|U|ND)|RC:(UC|UR|C|ND)|CDP:(N|L|LM|MH|H|ND)|"
        vector_pattern += r"TD:(N|L|M|H|ND)|[CIA]R:(L|M|H|ND))$"
    else:
        vector_pattern = rf"^CVSS:{re.escape(version)}/[A-Z0-9:/._-]+$"

    properties = {
        "version": {"const": version},
        "vectorString": {"type": "string", "pattern": vector_pattern},
        "baseScore": {"type": "number", "minimum": 0, "maximum": 10},
        "baseSeverity": {
            "type": "string",
            "enum": ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        },
    }
    return {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$id": f"https://www.first.org/cvss/cvss-v{version}.json",
        "type": "object",
        "required": ["version", "vectorString", "baseScore"],
        "properties": properties,
    }


def _validator() -> Draft202012Validator:
    registry = Registry()
    for version in CVSS_VERSIONS:
        uri = f"https://www.first.org/cvss/cvss-v{version}.json"
        contract = _cvss_contract(version)
        registry = registry.with_resource(uri, Resource.from_contents(contract))
    return Draft202012Validator(
        OASIS_SCHEMA,
        registry=registry,
        format_checker=FormatChecker(),
    )


@pytest.fixture(scope="module")
def csaf_validator() -> Draft202012Validator:
    Draft202012Validator.check_schema(OASIS_SCHEMA)
    return _validator()


@pytest.mark.parametrize(
    "filename",
    [
        "siemens-ssa-377139-extract.json",
        "siemens-ssa-591731-extract.json",
        "icsa-26-244-01.json",
        "icsa-26-244-03.json",
        "icsa-26-246-04.json",
        "icsa-26-293-01.json",
        "icsa-26-085-01.json",
    ],
)
def test_primary_source_csaf_extract_conforms_to_oasis_2_0_schema(
    filename: str,
    csaf_validator: Draft202012Validator,
) -> None:
    document = json.loads((FIXTURE_DIR / filename).read_text(encoding="utf-8"))
    errors = sorted(
        csaf_validator.iter_errors(document),
        key=lambda error: (list(error.absolute_path), error.message),
    )
    assert not errors, "\n".join(
        f"{list(error.absolute_path)}: {error.message}" for error in errors
    )


@pytest.mark.parametrize("version", ["3.0", "3.1"])
def test_offline_cvss_contract_rejects_mismatched_version_and_vector(version: str) -> None:
    valid = {
        "version": version,
        "vectorString": f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "baseScore": 9.1,
        "baseSeverity": "CRITICAL",
    }
    contract_validator = __import__("jsonschema").Draft7Validator(_cvss_contract(version))
    assert contract_validator.is_valid(valid)

    invalid_version = dict(valid, version="4.0")
    assert not contract_validator.is_valid(invalid_version)
    invalid_vector = dict(valid, vectorString="CVSS:4.0/AV:N")
    assert not contract_validator.is_valid(invalid_vector)
    invalid_score = dict(valid, baseScore=10.1)
    assert not contract_validator.is_valid(invalid_score)
