from pathlib import Path

from engine.strict_yaml import load_yaml_text

ROOT = Path(__file__).resolve().parents[1]


def test_blackenergy_profile_preserves_attribution_caveat_and_defensive_only_scope():
    profile = load_yaml_text((ROOT / "knowledge/malware-pathology/MP-BLACKENERGY.yaml").read_text(encoding="utf-8"))
    assert profile["id"] == "MP-BLACKENERGY"
    assert len(profile["behaviors"]) == 2
    behaviors = {behavior["id"]: set(behavior["techniques"]) for behavior in profile["behaviors"]}
    assert behaviors == {
        "BE-CREDENTIAL-COLLECTION": {"T1694", "T0859"},
        "BE-KILLDISK": {"T0809", "T0814"},
    }
    assert "does not establish" in profile["summary"] or "does not" in profile["summary"]
    assert all("exploit" not in item.casefold() for item in profile["detection_ideas"])


def test_blackenergy_campaign_record_contains_no_samples_or_exploit_code():
    record = load_yaml_text((ROOT / "knowledge/intelligence/threats/MITRE-C0028-UKRAINE-POWER-2015.yaml").read_text(encoding="utf-8"))
    assert record["record_type"] == "historical_campaign_summary"
    assert record["execution_policy"]["sample_included"] is False
    assert record["execution_policy"]["exploit_code_included"] is False
    assert "does not prove" in record["summary"]
