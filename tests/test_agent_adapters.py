# ruff: noqa: E701, E702, E731
import json
import os
from pathlib import Path

import pytest

from engine.agent import adapters
from engine.agent.adapters import TwinScenarioAdapter


def test_twin_adapter_is_read_only(water_twin):
    adapter=TwinScenarioAdapter(water_twin)
    before=water_twin.summary()
    result=adapter.observe({})
    assert result.status=="ok" and result.facts["simulation"] is True
    assert water_twin.summary()==before
    assert adapter.recover() and adapter.verify_baseline()


def test_jsonl_telemetry_is_offline_and_bounded(minimal_twin,tmp_path):
    path=tmp_path/"lab.jsonl"
    path.write_text(json.dumps({"event":"connect","client":"lab"})+"\n"+
        json.dumps({"event":"request","protocol":"modbus-tcp","function_code":6,"is_write":True})+"\n")
    adapter=TwinScenarioAdapter(minimal_twin,telemetry_jsonl=path)
    assert adapter.observe({}).facts["request_events"]==1
    result=adapter.execute("check",{"check":"modbus_read_only_posture"})
    assert result.facts["lab_write_events"]==1 and result.facts["lab_function_codes"]==[6]


def test_bad_jsonl_fails_closed(minimal_twin,tmp_path):
    path=tmp_path/"bad.jsonl"; path.write_text("{broken\n")
    with pytest.raises(ValueError,match="invalid JSON"):
        TwinScenarioAdapter(minimal_twin,telemetry_jsonl=path)


def test_normalized_jsonl_rejects_symlinks(minimal_twin, tmp_path):
    outside = tmp_path.parent / "outside-normalized.jsonl"
    outside.write_text(json.dumps({"event": "connect"}) + "\n", encoding="utf-8")
    link = tmp_path / "linked.jsonl"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    with pytest.raises(ValueError, match="symbolic link"):
        TwinScenarioAdapter(minimal_twin, telemetry_jsonl=link)


def test_normalized_jsonl_cap_ignores_understated_path_stat_size(
    minimal_twin, tmp_path, monkeypatch
):
    monkeypatch.setattr(adapters, "_MAX_BYTES", 64)
    path = tmp_path / "understated.jsonl"
    path.write_text((json.dumps({"event": "connect"}) + "\n") * 4, encoding="utf-8")
    actual_stat = Path.stat

    def understated_stat(target, *args, **kwargs):
        result = actual_stat(target, *args, **kwargs)
        if target == path:
            return os.stat_result((
                result.st_mode, result.st_ino, result.st_dev, result.st_nlink,
                result.st_uid, result.st_gid, 0, result.st_atime, result.st_mtime,
                result.st_ctime,
            ))
        return result

    monkeypatch.setattr(Path, "stat", understated_stat)
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path)


def test_modbus_demo_jsonl_uses_explicit_protocol_context(minimal_twin, tmp_path):
    path = tmp_path / "modbus-demo.jsonl"
    path.write_text(
        json.dumps({"event": "request", "function_code": 6, "is_write": True}) + "\n",
        encoding="utf-8",
    )
    adapter = TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path, protocol="modbus-tcp")
    observed = adapter.observe({})
    result = adapter.execute("check", {"check": "modbus_read_only_posture"})

    assert observed.facts["attributed_request_events"] == 1
    assert observed.facts["unattributed_request_events"] == 0
    assert result.facts["lab_request_events"] == 1
    assert result.facts["lab_write_events"] == 1
    assert result.facts["lab_function_codes"] == [6]


def test_unattributed_protocol_event_cannot_confirm_posture(minimal_twin, tmp_path):
    path = tmp_path / "unattributed.jsonl"
    path.write_text(json.dumps({
        "event": "request", "protocol": "modbus-tcp",
        "function_code": 6, "is_write": True,
    }) + "\n", encoding="utf-8")
    adapter = TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path, protocol="protocol-not-in-twin")
    result = adapter.execute("check", {"check": "modbus_read_only_posture"})
    assert result.status == "ok"
    assert result.facts["lab_request_events"] == 0
    assert result.facts["posture"] == "unknown"
    assert result.facts["posture_status"] == "unknown"


@pytest.mark.parametrize("event", [
    {"event": "request", "protocol": "modbus-tcp", "is_write": "false"},
    {"event": "request", "protocol": "modbus-tcp", "function_code": 999},
    {"event": "request", "protocol": "NOT A PROTOCOL"},
])
def test_jsonl_rejects_malformed_telemetry_fields(minimal_twin, tmp_path, event):
    path = tmp_path / "invalid.jsonl"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="telemetry line 1"):
        TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path)
