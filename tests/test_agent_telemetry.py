import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from engine.agent import telemetry
from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.telemetry import normalize_suricata, normalize_zeek, read_suricata_eve, read_zeek_json

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_suricata_modbus_event_is_normalized_as_explicit_request():
    event = normalize_suricata({
        "event_type": "modbus", "app_proto": "modbus",
        "src_ip": "10.0.0.5", "dest_ip": "10.0.0.10", "dest_port": 502,
        "modbus": {"function": 6}, "timestamp": "2026-10-30T12:00:00Z",
    })
    assert event["event"] == "request"
    assert event["protocol"] == "modbus-tcp"
    assert event["function_code"] == 6
    assert event["is_write"] is True


def test_suricata_alert_retains_signature_and_severity():
    event = normalize_suricata({
        "event_type": "alert", "app_proto": "modbus",
        "alert": {"signature": "Modbus write observed", "severity": 2},
    })
    assert event["event"] == "alert"
    assert event["protocol"] == "modbus-tcp"
    assert event["alert_signature"] == "Modbus write observed"
    assert event["alert_severity"] == 2


def test_suricata_does_not_infer_application_protocol_from_port():
    event = normalize_suricata({
        "event_type": "flow", "proto": "TCP", "app_proto": "failed",
        "dest_port": 502,
    })
    assert event["event"] == "connect"
    assert "protocol" not in event


def test_zeek_uses_explicit_service_and_notice_fields():
    conn = normalize_zeek({
        "_path": "conn", "service": "modbus", "id.orig_h": "10.0.0.5",
        "id.resp_h": "10.0.0.10", "id.resp_p": 502,
    })
    notice = normalize_zeek({"_path": "notice", "note": "Modbus::Unexpected_Function"})
    assert conn["event"] == "connect"
    assert conn["protocol"] == "modbus-tcp"
    assert notice["event"] == "alert"
    assert notice["alert_signature"] == "Modbus::Unexpected_Function"


def test_zeek_modbus_function_code_is_validated():
    event = normalize_zeek({"_path": "modbus", "function_code": 16})
    assert event["protocol"] == "modbus-tcp"
    assert event["is_write"] is True
    with pytest.raises(ValueError, match="function code"):
        normalize_zeek({"_path": "modbus", "function_code": 999})


def test_read_suricata_eve_and_adapter_expose_offline_alert_evidence(minimal_twin, tmp_path):
    path = tmp_path / "eve.json"
    records = [
        {"event_type": "modbus", "app_proto": "modbus", "modbus": {"function": 6}},
        {"event_type": "alert", "app_proto": "modbus",
         "alert": {"signature": "Modbus write observed", "severity": 2}},
    ]
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
    loaded = read_suricata_eve(path)
    assert len(loaded) == 2
    adapter = TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path, telemetry_format="suricata-eve")
    result = adapter.execute("check", {"check": "modbus_read_only_posture"})
    assert result.facts["lab_request_events"] == 1
    assert result.facts["lab_write_events"] == 1
    assert result.facts["lab_alert_events"] == 1
    assert result.facts["lab_alert_signatures"] == ["Modbus write observed"]


def test_read_zeek_json_loads_only_normalized_offline_events(tmp_path):
    path = tmp_path / "conn.json"
    path.write_text(json.dumps({"_path": "conn", "service": "s7comm"}) + "\n", encoding="utf-8")
    loaded = read_zeek_json(path)
    assert loaded[0][1]["protocol"] == "s7comm"

def test_adapter_exposes_alert_signature_ids_as_scenario_evidence(minimal_twin, tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps({
        "event_type": "alert",
        "app_proto": "modbus",
        "dest_ip": "192.168.2.99",
        "alert": {"signature": "Modbus write observed", "signature_id": 420001},
    }) + "\n", encoding="utf-8")
    adapter = TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path, telemetry_format="suricata-eve")
    result = adapter.observe({})
    assert result.facts["alert_signature_ids"] == [420001]
    assert any(item.get("alert_signature_id") == 420001 for item in result.evidence)

def test_protocol_exposure_check_includes_alert_evidence(minimal_twin, tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps({
        "event_type": "alert",
        "app_proto": "modbus",
        "dest_ip": "192.168.2.99",
        "alert": {"signature": "Modbus write observed", "signature_id": 420001},
    }) + "\n", encoding="utf-8")
    adapter = TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path, telemetry_format="suricata-eve")
    result = adapter.execute("check", {"check": "protocol_exposure", "protocol": "modbus-tcp"})
    assert result.facts["lab_alert_events"] == 1
    assert result.facts["lab_alert_signature_ids"] == [420001]
    assert any(item.get("alert_signature_id") == 420001 for item in result.evidence)

def test_normalized_jsonl_rejects_boolean_signature_id(minimal_twin, tmp_path):
    path = tmp_path / "normalized.jsonl"
    path.write_text(json.dumps({
        "event": "alert",
        "alert_signature_id": True,
    }) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="alert_signature_id"):
        TwinScenarioAdapter(minimal_twin, telemetry_jsonl=path)


def test_deeply_nested_telemetry_line_rejected_as_value_error(tmp_path):
    # A hostile JSONL line nested far beyond the parser's recursion budget
    # must surface as the module's ValueError contract (regression:
    # RecursionError used to escape and crash the ingesting process).
    hostile = tmp_path / "hostile.jsonl"
    hostile.write_text("[" * 30000 + "]" * 30000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        read_suricata_eve(hostile)
    with pytest.raises(ValueError, match="invalid JSON"):
        read_zeek_json(hostile)


def test_deeply_nested_object_rejected_before_parser_recursion(tmp_path):
    # The explicit depth guard rejects deep nesting before json.loads runs,
    # independent of the interpreter's recursion limit.
    hostile = tmp_path / "nested.jsonl"
    hostile.write_text(
        '{"event_type": "flow", "payload":' + "[" * 500 + "]" * 500 + "}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="document nested too deeply"):
        read_suricata_eve(hostile)
    with pytest.raises(ValueError, match="document nested too deeply"):
        read_zeek_json(hostile)


def test_nesting_depth_limit_boundary(tmp_path, monkeypatch):
    # Exactly _MAX_DEPTH is accepted; one level deeper is rejected.
    monkeypatch.setattr(telemetry, "_MAX_DEPTH", 8)
    within = '{"a":' * 8 + "1" + "}" * 8 + "\n"
    beyond = '{"a":' * 9 + "1" + "}" * 9 + "\n"
    path = tmp_path / "depth.jsonl"
    path.write_text(within, encoding="utf-8")
    assert read_suricata_eve(path) == []
    path.write_text(beyond, encoding="utf-8")
    with pytest.raises(ValueError, match="document nested too deeply"):
        read_suricata_eve(path)


def test_parser_recursion_overflow_still_surfaces_as_value_error(tmp_path, monkeypatch):
    # Fail-safe fallback: if the textual depth guard were ever bypassed, the
    # parser's RecursionError must still become the module's ValueError
    # contract instead of crashing the ingesting process.
    monkeypatch.setattr(telemetry, "_reject_deep_nesting", lambda document: None)
    hostile = tmp_path / "hostile.jsonl"
    hostile.write_text("[" * 30000 + "]" * 30000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON: document nested too deeply"):
        read_suricata_eve(hostile)


def test_oversized_telemetry_file_is_rejected_atomically(tmp_path, monkeypatch):
    # The byte cap is enforced on the bytes actually read: the whole call
    # fails with a single ValueError and no partial event list is returned.
    monkeypatch.setattr(telemetry, "_MAX_BYTES", 64)
    path = tmp_path / "oversized.jsonl"
    path.write_text((json.dumps({"event_type": "flow"}) + "\n") * 3, encoding="utf-8")
    assert path.stat().st_size > 64
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        read_suricata_eve(path)
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        read_zeek_json(path)


def test_valid_boundary_sized_telemetry_file_is_accepted(tmp_path, monkeypatch):
    # Exactly _MAX_BYTES bytes of valid JSONL are within the limit.
    monkeypatch.setattr(telemetry, "_MAX_BYTES", 64)
    path = tmp_path / "boundary.jsonl"
    line = json.dumps({"event_type": "flow", "app_proto": "modbus"}).encode("utf-8") + b"\n"
    path.write_bytes(line + b"\n" * (64 - len(line)))
    assert path.stat().st_size == 64
    loaded = read_suricata_eve(path)
    assert [line_no for line_no, _ in loaded] == [1]
    assert loaded[0][1]["protocol"] == "modbus-tcp"


def test_event_limit_boundary_is_exclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "_MAX_EVENTS", 3)
    path = tmp_path / "events.jsonl"
    line = json.dumps({"event_type": "flow"}) + "\n"
    path.write_text(line * 3, encoding="utf-8")
    assert len(read_suricata_eve(path)) == 3
    path.write_text(line * 4, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds 3 normalized events"):
        read_suricata_eve(path)


def test_malformed_line_fails_with_line_number(tmp_path):
    path = tmp_path / "malformed.jsonl"
    path.write_text(
        json.dumps({"event_type": "flow"}) + "\n"
        + "{not json\n"
        + json.dumps({"event_type": "flow"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="line 2.*invalid JSON"):
        read_suricata_eve(path)


def test_non_object_records_are_rejected_with_line_numbers(tmp_path):
    path = tmp_path / "scalar.jsonl"
    path.write_text("42\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 1: record must be an object"):
        read_suricata_eve(path)
    path.write_text('"flow"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 1: record must be an object"):
        read_zeek_json(path)


def test_invalid_utf8_telemetry_file_is_rejected_as_value_error(tmp_path):
    # Undecodable bytes fail the whole read with a clear error instead of a
    # mid-iteration UnicodeDecodeError after partial parsing.
    path = tmp_path / "latin1.jsonl"
    path.write_bytes(b'{"event_type": "flow"}\n' + b'{"event_type": "fl\xffw"}\n')
    with pytest.raises(ValueError, match="not valid UTF-8"):
        read_suricata_eve(path)


def test_fifo_input_is_rejected_without_blocking(tmp_path):
    # Reproduction of the integrated-guard regression: opening a writer-less
    # POSIX fifo for reading blocks forever, so the byte cap can never apply.
    # The regular-file guard must reject the path from inode metadata before
    # any open. The read runs in a throwaway subprocess with a hard timeout,
    # so a regression fails the test instead of hanging CI; the test is
    # skipped cleanly where FIFOs are not supported.
    if not hasattr(os, "mkfifo"):
        pytest.skip("platform does not support POSIX FIFOs")
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    child = (
        "import sys\n"
        "from engine.agent.telemetry import read_suricata_eve\n"
        "try:\n"
        "    read_suricata_eve(sys.argv[1])\n"
        "except ValueError as exc:\n"
        "    print(f'REJECTED: {exc}')\n"
        "    raise SystemExit(0)\n"
        "print('ACCEPTED')\n"
        "raise SystemExit(1)\n"
    )
    try:
        completed = subprocess.run(  # noqa: S603  controlled subprocess.run([sys.executable, ...]) invoking the project's own CLI/pip/pytest in tests; no shell, argv is fixed
            [sys.executable, "-c", child, str(fifo)],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=10,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("read_suricata_eve blocked on a FIFO instead of rejecting it")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "REJECTED" in completed.stdout
    assert "not a regular file" in completed.stdout


def test_directory_input_is_rejected_as_value_error(tmp_path):
    # Deterministic on every platform: a directory is never a regular file.
    with pytest.raises(ValueError, match="not a regular file"):
        read_suricata_eve(tmp_path)
    with pytest.raises(ValueError, match="not a regular file"):
        read_zeek_json(tmp_path)


def test_character_devices_are_rejected(tmp_path):
    # Devices may block or never reach end-of-file; they must be rejected
    # from metadata without being opened.
    devnull = Path("/dev/null")
    if not devnull.exists():
        pytest.skip("POSIX character device path not available")
    with pytest.raises(ValueError, match="not a regular file"):
        read_suricata_eve(devnull)


def test_symlink_input_is_rejected_even_when_target_is_inside_workspace(tmp_path):
    real = tmp_path / "eve.json"
    real.write_text(json.dumps({"event_type": "flow"}) + "\n", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    with pytest.raises(ValueError, match="symbolic link"):
        read_suricata_eve(link)


def test_telemetry_cap_ignores_understated_path_stat_size(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "_MAX_BYTES", 64)
    path = tmp_path / "understated.jsonl"
    path.write_text((json.dumps({"event_type": "flow"}) + "\n") * 4, encoding="utf-8")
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
        read_suricata_eve(path)


def test_valid_regular_files_still_load_from_string_paths(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps({"event_type": "flow"}) + "\n", encoding="utf-8")
    loaded = read_suricata_eve(str(path))
    assert len(loaded) == 1
    assert loaded[0][1]["event"] == "connect"
