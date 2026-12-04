from __future__ import annotations

import json

from integrations.connector_adapters import inspect_connector_export


def test_offline_connector_export_is_normalized_and_never_live(tmp_path):
    export = tmp_path / "android.json"
    export.write_text(json.dumps({
        "connector_id": "android",
        "asset": {"model": "test-phone", "os_version": "14"},
        "facts": [
            {"kind": "app", "name": "example", "version": "1.2.3"},
            {"kind": "log", "message": "token=secret-value"},
        ],
    }), encoding="utf-8")
    result = inspect_connector_export(tmp_path, "android", "android.json", "app-manifest")
    assert result["status"] == "ok"
    assert result["transport"] == "offline-export"
    assert result["live_connection"] is False
    assert result["device_write"] is False
    assert result["fact_count"] == 2
    assert result["provenance"]["workspace_relative_path"] == "android.json"
    assert "secret-value" not in json.dumps(result)


def test_offline_connector_export_rejects_connector_mismatch(tmp_path):
    export = tmp_path / "wrong.json"
    export.write_text(json.dumps({"connector_id": "ios", "facts": []}), encoding="utf-8")
    result = None
    try:
        inspect_connector_export(tmp_path, "android", "wrong.json")
    except ValueError as exc:
        result = getattr(exc, "code", "")
    assert result == "CONNECTOR_ID_MISMATCH"
