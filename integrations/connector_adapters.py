"""Bounded, read-only connector adapters for operator-supplied exports.

These adapters are deliberately useful without pretending to provide physical
USB, radio, router, autopilot or industrial access. Live transports must be
added separately behind the signed-approval contract.
"""
from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path
from typing import Any

from engine.redaction import redact_structure
from integrations.android_adapter import ANDROID_OPERATIONS

_CONNECTOR_SCHEMAS: dict[str, dict[str, Any]] = {
    "android": {"transport": "offline-export", "operations": ["device-inventory", "app-manifest", "logs"]},
    "ios": {"transport": "offline-export", "operations": ["device-inventory", "app-manifest", "diagnostics"]},
    "wifi": {"transport": "offline-export", "operations": ["network-inventory", "router-inventory"]},
    "scada-ot": {"transport": "offline-export", "operations": ["asset-inventory", "protocol-metadata", "diagnostics"]},
    "drone": {"transport": "offline-export", "operations": ["flight-controller-version", "event-log", "firmware-metadata"]},
    "endpoint": {"transport": "offline-export", "operations": ["software-inventory", "security-log", "sbom"]},
}
_MAX_EXPORT_BYTES = 4 * 1024 * 1024
_MAX_FACTS = 500
_MAX_STRING = 4096


class ConnectorAdapterError(ValueError):
    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def connector_contracts() -> dict[str, dict[str, Any]]:
    contracts: dict[str, dict[str, Any]] = {
        connector_id: {
            "id": connector_id,
            "implemented_transport": definition["transport"],
            "implemented_operations": list(definition["operations"]),
            "live_transport": False,
            "writes": False,
            "requires_signed_authorization": False,
            "evidence_class": "operator_supplied_export",
        }
        for connector_id, definition in _CONNECTOR_SCHEMAS.items()
    }
    contracts["android"].update({
        "live_operations": list(ANDROID_OPERATIONS),
        "live_transport": "adb-read-only",
        "requires_signed_authorization": True,
    })
    return contracts


def inspect_connector_export(root: Path, connector_id: str, export_path: str, operation: str = "") -> dict[str, Any]:
    if connector_id not in _CONNECTOR_SCHEMAS:
        raise ConnectorAdapterError("CONNECTOR_UNKNOWN", "connector_id is not in the reviewed adapter registry")
    definition = _CONNECTOR_SCHEMAS[connector_id]
    if operation and operation not in definition["operations"]:
        raise ConnectorAdapterError("CONNECTOR_OPERATION_UNSUPPORTED", "operation is not supported by this offline adapter")
    if not isinstance(export_path, str) or not export_path.strip():
        raise ConnectorAdapterError("CONNECTOR_EXPORT_REQUIRED", "an operator-supplied export path is required")
    candidate = (root / export_path).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ConnectorAdapterError("CONNECTOR_EXPORT_OUT_OF_SCOPE", "export must remain inside the workspace")
    try:
        info = candidate.stat()
    except OSError as exc:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_UNAVAILABLE", "export cannot be read") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_EXPORT_BYTES:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must be a bounded regular file")
    try:
        document = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must be valid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export root must be a JSON object")
    declared = document.get("connector_id", connector_id)
    if declared != connector_id:
        raise ConnectorAdapterError("CONNECTOR_ID_MISMATCH", "export connector_id does not match the selected adapter")
    asset = document.get("asset", {})
    facts = document.get("facts", [])
    if not isinstance(asset, dict) or not isinstance(facts, list) or len(facts) > _MAX_FACTS:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "asset must be an object and facts a bounded list")
    normalized_facts: list[dict[str, Any]] = []
    for index, fact in enumerate(facts):
        if not isinstance(fact, dict):
            raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", f"fact {index} must be an object")
        normalized: dict[str, Any] = {}
        for key, value in fact.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", f"fact {index} has an invalid key")
            if isinstance(value, (str, int, float, bool)) or value is None:
                normalized[key] = value if not isinstance(value, str) else value[:_MAX_STRING]
            else:
                normalized[key] = "[BOUNDED_VALUE]"
        normalized_facts.append(normalized)
    result = {
        "status": "ok",
        "connector_id": connector_id,
        "operation": operation or "export-analysis",
        "transport": "offline-export",
        "live_connection": False,
        "device_write": False,
        "asset": asset,
        "facts": normalized_facts,
        "fact_count": len(normalized_facts),
        "evidence_class": "operator_supplied_export",
        "provenance": {
            "workspace_relative_path": candidate.relative_to(root.resolve()).as_posix(),
            "source_kind": "operator_supplied_export",
            "sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
        },
        "limitations": [
            "No physical connector, radio, USB, router, autopilot or industrial session was opened.",
            "The export is not independently authenticated by this adapter.",
            "Facts are not observations beyond the supplied file and remain subject to provenance review.",
        ],
    }
    return redact_structure(result)
