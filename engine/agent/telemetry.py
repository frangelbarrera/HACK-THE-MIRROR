"""Offline normalizers for Suricata EVE and Zeek JSON logs.

No sockets are opened and no protocol is inferred from a destination port alone.
Only explicit application-protocol metadata is used for attribution.

Ingestion of untrusted files is bounded and fail-closed: only regular files
are accepted, reads are capped at ``_MAX_BYTES`` regardless of the reported
file size, the number of normalized events is capped at ``_MAX_EVENTS``, and
each JSON line is depth-guarded before parsing. Every rejection raises
``ValueError`` with the offending line number; no partial result is ever
returned.
"""
from __future__ import annotations

import io
import json
import math
import re
from pathlib import Path
from typing import Any, Callable

from engine.agent.safe_file import read_regular_file_bytes

_MAX_BYTES = 20 * 1024 * 1024
_MAX_EVENTS = 100_000
# Explicit nesting bound for one JSON document, enforced by a textual scan
# before json.loads runs. Real Suricata/Zeek records stay far below this;
# the bound is deliberately independent of the interpreter's recursion
# limit so the rejection is deterministic on every platform.
_MAX_DEPTH = 100
_PROTOCOLS = {
    "modbus": "modbus-tcp", "modbus-tcp": "modbus-tcp",
    "opcua": "opc-ua", "opc-ua": "opc-ua", "s7comm": "s7comm",
    "dnp3": "dnp3", "iec104": "iec-104", "iec-104": "iec-104",
    "ethernet-ip": "ethernet-ip", "enip": "ethernet-ip",
    "profinet": "profinet", "ethercat": "ethercat", "mqtt": "mqtt",
    "bacnet": "bacnet",
}
_WRITE_FUNCTIONS = frozenset({5, 6, 15, 16, 22, 23})


def _protocol(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip().casefold()
    if candidate in {"tcp", "udp", "unknown", "failed"}:
        return None
    # Vendor/private fieldbus labels are not normalized protocol identities.
    # Preserve them as declarations so the ingestion layer can report an
    # explicit unknown instead of treating an arbitrary token as curated.
    if candidate.startswith("private-") or candidate.endswith("-fieldbus"):
        return None
    if candidate in _PROTOCOLS:
        return _PROTOCOLS[candidate]
    if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", candidate):
        return candidate
    return None


def _timestamp(record: dict[str, Any]) -> str | int | float | None:
    value = record.get("timestamp", record.get("ts"))
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("timestamp must be a string or finite number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("timestamp must be finite")
    return value


def _endpoint_fields(record: dict[str, Any]) -> dict[str, Any]:
    source = record.get("src_ip", record.get("id.orig_h"))
    destination = record.get("dest_ip", record.get("id.resp_h"))
    port = record.get("dest_port", record.get("id.resp_p"))
    result: dict[str, Any] = {}
    if source is not None:
        if not isinstance(source, str):
            raise ValueError("source endpoint must be a string")
        result["source"] = source
    if destination is not None:
        if not isinstance(destination, str):
            raise ValueError("destination endpoint must be a string")
        result["destination"] = destination
    if port is not None:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("destination port must be an integer in 1..65535")
        result["destination_port"] = port
    return result


def normalize_suricata(record: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(record, dict):
        raise ValueError("Suricata EVE record must be a JSON object")
    event_type = record.get("event_type")
    protocol = _protocol(record.get("app_proto"))
    result: dict[str, Any] = {"source_format": "suricata-eve"}
    result.update(_endpoint_fields(record))
    timestamp = _timestamp(record)
    if timestamp is not None:
        result["ts"] = timestamp

    if event_type == "alert":
        alert = record.get("alert", {})
        if not isinstance(alert, dict):
            raise ValueError("Suricata alert field must be an object")
        result["event"] = "alert"
        if protocol:
            result["protocol"] = protocol
        signature = alert.get("signature")
        if signature is not None:
            if not isinstance(signature, str):
                raise ValueError("Suricata alert signature must be a string")
            result["alert_signature"] = signature
        signature_id = alert.get("signature_id")
        if signature_id is not None:
            if type(signature_id) is not int or signature_id < 0:
                raise ValueError("Suricata alert signature_id must be a non-negative integer")
            result["alert_signature_id"] = signature_id
        severity = alert.get("severity")
        if severity is not None:
            if type(severity) is not int or not 1 <= severity <= 4:
                raise ValueError("Suricata alert severity must be an integer in 1..4")
            result["alert_severity"] = severity
        category = alert.get("category")
        if category is not None:
            if not isinstance(category, str):
                raise ValueError("Suricata alert category must be a string")
            result["alert_category"] = category
        return result

    if event_type == "modbus":
        modbus = record.get("modbus", {})
        if not isinstance(modbus, dict):
            raise ValueError("Suricata modbus field must be an object")
        function_code = modbus.get("function_code", modbus.get("function"))
        result.update({"event": "request", "protocol": "modbus-tcp"})
        if function_code is not None:
            if type(function_code) is not int or not 1 <= function_code <= 255:
                raise ValueError("Modbus function code must be an integer in 1..255")
            result["function_code"] = function_code
            result["is_write"] = function_code in _WRITE_FUNCTIONS
        else:
            result["is_write"] = False
        return result

    if event_type == "flow":
        result["event"] = "connect"
        if protocol:
            result["protocol"] = protocol
        return result
    return None


def normalize_zeek(record: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(record, dict):
        raise ValueError("Zeek JSON record must be an object")
    path = record.get("_path", record.get("log_type"))
    protocol = _protocol(record.get("service"))
    result: dict[str, Any] = {"source_format": "zeek-json"}
    result.update(_endpoint_fields(record))
    timestamp = _timestamp(record)
    if timestamp is not None:
        result["ts"] = timestamp

    if path == "notice" or "note" in record:
        result["event"] = "alert"
        if protocol:
            result["protocol"] = protocol
        note = record.get("note")
        if note is not None:
            if not isinstance(note, str):
                raise ValueError("Zeek notice note must be a string")
            result["alert_signature"] = note
        return result

    if path == "modbus" or "function_code" in record:
        function_code = record.get("function_code")
        result.update({"event": "request", "protocol": "modbus-tcp"})
        if function_code is not None:
            if type(function_code) is not int or not 1 <= function_code <= 255:
                raise ValueError("Zeek Modbus function code must be an integer in 1..255")
            result["function_code"] = function_code
            result["is_write"] = function_code in _WRITE_FUNCTIONS
        else:
            explicit_write = record.get("is_write", False)
            if type(explicit_write) is not bool:
                raise ValueError("Zeek is_write must be a JSON boolean")
            result["is_write"] = explicit_write
        return result

    if path == "conn" or "id.orig_h" in record:
        result["event"] = "connect"
        if protocol:
            result["protocol"] = protocol
        return result
    return None


def _reject_deep_nesting(document: str) -> None:
    """Raise ``ValueError`` when one JSON document nests beyond ``_MAX_DEPTH``.

    The scan is textual (braces and brackets outside strings) and iterative:
    it never recurses, never evaluates content, and therefore cannot be
    crashed by hostile input itself. Running it before ``json.loads`` keeps
    the parser's recursion budget out of the security decision, so the
    rejection does not depend on the interpreter's recursion limit.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in document:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > _MAX_DEPTH:
                raise ValueError("document nested too deeply")
        elif char in "}]":
            if depth > 0:
                depth -= 1


def _read_capped_text(path: str | Path) -> str:
    """Read at most ``_MAX_BYTES`` bytes of UTF-8 text from a regular file.

    Only regular files are accepted. The final path component is opened
    with no-follow and non-blocking flags, so symlinks, FIFOs and devices are
    rejected without waiting for a writer or reading from a special file.
    The same descriptor supplies the bytes and inode metadata; the path is
    checked again after acquisition to detect replacement.

    The byte cap is enforced on bytes actually read, not on path metadata.
    Exactly _MAX_BYTES bytes are accepted; the read stops at _MAX_BYTES + 1
    so oversize is detected deterministically.
    """
    source = Path(path)
    payload = read_regular_file_bytes(
        source, max_bytes=_MAX_BYTES, label="telemetry file"
    )
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"telemetry file is not valid UTF-8: {exc}") from exc
    # Preserve the universal-newline behavior of the previous text-mode read
    # so line numbering and blank-line handling stay identical.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_jsonl(path: str | Path, normalizer: Callable[[dict[str, Any]], dict[str, Any] | None]) -> list[tuple[int, dict[str, Any]]]:
    result: list[tuple[int, dict[str, Any]]] = []
    for line_no, line in enumerate(io.StringIO(_read_capped_text(path)), 1):
        if not line.strip():
            continue
        try:
            _reject_deep_nesting(line)
            record = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            detail = exc.msg if isinstance(exc, json.JSONDecodeError) else "document nested too deeply"
            raise ValueError(f"telemetry line {line_no}: invalid JSON: {detail}") from exc
        except ValueError as exc:
            # Explicit depth-guard rejection (fail closed, platform-independent).
            raise ValueError(f"telemetry line {line_no}: invalid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"telemetry line {line_no}: record must be an object")
        try:
            normalized = normalizer(record)
        except ValueError as exc:
            raise ValueError(f"telemetry line {line_no}: {exc}") from exc
        if normalized is not None:
            result.append((line_no, normalized))
            if len(result) > _MAX_EVENTS:
                raise ValueError(f"telemetry exceeds {_MAX_EVENTS} normalized events")
    return result


def read_suricata_eve(path: str | Path) -> list[tuple[int, dict[str, Any]]]:
    return _read_jsonl(path, normalize_suricata)


def read_zeek_json(path: str | Path) -> list[tuple[int, dict[str, Any]]]:
    return _read_jsonl(path, normalize_zeek)
