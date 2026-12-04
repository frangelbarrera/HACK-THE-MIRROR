"""Bounded, operator-authorized Android ADB read-only adapter.

This module never accepts an arbitrary command, shell string, executable path or
script. It invokes only a fixed table of read-only ADB operations against an
already paired device selected by the operator. Authorization and scope binding
are enforced by the MCP Workspace before this adapter is called.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

from engine.redaction import redact_text

ANDROID_ADAPTER_ID = "android-adb"
ANDROID_ADAPTER_VERSION = "1.0"
ANDROID_OPERATIONS = (
    "device-identity",
    "app-manifest",
    "security-settings",
    "diagnostic-logs",
)
_MAX_DEVICE_ID_LENGTH = 128
_MAX_COMMAND_SECONDS = 60
_MAX_OUTPUT_BYTES = 64 * 1024
_MAX_LOG_LINES = 2000
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class AndroidAdapterError(ValueError):
    """Typed fail-closed error from the fixed Android adapter."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _validate_device_id(device_id: str) -> str:
    if not isinstance(device_id, str):
        raise AndroidAdapterError("ANDROID_DEVICE_INVALID", "device_id must be text")
    value = device_id.strip()
    if not value or len(value) > _MAX_DEVICE_ID_LENGTH or not _DEVICE_ID_RE.fullmatch(value):
        raise AndroidAdapterError(
            "ANDROID_DEVICE_INVALID",
            "device_id must be a bounded ADB serial; paths and command text are not accepted",
        )
    return value


def _validate_limits(operation: str, max_bytes: int, max_lines: int) -> tuple[int, int]:
    if operation not in ANDROID_OPERATIONS:
        raise AndroidAdapterError(
            "ANDROID_OPERATION_UNSUPPORTED",
            "operation is not in the fixed Android read-only allowlist",
        )
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= _MAX_OUTPUT_BYTES:
        raise AndroidAdapterError(
            "ANDROID_LIMIT_INVALID",
            f"max_bytes must be an integer from 1024 to {_MAX_OUTPUT_BYTES}",
        )
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or not 1 <= max_lines <= _MAX_LOG_LINES:
        raise AndroidAdapterError(
            "ANDROID_LIMIT_INVALID",
            f"max_lines must be an integer from 1 to {_MAX_LOG_LINES}",
        )
    return max_bytes, max_lines


def validate_android_request(operation: str, max_bytes: int, max_lines: int) -> tuple[int, int]:
    """Validate the fixed operation and bounded parameters before authorization."""
    return _validate_limits(operation, max_bytes, max_lines)


def authorization_parameters_digest(operation: str, max_bytes: int, max_lines: int) -> str:
    """Digest the bounded parameters that must be included in signed approval."""
    payload = f"{operation}\0{max_bytes}\0{max_lines}".encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def scope_binding(scope: Any) -> dict[str, Any]:
    """Return the exact non-secret scope fields bound into Android approval."""
    return {
        "scope_id": scope.scope_id,
        "mode": scope.mode,
        "targets": list(scope.targets),
        "allowed_ports": list(scope.allowed_ports),
        "allowed_paths": list(scope.allowed_paths),
        "asset_domains": list(scope.asset_domains),
        "active_check": scope.active_check,
        "active_check_targets": list(scope.active_check_targets),
        "max_seconds": scope.max_seconds,
        "max_concurrency": scope.max_concurrency,
    }


def scope_binding_digest(scope: Any) -> str:
    return hashlib.sha256(
        json.dumps(scope_binding(scope), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _fixed_command(operation: str, device_id: str, max_lines: int) -> list[str]:
    prefix = ["-s", device_id]
    if operation == "device-identity":
        return [*prefix, "shell", "getprop"]
    if operation == "app-manifest":
        return [*prefix, "shell", "pm", "list", "packages", "-f"]
    if operation == "security-settings":
        # These are fixed, read-only platform settings. No key comes from the call.
        return [*prefix, "shell", "settings", "list", "global"]
    if operation == "diagnostic-logs":
        return [*prefix, "logcat", "-d", "-t", str(max_lines), "-v", "threadtime"]
    raise AndroidAdapterError("ANDROID_OPERATION_UNSUPPORTED", "operation is not allowlisted")


def _decode_bounded(raw: Any, max_bytes: int) -> str:
    if isinstance(raw, str):
        encoded = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, bytes):
        encoded = raw
    else:
        encoded = b""
    if len(encoded) > max_bytes:
        raise AndroidAdapterError("ANDROID_OUTPUT_LIMIT", "ADB output exceeded the configured byte limit")
    return encoded.decode("utf-8", errors="replace")


def _run_fixed_command(
    command: list[str],
    *,
    timeout: int,
    max_bytes: int,
    runner: Callable[..., Any] = subprocess.run,
) -> tuple[str, str, int]:
    try:
        completed = runner(
            ["adb", *command],
            capture_output=True,
            check=False,
            shell=False,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise AndroidAdapterError("ANDROID_ADB_UNAVAILABLE", "adb is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise AndroidAdapterError("ANDROID_TIMEOUT", "the bounded ADB operation timed out") from exc
    except OSError as exc:
        raise AndroidAdapterError("ANDROID_EXECUTION_FAILED", "ADB could not be started") from exc
    stdout = _decode_bounded(getattr(completed, "stdout", b""), max_bytes)
    stderr = _decode_bounded(getattr(completed, "stderr", b""), min(max_bytes, 8 * 1024))
    return stdout, stderr, int(getattr(completed, "returncode", 1))


def _require_adb() -> None:
    if shutil.which("adb") is None:
        raise AndroidAdapterError(
            "ANDROID_ADB_UNAVAILABLE",
            "adb is not installed; no device connection was attempted",
        )


def adb_available() -> bool:
    """Return whether the fixed ADB executable is available on PATH."""
    return shutil.which("adb") is not None


def _preflight_device(device_id: str, *, max_bytes: int, runner: Callable[..., Any]) -> None:
    stdout, stderr, returncode = _run_fixed_command(
        ["-s", device_id, "get-state"],
        timeout=min(_MAX_COMMAND_SECONDS, 15),
        max_bytes=max_bytes,
        runner=runner,
    )
    state = stdout.strip().casefold()
    if returncode != 0 or state != "device":
        if "unauthorized" in f"{state} {stderr}".casefold():
            code = "ANDROID_DEVICE_UNAUTHORIZED"
            message = "the Android device is not authorized in ADB; pairing bypass is not supported"
        elif "offline" in f"{state} {stderr}".casefold():
            code = "ANDROID_DEVICE_OFFLINE"
            message = "the Android device is offline in ADB"
        else:
            code = "ANDROID_DEVICE_UNAVAILABLE"
            message = "the selected Android device is not available in authorized ADB state"
        raise AndroidAdapterError(code, message)


def _normalize_identity(text: str) -> dict[str, str]:
    allowed = {
        "ro.product.manufacturer": "manufacturer",
        "ro.product.brand": "brand",
        "ro.product.model": "model",
        "ro.build.version.release": "os_release",
        "ro.build.version.sdk": "os_api_level",
        "ro.build.version.security_patch": "security_patch",
    }
    facts: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition(": [")
        if not separator or not value.endswith("]"):
            continue
        output_key = allowed.get(key.strip("[]"))
        if output_key:
            facts[output_key] = value[:-1][:256]
    return facts


def _normalize_security_settings(text: str) -> dict[str, str]:
    allowed_prefixes = (
        "adb_enabled=",
        "development_settings_enabled=",
        "install_non_market_apps=",
        "verifier_verify_adb_installs=",
        "package_verifier_enable=",
    )
    return {
        line.split("=", 1)[0]: line.split("=", 1)[1][:128]
        for line in text.splitlines()
        if "=" in line and line.startswith(allowed_prefixes)
    }


def collect_android_facts(
    device_id: str,
    operation: str,
    *,
    max_bytes: int = _MAX_OUTPUT_BYTES,
    max_lines: int = 200,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    """Run one fixed, bounded and read-only operation on an authorized ADB device."""
    device = _validate_device_id(device_id)
    max_bytes, max_lines = _validate_limits(operation, max_bytes, max_lines)
    _require_adb()
    _preflight_device(device, max_bytes=max_bytes, runner=runner)
    command = _fixed_command(operation, device, max_lines)
    stdout, stderr, returncode = _run_fixed_command(
        command,
        timeout=min(_MAX_COMMAND_SECONDS, 30 if operation == "diagnostic-logs" else 15),
        max_bytes=max_bytes,
        runner=runner,
    )
    if returncode != 0:
        raise AndroidAdapterError(
            "ANDROID_OPERATION_FAILED",
            "the fixed Android operation failed",
            {"stderr": redact_text(stderr[:512])},
        )
    if operation == "device-identity":
        facts: Any = _normalize_identity(stdout)
    elif operation == "security-settings":
        facts = _normalize_security_settings(stdout)
    elif operation == "app-manifest":
        facts = [redact_text(line[:1024]) for line in stdout.splitlines() if line.strip()]
    else:
        facts = [redact_text(line[:2048]) for line in stdout.splitlines() if line.strip()]
    return {
        "status": "ok",
        "connector_id": ANDROID_ADAPTER_ID,
        "adapter_version": ANDROID_ADAPTER_VERSION,
        "operation": operation,
        "transport": "adb-read-only",
        "device_target": hashlib.sha256(device.encode("utf-8")).hexdigest(),
        "live_connection": True,
        "device_write": False,
        "authorization_required": True,
        "facts": facts,
        "output_bytes": len(stdout.encode("utf-8")),
        "record_count": len(facts) if isinstance(facts, list) else len(facts),
        "evidence_class": "observed_android_device_fact",
        "limitations": [
            "Only the selected fixed operation was executed on an already paired ADB device.",
            "No arbitrary shell, command, script, filesystem write, package change or backup extraction is available.",
            "This is bounded evidence, not a complete device, EDR, malware or forensic examination.",
        ],
    }
