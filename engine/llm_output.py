"""Strict parsing and display-safe handling for untrusted LLM output."""
from __future__ import annotations

import json
import re
from typing import Any

_MAX_RESPONSE_BYTES = 8192
_ANSI_ESCAPE = re.compile(r"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))")
_HTML_TAG = re.compile(r"<[^>]{0,512}>")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    """Reject NaN/Infinity/-Infinity constants: LLM output must be strict JSON."""
    raise ValueError("invalid JSON constant")


def parse_json_object(content: str, *, max_bytes: int = _MAX_RESPONSE_BYTES) -> dict[str, Any]:
    """Parse a complete JSON object; reject wrappers, duplicate keys and oversized data."""
    if not isinstance(content, str):
        raise ValueError("LLM content must be a string")
    try:
        encoded = content.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValueError("LLM content is not valid UTF-8") from exc
    if not encoded or len(encoded) > max_bytes:
        raise ValueError("LLM content is empty or too large")
    try:
        value = json.loads(
            content,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError("LLM content is not strict JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("LLM JSON response must be an object")
    return value


def sanitize_display_text(value: str, *, max_length: int = 400) -> str:
    """Convert untrusted model prose into bounded, plain report text."""
    if not isinstance(value, str):
        raise ValueError("LLM rationale must be a string")
    text = _ANSI_ESCAPE.sub("", value)
    text = _HTML_TAG.sub("", text)
    text = _CONTROL.sub(" ", text)
    text = " ".join(text.split())
    return text[:max_length]
