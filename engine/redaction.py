"""Bounded secret redaction for operator-facing output, evidence and audit records.

Every operator-facing surface added in the operator capability change (live
query results, file reads, evidence findings, audit tail entries, typed
error envelopes) passes through :func:`redact_text` or
:func:`redact_structure` before it leaves the server process. Redaction is
conservative pattern replacement: credential-shaped material -- key/value
pairs whose field name is secret-like (including quoted and JSON-escaped
forms), URL user-info, bearer/basic token headers, AWS access-key ids,
Google API keys, JWTs (signed or alg=none) and PEM private-key blocks -- is
replaced by the literal marker ``[REDACTED]``.

The functions never log, hash or store the original values. They operate on
plain text, raise nothing, and leave non-secret text untouched. Redaction
is a defense-in-depth output filter, not an authorization mechanism: it
cannot catch encoded secrets, and a secret whose carrier does not look like
one (for example an opaque vendor key in a column named ``price``) needs
the column-name-aware structural pass (:func:`is_secret_field_name` plus
the SQL row redactor), not patterns alone.
"""
from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "[REDACTED]"
REDACTED_PRIVATE_KEY = "[REDACTED-PRIVATE-KEY]"

_MAX_STRING_VALUE = 4096
_MAX_STRUCTURE_ITEMS = 2000
_MAX_DEPTH = 16

# Field names whose value is treated as credential material when followed by
# a separator. The separator must directly follow the keyword (optionally
# with quoting, so bare key=value text and JSON keys both match), so
# ordinary prose such as "password policy: disabled" is not matched. An
# optional Bearer/Basic scheme is consumed together with the value so
# "Authorization: Bearer <token>" collapses to a single marker. A quoted
# value is captured through its closing quote so space-bearing secrets do
# not leak their tail.
_SECRET_FIELD_RE = re.compile(
    r"(?i)(?<![a-z0-9_])(password|passwd|pwd|secret|token|api[_-]?key|apikey"
    r"|access[_-]?key|private[_-]?key|client[_-]?secret|authorization"
    r"|session[_-]?id|cookie)(?![a-z0-9_])"
    r"(\s*\\?\"?\s*[=:]\s*\\?\"?\s*)(?:\s*(?:bearer|basic)\s+)?"
    r"(\"[^\"\n]{0,4096}\"|'[^'\n]{0,4096}'|[^\s]{1,4096})"
)
# The same key/value pair embedded as ESCAPED JSON inside a longer string
# (for example a log line inside a claim field), where the quotes arrive as
# \\\" sequences that defeat the plain separator above.
_SECRET_FIELD_ESCAPED_RE = re.compile(
    r"(?i)(\\\"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey"
    r"|access[_-]?key|private[_-]?key|client[_-]?secret|authorization"
    r"|session[_-]?id|cookie)\\\"(?:\\\\n|\\s)*:\\s*\\\")([^\"\\\\]{1,"
    f"{_MAX_STRING_VALUE}"
    r"})(\\\")"
)
# scheme://user:password@host -- the user-info section before the LAST @ of
# the authority is credential material (usernames and passwords may
# themselves contain @).
_URL_USERINFO_RE = re.compile(
    r"\b([a-z][a-z0-9+.-]{1,15}://)([^/?#\s]{1,512})(@)"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})")
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?:\.[A-Za-z0-9_\-]{10,})?\b"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL | re.IGNORECASE,
)

# Structural keys whose scalar value is credential material.
_STRUCTURE_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "client_secret", "authorization", "auth",
    "credential", "credentials", "session_id", "cookie", "connection_string",
    "dsn", "secret_key", "secret_access_key",
})
# Substrings that make a field name secret-bearing even when composed
# (password_hash, auth_token, db_password, api_key_value, ...).
_SECRET_NAME_TOKENS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "credential", "private_key", "access_key", "authorization", "session",
    "cookie", "connection_string", "dsn",
)

# Evaluation order matters: the escaped-JSON and plain field rules are more
# specific than the loose bearer rule, and the private-key block must run
# before any scalar rule can mangle its markers.
_PATTERNS = (
    _PRIVATE_KEY_BLOCK_RE,
    _AWS_ACCESS_KEY_RE,
    _GOOGLE_API_KEY_RE,
    _JWT_RE,
    _URL_USERINFO_RE,
    _SECRET_FIELD_ESCAPED_RE,
    _SECRET_FIELD_RE,
    _BEARER_RE,
)


def redact_text(text: str) -> str:
    """Return ``text`` with credential-shaped material replaced by the marker.

    Non-string input is returned unchanged; the function never raises.
    """
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    result = text
    for pattern in _PATTERNS:
        if pattern is _SECRET_FIELD_RE:
            result = pattern.sub(lambda m: m.group(1) + m.group(2) + REDACTED, result)
        elif pattern is _SECRET_FIELD_ESCAPED_RE:
            result = pattern.sub(lambda m: m.group(1) + REDACTED + m.group(3), result)
        elif pattern is _URL_USERINFO_RE:
            result = pattern.sub(lambda m: m.group(1) + REDACTED + m.group(3), result)
        elif pattern is _BEARER_RE:
            result = pattern.sub(lambda m: m.group(1) + " " + REDACTED, result)
        else:
            marker = REDACTED_PRIVATE_KEY if pattern is _PRIVATE_KEY_BLOCK_RE else REDACTED
            result = pattern.sub(marker, result)
    return result


def contains_secret_material(text: str) -> bool:
    """Return True when ``text`` matches any credential-shaped pattern.

    Used by evidence finding rules to report that secret-like material
    appears in operator evidence WITHOUT copying the material itself into
    any claim, report or log.
    """
    if not isinstance(text, str) or not text:
        return False
    return any(pattern.search(text) for pattern in _PATTERNS)


def is_secret_field_name(name: str) -> bool:
    """Return True when a field/column name is credential-bearing.

    Matches the exact structural vocabulary and composed names such as
    ``password_hash``, ``auth_token`` or ``db_secret_url``. Conservative by
    design: an unlikely false positive only over-redacts a value, while a
    missed true positive would leak it.
    """
    if not isinstance(name, str) or not name:
        return False
    normalized = name.strip().casefold().replace("-", "_").replace(" ", "_")
    return (
        normalized in _STRUCTURE_SECRET_KEYS
        or any(token in normalized for token in _SECRET_NAME_TOKENS)
    )


def redact_structure(value: Any, depth: int = 0) -> Any:
    """Recursively redact a JSON-like structure.

    Mapping keys whose name is credential-bearing have their scalar values
    replaced by ``[REDACTED]``; every string value additionally passes
    through :func:`redact_text`. Traversal is depth- and item-bounded;
    containers beyond the depth bound fail closed by being flattened
    through :func:`redact_text` instead of returned unredacted.
    """
    if depth > _MAX_DEPTH:
        if isinstance(value, str):
            return redact_text(value)
        try:
            return redact_text(json.dumps(value, ensure_ascii=False, default=str))[:2048]
        except (TypeError, ValueError):
            return REDACTED
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_STRUCTURE_ITEMS:
                break
            if is_secret_field_name(str(key)) and isinstance(item, (str, int, float)):
                result[key] = REDACTED
            else:
                result[key] = redact_structure(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [
            redact_structure(item, depth + 1)
            for item in list(value)[:_MAX_STRUCTURE_ITEMS]
        ]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _is_secret_key(key: str) -> bool:
    return is_secret_field_name(key)
