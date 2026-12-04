"""Versioned domain profiles for the universal asset model.

A profile is a small, typed, closed payload attached to an asset. The core
model stays domain-neutral; domain specifics live here. Every profile is
versioned: bumping the version is the only supported way to change a
payload contract, and unknown names/versions are preserved uninterpreted
(never silently coerced) exactly like unsupported inventory types/roles in
``engine/ingest/evidence.py``.

Payloads from unknown profiles are preserved only when they fit the bounded
"safe preserve" shape (small, flat, short strings/bools). Anything deeper or
larger is rejected fail-closed: no arbitrary unbounded nested content is
accepted (ADR section 9).
"""
from __future__ import annotations

import json
import math
from typing import Any

# Bounded preservation limits for unknown-profile payloads.
_MAX_PRESERVED_KEYS = 16
_MAX_PRESERVED_VALUE_CHARS = 256
_MAX_PRESERVED_LIST_ITEMS = 8
_MAX_PRESERVED_LIST_ITEM_CHARS = 64

# Typed payload field specs: version -> (profile name -> field spec).
#   ("str", max_chars)            bounded string
#   ("bool",)                     JSON boolean
#   ("str_list", max_items, len)  list of bounded strings
#   ("enum", allowed_values)      one closed vocabulary value
_PROFILE_PAYLOAD_SPECS: dict[int, dict[str, dict[str, tuple[Any, ...]]]] = {
    # version 1 payloads for every profile shipped with the model.
}

_KNOWN_PROFILE_PAYLOADS_V1: dict[str, dict[str, tuple[Any, ...]]] = {
    "operating-system": {
        "distribution": ("str", 128),
        "edition": ("str", 128),
        "build": ("str", 128),
        "architecture": ("enum", ("x86", "x86_64", "arm", "arm64", "other", "unknown")),
        "channel": ("str", 64),
    },
    "network-device": {
        "management_protocols": ("str_list", 8, 64),
        "routing_role": ("enum", ("router", "switch", "firewall", "access_point", "other", "unknown")),
    },
    "cloud-resource": {
        "provider": ("enum", ("aws", "azure", "gcp", "other", "unknown")),
        "resource_type": ("str", 128),
        "region": ("str", 64),
        "resource_id": ("str", 256),
    },
    "virtualization": {
        "hypervisor": ("str", 128),
        "container_runtime": ("str", 128),
    },
    "iot-device": {
        "device_class": ("str", 128),
    },
    "ot-device": {
        # Reuses the twin role vocabulary: one closed, reviewed set of
        # industrial function roles instead of a parallel taxonomy.
        "role": (
            "enum",
            (
                "process_controller", "safety_controller", "process_sensor",
                "process_actuator", "operator_interface", "historian",
                "protocol_gateway", "engineering_station", "supervisory_server",
                "network_infrastructure", "field_device", "other", "unknown",
            ),
        ),
        "process_area": ("str", 128),
    },
    "firmware": {
        "component_class": ("str", 128),
        "vendor": ("str", 128),
    },
    "bmc": {
        "management_protocols": ("str_list", 8, 64),
    },
    "software-component": {
        "component_class": ("str", 128),
    },
    "database": {
        "engine": ("str", 128),
    },
    "application": {
        "runtime": ("str", 128),
    },
    "hardware": {
        "form_factor": ("str", 128),
    },
    "declared-context": {
        # Structured, bounded preservation of V2 inventory context (issue
        # #364 round 2): operator-declared process function, criticality
        # and role, validated by the shared V2 source contract. Unlike
        # twin-context these declarations carry provenance in the source;
        # the profile preserves the declared structure, and the provenance
        # itself stays on the source document (per-field provenance in the
        # canonical model covers identity fields).
        "role": ("str", 128),
        "process_function": ("json", 16384),
        "criticality": ("json", 4096),
    },
    "twin-context": {
        # Structured, bounded preservation of digital-twin context (issue
        # #364 round 2): modeled declarations carried by the twin manifest,
        # not runtime evidence. Each field is a small nested mapping bounded
        # by the json constraint (depth, key count and serialized size).
        "zone": ("str", 128),
        "name": ("str", 256),
        "role": ("str", 128),
        "protocols": ("str_list", 16, 64),
        "process_function": ("json", 16384),
        "criticality": ("json", 4096),
        "operating_limits": ("json", 16384),
        "deployment_generation": ("enum", ("legacy", "transitional", "modern", "unknown")),
        "deployment_generation_basis": ("enum", ("modeled", "inferred", "unknown")),
        "deployment_generation_rationale": ("str", 1024),
        "attributes": ("str_list", 64, 64),
        "services": ("str_list", 8, 64),
    },
}
_PROFILE_PAYLOAD_SPECS[1] = _KNOWN_PROFILE_PAYLOADS_V1

#: Profile names known to this model version, in stable order for docs/tests.
KNOWN_PROFILES: tuple[str, ...] = tuple(sorted(_KNOWN_PROFILE_PAYLOADS_V1))

#: Latest payload version per known profile name.
PROFILE_VERSIONS: dict[str, int] = {
    name: 1 for name in _KNOWN_PROFILE_PAYLOADS_V1
}


class ProfileValidationError(ValueError):
    """Raised when a known profile's payload violates its versioned contract."""


def _preserve_scalar(item: Any, context: str) -> Any:
    """Validate one bounded scalar of an unknown-profile payload."""
    if isinstance(item, bool):
        return item
    if isinstance(item, int):
        if abs(item) >= 2**63:
            raise ProfileValidationError(
                f"{context}: unknown-profile integer exceeds the 64-bit range"
            )
        return item
    if isinstance(item, str):
        if len(item) > _MAX_PRESERVED_VALUE_CHARS:
            raise ProfileValidationError(
                f"{context}: unknown-profile value exceeds "
                f"{_MAX_PRESERVED_VALUE_CHARS} characters"
            )
        return item
    raise ProfileValidationError(
        f"{context}: unknown-profile payload values must be "
        "strings, booleans, integers or lists of strings"
    )


def _preserve_list(item: list[Any], context: str) -> list[Any]:
    """Validate one bounded list of an unknown-profile payload."""
    if len(item) > _MAX_PRESERVED_LIST_ITEMS:
        raise ProfileValidationError(
            f"{context}: unknown-profile list exceeds "
            f"{_MAX_PRESERVED_LIST_ITEMS} items"
        )
    bounded: list[Any] = []
    for entry in item:
        if isinstance(entry, bool) or not isinstance(entry, (str, int)):
            raise ProfileValidationError(
                f"{context}: unknown-profile list items must be strings or integers"
            )
        if isinstance(entry, str) and len(entry) > _MAX_PRESERVED_LIST_ITEM_CHARS:
            raise ProfileValidationError(
                f"{context}: unknown-profile list item exceeds "
                f"{_MAX_PRESERVED_LIST_ITEM_CHARS} characters"
            )
        bounded.append(entry)
    return bounded


def _preserve_unknown_payload(value: Any, context: str) -> dict[str, Any]:
    """Bound an unknown-profile payload without interpreting it.

    Only flat mappings of short strings, booleans, integers and short lists
    of short strings are preserved. Anything nested, oversized or of another
    type is rejected: preservation never becomes an unbounded blob.
    """
    if not isinstance(value, dict):
        raise ProfileValidationError(f"{context}: unknown-profile payload must be an object")
    if len(value) > _MAX_PRESERVED_KEYS:
        raise ProfileValidationError(
            f"{context}: unknown-profile payload exceeds {_MAX_PRESERVED_KEYS} keys"
        )
    preserved: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key or len(key) > 64:
            raise ProfileValidationError(f"{context}: unknown-profile payload key is not a bounded string")
        if isinstance(item, list):
            preserved[key] = _preserve_list(item, f"{context}.{key}")
        else:
            preserved[key] = _preserve_scalar(item, f"{context}.{key}")
    return preserved


def _bound_json_mapping(
    node: dict[Any, Any], depth: int, where: str, key: str, context: str
) -> None:
    """Bound one JSON object's width and key sizes, then recurse."""
    if len(node) > 16:
        raise ProfileValidationError(
            f"{context}.{key}{where}: more than 16 keys in one object"
        )
    for child_key, child in node.items():
        if not isinstance(child_key, str) or len(child_key) > 64:
            raise ProfileValidationError(
                f"{context}.{key}{where}: keys must be strings of at most 64 characters"
            )
        _bound_json_node(child, depth + 1, f".{child_key}", key, context)


def _bound_json_node(node: Any, depth: int, where: str, key: str, context: str) -> None:
    """Recursively bound one json-profile node (depth, width, key size)."""
    if depth > 3:
        raise ProfileValidationError(
            f"{context}.{key}{where}: json profile values may not nest deeper than 3"
        )
    if isinstance(node, dict):
        _bound_json_mapping(node, depth, where, key, context)
        return
    if isinstance(node, list):
        if len(node) > 16:
            raise ProfileValidationError(
                f"{context}.{key}{where}: more than 16 list items"
            )
        for index, child in enumerate(node):
            _bound_json_node(child, depth + 1, f"[{index}]", key, context)
        return
    if isinstance(node, float) and not math.isfinite(node):
        # NaN/Infinity would later break json.dumps(allow_nan=False) with a
        # bare ValueError (fingerprints) and emit invalid JSON tokens.
        raise ProfileValidationError(
            f"{context}.{key}{where}: non-finite floats are not allowed"
        )
    if not isinstance(node, (str, int, float, bool)) and node is not None:
        raise ProfileValidationError(
            f"{context}.{key}{where}: only JSON scalars, lists and objects are allowed"
        )


def _validate_json_blob(
    key: str, constraint: tuple[Any, ...], value: Any, context: str
) -> Any:
    """Validate one bounded nested mapping for a ``json`` profile field.

    The blob must be a JSON-serializable mapping (or list of mappings)
    with bounded depth (3), bounded key count (16 per level) and a
    serialized size under the constraint's byte budget. ``json`` fields
    exist for structured context that does not fit the flat constraint
    vocabulary (twin process functions, criticality, operating limits);
    they are bounded, never arbitrary blobs.
    """
    max_bytes = constraint[1]

    if not isinstance(value, (dict, list)):
        raise ProfileValidationError(
            f"{context}.{key}: must be a JSON object or list of objects"
        )
    _bound_json_node(value, 0, "", key, context)
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise ProfileValidationError(
            f"{context}.{key}: must be JSON-serializable"
        ) from exc
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ProfileValidationError(
            f"{context}.{key}: serialized size exceeds the {max_bytes}-byte budget"
        )
    return value


def _validate_str_list(key: str, constraint: tuple[Any, ...], value: Any, context: str) -> list[str]:
    max_items, item_len = constraint[1], constraint[2]
    if not isinstance(value, list) or not value or len(value) > max_items:
        raise ProfileValidationError(
            f"{context}.{key}: must be a non-empty list of at most {max_items} items"
        )
    bounded = []
    for entry in value:
        if not isinstance(entry, str) or not entry or len(entry) > item_len:
            raise ProfileValidationError(
                f"{context}.{key}: every item must be a non-empty string "
                f"of at most {item_len} characters"
            )
        bounded.append(entry)
    return bounded


def _validate_constraint(key: str, constraint: tuple[Any, ...], value: Any, context: str) -> Any:
    """Validate one known-profile field against its spec constraint."""
    kind = constraint[0]
    if kind == "str":
        maximum = constraint[1]
        if not isinstance(value, str) or not value or len(value) > maximum:
            raise ProfileValidationError(
                f"{context}.{key}: must be a non-empty string of at most {maximum} characters"
            )
        return value
    if kind == "bool":
        if not isinstance(value, bool):
            raise ProfileValidationError(f"{context}.{key}: must be a boolean")
        return value
    if kind == "str_list":
        return _validate_str_list(key, constraint, value, context)
    if kind == "json":
        return _validate_json_blob(key, constraint, value, context)
    if kind == "enum":
        allowed = constraint[1]
        if not isinstance(value, str) or value not in allowed:
            raise ProfileValidationError(f"{context}.{key}: must be one of {list(allowed)}")
        return value
    raise ProfileValidationError(f"{context}.{key}: unsupported payload spec")  # pragma: no cover - defensive


def _validate_known_payload(
    name: str, version: int, payload: Any, context: str
) -> dict[str, Any]:
    specs = _PROFILE_PAYLOAD_SPECS.get(version, {})
    if name not in specs:
        raise ProfileValidationError(
            f"{context}: profile {name!r} has no payload spec for version {version}"
        )
    spec = specs[name]
    if not isinstance(payload, dict):
        raise ProfileValidationError(f"{context}: profile payload must be an object")
    unknown = sorted(set(payload) - set(spec))
    if unknown:
        raise ProfileValidationError(
            f"{context}: unknown profile payload keys for {name}/{version}: {unknown}"
        )
    normalized: dict[str, Any] = {}
    for key, constraint in spec.items():
        if key in payload:
            normalized[key] = _validate_constraint(key, constraint, payload[key], context)
    return normalized


def validate_profile(
    name: Any, version: Any, payload: Any, context: str
) -> tuple[str, dict[str, Any]]:
    """Validate one profile reference.

    Returns ``(status, payload)`` where status is ``"validated"`` for a known
    name/version with a conforming payload, or ``"unknown_profile"`` when the
    name/version is not known here — in which case the payload is preserved
    only inside the bounded safe-preserve shape and never interpreted.
    Known profiles with invalid payloads raise :class:`ProfileValidationError`
    (fail closed, mirroring the V2 inventory contract).
    """
    if not isinstance(name, str) or not name or len(name) > 64:
        raise ProfileValidationError(f"{context}.name: must be a non-empty string of at most 64 characters")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1 or version > 1_000:
        raise ProfileValidationError(f"{context}.version: must be an integer between 1 and 1000")
    if name not in PROFILE_VERSIONS or PROFILE_VERSIONS[name] != version:
        return "unknown_profile", _preserve_unknown_payload(payload, context)
    return "validated", _validate_known_payload(name, version, payload, context)


def profile_catalog() -> dict[str, Any]:
    """Descriptive catalog of known profiles (for docs and diagnostics)."""
    return {
        name: {
            "payload_version": PROFILE_VERSIONS[name],
            "fields": {
                key: list(constraint) for key, constraint in _KNOWN_PROFILE_PAYLOADS_V1[name].items()
            },
        }
        for name in KNOWN_PROFILES
    }


def is_known_profile(name: str, version: int) -> bool:
    return name in PROFILE_VERSIONS and PROFILE_VERSIONS[name] == version


__all__ = [
    "KNOWN_PROFILES",
    "PROFILE_VERSIONS",
    "ProfileValidationError",
    "is_known_profile",
    "profile_catalog",
    "validate_profile",
]
