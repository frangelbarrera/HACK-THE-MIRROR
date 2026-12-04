"""YAML loader for digital twin definitions.

Uses the strict loader from :mod:`twin.strict_yaml` (SafeLoader subclass that
rejects duplicate mapping keys). All validation lives in ``twin.models`` so
the safety rules (mandatory simulation flag, attribute vocabulary, endpoint
integrity) are enforced no matter which adapter produced the mapping.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from twin.models import DigitalTwin, TwinValidationError
from twin.strict_yaml import load_yaml_text


def load_twin_from_dict(data: Any, source: str = "<mapping>") -> DigitalTwin:
    # #133: file-loaded twins must describe a network that can exist — the
    # loader enforces endpoint-service agreement on every connection.
    try:
        return DigitalTwin.from_dict(data, enforce_endpoint_services=True)
    except TwinValidationError as exc:
        raise TwinValidationError(f"{source}: {exc}") from exc
    except (TypeError, AttributeError) as exc:
        raise TwinValidationError(f"{source}: malformed twin definition ({exc})") from exc


def load_twin(path: str | Path) -> DigitalTwin:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"twin file not found: {path}")
    try:
        data = load_yaml_text(path.read_text(encoding="utf-8"), source=str(path))
    except (yaml.YAMLError, ValueError) as exc:
        raise TwinValidationError(f"{path}: invalid YAML ({exc})") from exc
    return load_twin_from_dict(data, source=str(path))
