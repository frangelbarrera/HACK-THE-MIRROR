"""Communication-path records for the universal asset model.

The V2 asset inventory supports rich communication paths (path id,
direction, protocol, transport, port, description and per-field
provenance). Collapsing them into single ``connected_to`` relationships
silently discarded network evidence and made two legitimate paths between
the same endpoints unrepresentable — the universal model rejected the
second one as a duplicate relationship.

``CommunicationPath`` is the typed, bounded, provenance-carrying record
for one declared path. Multiple distinct paths between the same pair of
assets are allowed: identity is the path id (the same rule as the V2
ingestor), and one synthetic ``connected_to`` relationship per ordered
endpoint pair keeps the relationship graph complete for consumers that do
not look at paths.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from engine.assets.core import (
    FieldProvenance,
    UniversalAssetModelError,
)

#: Fields of a communication path recognized by the universal model. They
#: mirror the V2 inventory path fields one to one (path identity, endpoints,
#: direction, protocol, transport, port, description) plus provenance.
PATH_FIELDS = (
    "path_id", "source_asset_id", "destination_asset_id", "direction",
    "protocol", "transport", "port", "description",
)
PATH_DIRECTIONS = ("source_to_destination", "destination_to_source", "bidirectional")
#: Provenance is accepted for exactly the recognized fields, mirroring the
#: V2 rule that provenance keys must match declared recognized fields.
PATH_PROVENANCE_FIELDS = frozenset(PATH_FIELDS)

MAX_PATHS_PER_DOCUMENT = 50_000
MAX_PATH_PROVENANCE_FIELDS = len(PATH_FIELDS)

_PATH_ID_CHARS = re.compile(r"^[^\s]{1,128}$")


def _path_text(value: Any, maximum: int, context: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise UniversalAssetModelError(
            f"{context}: must be a non-empty string of at most {maximum} characters"
        )
    return value


def _path_port(value: Any, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise UniversalAssetModelError(
            f"{context}: must be an integer from 1 through 65535"
        )
    return value


def _path_provenance(
    value: Any, declared_fields: frozenset[str], context: str
) -> dict[str, FieldProvenance]:
    """Validate per-field provenance with the V2 exact-match rule.

    Provenance must be supplied for every recognized declared field and must
    contain no orphaned key, mirroring the source ingestor's contract.
    """
    if not isinstance(value, dict):
        raise UniversalAssetModelError(f"{context}: must be an object")
    supplied = set(value)
    missing = sorted(declared_fields - supplied)
    orphaned = sorted(supplied - declared_fields)
    if missing or orphaned:
        raise UniversalAssetModelError(
            f"{context}: keys must exactly match declared recognized path fields; "
            f"missing={missing}, orphaned={orphaned}"
        )
    return {
        field: FieldProvenance.from_dict(value[field], f"{context}.{field}")
        for field in sorted(supplied)
    }


@dataclass(frozen=True)
class CommunicationPath:
    """One declared communication path between two assets.

    Paths are directional declarations: ``direction`` is preserved verbatim
    and paths are never silently converted into undirected relationships.
    Field-level provenance is preserved for every recognized declared field
    (same assertion semantics as asset identity fields: declared, not
    authenticated).
    """

    path_id: str
    source_asset_id: str
    destination_asset_id: str
    direction: str
    protocol: str | None = None
    transport: str | None = None
    port: int | None = None
    description: str | None = None
    field_provenance: Mapping[str, FieldProvenance] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for field_name in ("path_id", "source_asset_id", "destination_asset_id"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or _PATH_ID_CHARS.fullmatch(value) is None:
                raise UniversalAssetModelError(
                    f"communication_path.{field_name}: must be a non-empty string "
                    "of at most 128 characters with no whitespace"
                )
        if self.source_asset_id == self.destination_asset_id:
            # Same rule as the shared V2 contract: a self-referencing
            # communication path is not meaningful network evidence.
            raise UniversalAssetModelError(
                "communication_path: source_asset_id and destination_asset_id "
                "must differ"
            )
        if self.direction not in PATH_DIRECTIONS:
            raise UniversalAssetModelError(
                f"communication_path.direction: must be one of {list(PATH_DIRECTIONS)}"
            )
        if self.protocol is not None:
            _path_text(self.protocol, 128, "communication_path.protocol")
        if self.transport is not None:
            _path_text(self.transport, 64, "communication_path.transport")
        if self.port is not None:
            _path_port(self.port, "communication_path.port")
        if self.description is not None:
            if (
                not isinstance(self.description, str)
                or not self.description.strip()
                or len(self.description) > 1024
            ):
                raise UniversalAssetModelError(
                    "communication_path.description: must be a non-empty string "
                    "of at most 1024 characters"
                )
        self._validate_path_provenance()
        # Defensive copy: a validated path cannot be mutated through the
        # caller's mapping afterwards.
        object.__setattr__(self, "field_provenance", dict(self.field_provenance))

    def _validate_path_provenance(self) -> None:
        if not isinstance(self.field_provenance, Mapping):
            raise UniversalAssetModelError(
                "communication_path.field_provenance: must be an object"
            )
        for provenance in self.field_provenance.values():
            if not isinstance(provenance, FieldProvenance):
                # Duck-typed fakes with a to_dict() must not launder
                # arbitrary provenance assertions (reviewer finding).
                raise UniversalAssetModelError(
                    "communication_path.field_provenance: values must be "
                    "FieldProvenance instances"
                )
        declared = frozenset(
            name for name in PATH_FIELDS if getattr(self, name) is not None
        )
        supplied = set(self.field_provenance)
        missing = sorted(declared - supplied)
        orphaned = sorted(supplied - declared)
        if missing or orphaned:
            raise UniversalAssetModelError(
                "communication_path.field_provenance: keys must exactly match "
                f"declared recognized path fields; missing={missing}, orphaned={orphaned}"
            )

    @classmethod
    def from_dict(cls, value: Any, context: str) -> CommunicationPath:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: communication path must be an object")
        allowed = set(PATH_FIELDS) | {"field_provenance"}
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise UniversalAssetModelError(f"{context}: unknown communication path keys {unknown}")
        required = {"path_id", "source_asset_id", "destination_asset_id", "direction"}
        missing = sorted(required - set(value))
        if missing:
            raise UniversalAssetModelError(f"{context}: missing required fields {missing}")
        declared = frozenset(name for name in PATH_FIELDS if name in value)
        provenance = _path_provenance(
            value.get("field_provenance", {}), declared, f"{context}.field_provenance"
        )
        return cls(
            path_id=value["path_id"],
            source_asset_id=value["source_asset_id"],
            destination_asset_id=value["destination_asset_id"],
            direction=value["direction"],
            protocol=value.get("protocol"),
            transport=value.get("transport"),
            port=value.get("port"),
            description=value.get("description"),
            field_provenance=provenance,
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "path_id": self.path_id,
            "source_asset_id": self.source_asset_id,
            "destination_asset_id": self.destination_asset_id,
            "direction": self.direction,
        }
        if self.protocol is not None:
            result["protocol"] = self.protocol
        if self.transport is not None:
            result["transport"] = self.transport
        if self.port is not None:
            result["port"] = self.port
        if self.description is not None:
            result["description"] = self.description
        if self.field_provenance:
            result["field_provenance"] = {
                field: provenance.to_dict()
                for field, provenance in sorted(self.field_provenance.items())
            }
        return result

    def provenance_for(self, field: str) -> FieldProvenance | None:
        """The declared provenance of one field, or None when absent."""
        return self.field_provenance.get(field)


__all__ = [
    "CommunicationPath",
    "MAX_PATHS_PER_DOCUMENT",
    "PATH_DIRECTIONS",
    "PATH_FIELDS",
    "PATH_PROVENANCE_FIELDS",
]
