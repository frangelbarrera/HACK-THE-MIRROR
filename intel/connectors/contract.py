"""Common read-only connector contract for online-first intelligence.

Every intelligence source is consulted through the same interface: identify the
source and operation, validate parameters against the registry contract, run
one bounded read-only query, and return normalized records with provenance,
freshness state and typed errors. Connectors never raise provider failures at
callers: errors travel in ``ConnectorResponse.error`` with a closed code set,
matching the error-dict convention the existing runtime already uses.

Freshness states are deliberately distinct from result semantics:
``not_found`` means the source answered and the record is absent (never
"not vulnerable"), ``unavailable`` means the source could not be consulted
(never "no information exists"), and ``conflicting`` is preserved for
consumers instead of being silently resolved.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping


class FreshnessState(str, Enum):
    """Observable freshness of the returned evidence."""

    FRESH = "fresh"
    STALE = "stale"
    UNAVAILABLE = "unavailable"
    NOT_FOUND = "not_found"
    UNKNOWN = "unknown"
    CONFLICTING = "conflicting"


# Closed error-code set shared by every connector. Codes are stable contract:
# callers match on them, messages are human hints.
INVALID_QUERY = "INVALID_QUERY"
PARAMETER_VALIDATION = "PARAMETER_VALIDATION"
UNSUPPORTED_OPERATION = "UNSUPPORTED_OPERATION"
NOT_FOUND = "NOT_FOUND"
RATE_LIMITED = "RATE_LIMITED"
PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
PROVIDER_HTTP_ERROR = "PROVIDER_HTTP_ERROR"
TIMEOUT = "TIMEOUT"
RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
UNSUPPORTED_CONTENT_TYPE = "UNSUPPORTED_CONTENT_TYPE"
MALFORMED_RESPONSE = "MALFORMED_RESPONSE"
DESTINATION_CHANGED = "DESTINATION_CHANGED"
HOST_NOT_ALLOWED = "HOST_NOT_ALLOWED"
PRIVATE_ADDRESS_BLOCKED = "PRIVATE_ADDRESS_BLOCKED"
CIRCUIT_OPEN = "CIRCUIT_OPEN"
LOCAL_RATE_LIMITED = "LOCAL_RATE_LIMITED"
QUERY_BUDGET_EXCEEDED = "QUERY_BUDGET_EXCEEDED"

_ERROR_CODES = frozenset({
    INVALID_QUERY, PARAMETER_VALIDATION, UNSUPPORTED_OPERATION, NOT_FOUND,
    RATE_LIMITED, PROVIDER_UNAVAILABLE, PROVIDER_HTTP_ERROR, TIMEOUT,
    RESPONSE_TOO_LARGE, UNSUPPORTED_CONTENT_TYPE, MALFORMED_RESPONSE,
    DESTINATION_CHANGED, HOST_NOT_ALLOWED, PRIVATE_ADDRESS_BLOCKED,
    CIRCUIT_OPEN, LOCAL_RATE_LIMITED, QUERY_BUDGET_EXCEEDED,
})


def error_payload(code: str, message: str) -> dict[str, str]:
    """Build a typed error payload; unknown codes are a bug and fail closed."""
    if code not in _ERROR_CODES:
        raise ValueError(f"unknown connector error code: {code!r}")
    return {"error": code, "message": message}


@dataclass(frozen=True)
class SourceQuery:
    """One validated, bounded read against a specific source operation."""

    source_id: str
    operation: str
    params: Mapping[str, Any] = field(default_factory=dict)
    timeout_seconds: float | None = None
    max_records: int | None = None
    allow_stale: bool = True


@dataclass(frozen=True)
class Provenance:
    """Where each returned record came from, and under which conditions."""

    source_id: str
    organization: str
    url: str
    operation: str
    retrieved_at: str
    published: str | None = None
    modified: str | None = None
    response_version: str | None = None
    authority_class: str = ""
    license: str = ""
    limitations: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "organization": self.organization,
            "url": self.url,
            "operation": self.operation,
            "retrieved_at": self.retrieved_at,
            "published": self.published,
            "modified": self.modified,
            "response_version": self.response_version,
            "authority_class": self.authority_class,
            "license": self.license,
            "limitations": list(self.limitations),
        }


@dataclass
class ConnectorResponse:
    """Normalized result envelope returned by every connector."""

    source_id: str
    operation: str
    records: list[dict[str, Any]] = field(default_factory=list)
    provenance: Provenance | None = None
    freshness: FreshnessState = FreshnessState.UNKNOWN
    cache_state: str = "miss"
    coverage: str = ""
    error: dict[str, str] | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "source_id": self.source_id,
            "operation": self.operation,
            "freshness": self.freshness.value,
            "cache_state": self.cache_state,
        }
        if self.records:
            payload["records"] = self.records
        if self.provenance is not None:
            payload["provenance"] = self.provenance.as_dict()
        if self.coverage:
            payload["coverage"] = self.coverage
        if self.error is not None:
            payload["error"] = self.error["error"]
            payload["message"] = self.error["message"]
        return payload


class IntelligenceConnector(ABC):
    """Base class every source connector implements.

    A connector is constructed from a validated operational source contract
    and exposes only the operations that contract declares. Adding a new
    source never requires changing this interface or the transport: register
    a factory for its source id.
    """

    source_id: str

    @abstractmethod
    def describe(self) -> dict[str, Any]:
        """Return the connector's declared capabilities and limits."""

    @abstractmethod
    def execute(self, query: SourceQuery) -> ConnectorResponse:
        """Run one bounded read-only query and normalize the result."""

    @abstractmethod
    def operations(self) -> tuple[str, ...]:
        """Return the operation ids this connector implements."""

    def _unsupported_operation(self, query: SourceQuery) -> ConnectorResponse:
        return ConnectorResponse(
            source_id=self.source_id,
            operation=query.operation,
            freshness=FreshnessState.UNAVAILABLE,
            error=error_payload(
                UNSUPPORTED_OPERATION,
                f"{self.source_id} does not implement operation {query.operation!r}; "
                f"available: {', '.join(self.operations())}"),
        )
