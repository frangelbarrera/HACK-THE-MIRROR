"""Shared behavior for contract-driven connectors.

Every connector is constructed from its registry entry (never hand-written
URLs or limits), executes one declared operation at a time, uses the shared
fail-closed transport and bounded cache, and returns typed errors in the
response envelope instead of raising. Subclasses implement parameter
validation and response normalization; this base maps transport failures,
builds provenance from the contract's usage section, parses response bodies
defensively (malformed bodies are never cached and never become data) and
replays cached raw bodies through the same normalization path as live
answers. Expired cache entries (past ``stale_after_seconds``) are never
served: they are invalidated and the connector re-queries, so a cached hit
is always ``fresh`` or ``stale`` inside the contract's window.
"""
from __future__ import annotations

import json
import time
from typing import Any, Mapping

from intel.connectors.cache import (
    BoundedTTLCache,
    CacheEntry,
    CachePolicy,
    freshness_for,
)
from intel.connectors.contract import (
    MALFORMED_RESPONSE,
    NOT_FOUND,
    PARAMETER_VALIDATION,
    ConnectorResponse,
    FreshnessState,
    IntelligenceConnector,
    Provenance,
    SourceQuery,
    error_payload,
)
from intel.connectors.registry import cache_policy_from_contract
from intel.connectors.transport import SafeTransport, TransportError


class ContractConnector(IntelligenceConnector):
    """Base class for connectors built from a validated source contract."""

    def __init__(
        self, entry: Mapping[str, Any], *,
        transport: SafeTransport, cache: BoundedTTLCache,
    ) -> None:
        self._entry = dict(entry)
        self._contract: dict[str, Any] = dict(entry["contract"])
        self._access: dict[str, Any] = dict(self._contract["access"])
        self._usage: dict[str, Any] = dict(self._contract["usage"])
        self._freshness: dict[str, Any] = dict(self._contract["freshness"])
        self._operations: dict[str, dict[str, Any]] = {
            str(operation["id"]): dict(operation)
            for operation in self._access["operations"]
        }
        self.source_id = str(entry["id"])
        self._organization = str(entry.get("organization", ""))
        self._base_url = str(self._access["base_url"])
        self._transport = transport
        self._cache = cache
        self._cache_policy: CachePolicy = cache_policy_from_contract(entry)

    # ------------------------------------------------------------- surface
    def operations(self) -> tuple[str, ...]:
        return tuple(self._operations)

    def describe(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "organization": self._organization,
            "host": self._access["host"],
            "operations": list(self._operations),
            "read_only": True,
            "authority_classification": self._usage.get("authority_classification", ""),
            "license": self._usage.get("license", ""),
            "limitations": list(self._usage.get("limitations", [])),
            "cache_ttl_seconds": self._cache_policy.ttl_seconds,
            "provider_rate_limits_documented": bool(
                self._contract["security"]["rate_limit"].get("provider_documented")),
        }

    def execute(self, query: SourceQuery) -> ConnectorResponse:
        if query.operation not in self._operations:
            return self._unsupported_operation(query)
        try:
            params = self._validate_params(query)
        except ValueError as exc:
            return self._error_response(query, PARAMETER_VALIDATION, str(exc))
        return self._run(query, params)

    # ------------------------------------------------------------ contract
    def _validate_params(self, query: SourceQuery) -> dict[str, Any]:
        """Validate operation parameters; raise ValueError with a reason."""
        raise NotImplementedError

    def _run(self, query: SourceQuery, params: dict[str, Any]) -> ConnectorResponse:
        raise NotImplementedError

    # ------------------------------------------------------------- helpers
    def _cache_key(self, operation: str, params: Mapping[str, Any]) -> str:
        encoded = json.dumps(params, sort_keys=True, separators=(",", ":"))
        return f"{self.source_id}|{operation}|{encoded}"

    def _cached_body(self, key: str) -> CacheEntry | None:
        return self._cache.get(key)

    def _servable_cached_entry(
        self, key: str, allow_stale: bool,
    ) -> tuple[CacheEntry, FreshnessState, str] | None:
        """Return ``(entry, state, cache_state)`` when the cache may be served.

        Only ``fresh`` and ``stale`` entries inside the contract window are
        servable, and ``stale`` additionally requires the query's
        ``allow_stale`` consent. An entry past ``stale_after_seconds`` is
        expired: it is invalidated and reported as a miss so the connector
        re-queries instead of serving dead evidence as stale.
        """
        entry = self._cache.get(key)
        if entry is None:
            return None
        state = freshness_for(entry, self._cache_policy, now=self._cache_clock())
        if state is None:
            self._cache.invalidate(key)
            return None
        if state is FreshnessState.STALE and not allow_stale:
            return None
        cache_state = "hit_fresh" if state is FreshnessState.FRESH else "hit_stale"
        return entry, state, cache_state

    def _store_body(
        self, key: str, body: bytes, content_type: str, retrieved_at: str,
        response_version: str | None,
    ) -> bool:
        entry = CacheEntry(
            body=body, content_type=content_type, retrieved_at=retrieved_at,
            retrieved_monotonic=time.monotonic(),
            response_version=response_version)
        return self._cache.put(key, entry, self._cache_policy)

    def _cache_clock(self) -> float:
        return time.monotonic()

    def _fetch(
        self, query: SourceQuery, url: str, headers: Mapping[str, str] | None = None,
    ) -> tuple[Any, dict[str, str] | None]:
        """Run one transport request; map failures to typed error payloads.

        The response slot is None exactly when the error payload is set.
        """
        try:
            response = self._transport.request("GET", url, headers=headers)
        except TransportError as exc:
            return None, error_payload(exc.code, str(exc))
        return response, None

    def _error_response(
        self, query: SourceQuery, code: str, message: str,
        freshness: FreshnessState = FreshnessState.UNAVAILABLE,
    ) -> ConnectorResponse:
        return ConnectorResponse(
            source_id=self.source_id, operation=query.operation,
            freshness=freshness, error=error_payload(code, message),
            coverage=self._limitations_coverage())

    def _limitations_coverage(self) -> str:
        return " ".join(self._usage.get("limitations", []))

    def _json_payload(
        self, query: SourceQuery, body: bytes,
    ) -> tuple[dict[str, Any], dict[str, str] | None]:
        """Parse a JSON object body; the payload is empty exactly on error."""
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return {}, error_payload(
                MALFORMED_RESPONSE,
                f"{self.source_id} returned a body that is not valid JSON; "
                "nothing was cached and no data was invented")
        if not isinstance(payload, dict):
            return {}, error_payload(
                MALFORMED_RESPONSE,
                f"{self.source_id} returned a non-object JSON body")
        return payload, None

    def _provenance(
        self, query: SourceQuery, url: str, retrieved_at: str,
        response_version: str | None, published: str | None = None,
        modified: str | None = None,
    ) -> Provenance:
        return Provenance(
            source_id=self.source_id, organization=self._organization,
            url=url, operation=query.operation, retrieved_at=retrieved_at,
            published=published, modified=modified,
            response_version=response_version,
            authority_class=str(self._usage.get("authority_classification", "")),
            license=str(self._usage.get("license", "")),
            limitations=tuple(self._usage.get("limitations", [])))

    def _not_found_response(
        self, query: SourceQuery, message: str,
    ) -> ConnectorResponse:
        """not_found means the source answered; it never means 'not vulnerable'."""
        return ConnectorResponse(
            source_id=self.source_id, operation=query.operation,
            freshness=FreshnessState.NOT_FOUND,
            error=error_payload(NOT_FOUND, message),
            coverage=self._limitations_coverage())
