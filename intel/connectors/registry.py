"""Connector registry: build connectors only from validated contracts.

The registry is the single place where source ids become connector instances.
It loads and validates ``knowledge/intelligence/sources.yaml`` through
``knowledge.source_contract``, derives one shared allowlisted transport (one
circuit breaker and rate pacer per host) and one bounded cache, and refuses —
with typed errors — to instantiate anything that is not an operational
contract with a registered factory. Adding a source means adding a registry
entry plus a factory; the interface, transport and cache never change.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping

from intel.connectors.cache import BoundedTTLCache, CachePolicy
from intel.connectors.contract import IntelligenceConnector
from intel.connectors.transport import HostPolicy, SafeTransport
from knowledge.source_contract import SourceRegistry, load_source_registry

DEFAULT_REGISTRY_PATH = (
    Path(__file__).resolve().parents[2] / "knowledge" / "intelligence" / "sources.yaml"
)

SOURCE_NOT_REGISTERED = "SOURCE_NOT_REGISTERED"
SOURCE_WITHOUT_CONTRACT = "SOURCE_WITHOUT_CONTRACT"
SOURCE_NOT_OPERATIONAL = "SOURCE_NOT_OPERATIONAL"
NO_CONNECTOR_IMPLEMENTATION = "NO_CONNECTOR_IMPLEMENTATION"
INVALID_REGISTRY = "INVALID_REGISTRY"

ConnectorFactory = Callable[..., IntelligenceConnector]


class ConnectorRegistryError(Exception):
    """Typed failure to obtain a connector; ``code`` is stable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def host_policy_from_contract(entry: Mapping[str, Any]) -> HostPolicy:
    """Derive the network policy for one source from its v2 contract."""
    contract = entry["contract"]
    access = contract["access"]
    security = contract["security"]
    paths = tuple(
        str(operation["path"]) for operation in access["operations"]
    )
    return HostPolicy(
        host=str(access["host"]),
        allowed_paths=paths or ("/",),
        allowed_content_types=tuple(security["allowed_content_types"]),
        response_max_bytes=int(security["response_max_bytes"]),
        timeout_seconds=float(security["timeout_seconds"]),
        max_retries=int(security["max_retries"]),
        min_request_interval_seconds=float(
            security["client_min_request_interval_seconds"]),
        circuit_failure_threshold=int(
            security["circuit_breaker"]["failure_threshold"]),
        circuit_cooldown_seconds=float(
            security["circuit_breaker"]["cooldown_seconds"]),
        max_concurrent_requests=int(security["max_concurrent_requests"]),
    )


def cache_policy_from_contract(entry: Mapping[str, Any]) -> CachePolicy:
    """Derive the cache policy for one source from its v2 contract."""
    freshness = entry["contract"]["freshness"]
    security = entry["contract"]["security"]
    return CachePolicy(
        ttl_seconds=int(freshness["cache_ttl_seconds"]),
        stale_after_seconds=int(freshness["stale_after_seconds"]),
        max_entry_bytes=int(security["response_max_bytes"]),
    )


class ConnectorRegistry:
    """Validated source contracts plus the shared, bounded execution core."""

    def __init__(
        self, source_registry: SourceRegistry, *,
        factories: Mapping[str, ConnectorFactory] | None = None,
        transport: SafeTransport | None = None,
        cache: BoundedTTLCache | None = None,
    ) -> None:
        if not source_registry.is_valid:
            details = "; ".join(str(finding) for finding in source_registry.findings[:5])
            raise ConnectorRegistryError(
                INVALID_REGISTRY,
                f"source registry has {len(source_registry.findings)} validation "
                f"findings; connectors cannot be built from it: {details}")
        self._sources = source_registry
        self._factories: dict[str, ConnectorFactory] = dict(factories or {})
        policies: dict[str, HostPolicy] = {}
        for entry in self._operational_entries().values():
            policy = host_policy_from_contract(entry)
            policies[policy.host] = policy
        # Explicit None checks: an empty cache object is falsy (__len__ == 0)
        # and must never be replaced by a fresh one via `or`.
        self._transport = transport if transport is not None else SafeTransport(policies)
        self._cache = cache if cache is not None else BoundedTTLCache()
        self._connectors: dict[str, IntelligenceConnector] = {}

    # ------------------------------------------------------------- queries
    @property
    def source_registry(self) -> SourceRegistry:
        return self._sources

    def operational_source_ids(self) -> list[str]:
        return sorted(self._sources.operational_source_ids)

    def _operational_entries(self) -> dict[str, dict[str, Any]]:
        by_id = {entry.get("id"): entry for entry in self._sources.sources
                 if isinstance(entry, dict)}
        return {source_id: by_id[source_id]
                for source_id in self._sources.operational_source_ids
                if source_id in by_id}

    def get(self, source_id: str) -> IntelligenceConnector:
        """Return the connector for a source id, fail-closed on every gap."""
        if source_id in self._connectors:
            return self._connectors[source_id]
        by_id = {entry.get("id"): entry for entry in self._sources.sources
                 if isinstance(entry, dict)}
        entry = by_id.get(source_id)
        if entry is None:
            raise ConnectorRegistryError(
                SOURCE_NOT_REGISTERED,
                f"source id {source_id!r} is not in the source registry")
        contract = entry.get("contract")
        if not isinstance(contract, dict):
            raise ConnectorRegistryError(
                SOURCE_WITHOUT_CONTRACT,
                f"source {source_id!r} has no v2 contract; a documented reference "
                "is never an integrated source")
        if contract.get("status") != "operational":
            raise ConnectorRegistryError(
                SOURCE_NOT_OPERATIONAL,
                f"source {source_id!r} is not operational "
                f"(status: {contract.get('status')!r})")
        factory = self._factories.get(source_id)
        if factory is None:
            raise ConnectorRegistryError(
                NO_CONNECTOR_IMPLEMENTATION,
                f"source {source_id!r} has an operational contract but no "
                "connector implementation is registered")
        connector = factory(entry, transport=self._transport, cache=self._cache)
        self._connectors[source_id] = connector
        return connector

    def describe(self) -> list[dict[str, Any]]:
        """One description row per operational source, for introspection."""
        rows = []
        for source_id, entry in sorted(self._operational_entries().items()):
            contract = entry["contract"]
            implemented = source_id in self._factories
            rows.append({
                "source_id": source_id,
                "organization": entry.get("organization", ""),
                "status": contract["status"],
                "connector_implemented": implemented,
                "host": contract["access"]["host"],
                "operations": [operation["id"]
                               for operation in contract["access"]["operations"]],
                "license": contract["usage"]["license"],
                "limitations": list(contract["usage"].get("limitations", [])),
            })
        return rows


def load_connector_registry(
    path: str | Path | None = None, *,
    factories: Mapping[str, ConnectorFactory] | None = None,
    transport: SafeTransport | None = None,
    cache: BoundedTTLCache | None = None,
) -> ConnectorRegistry:
    """Load the default registry and build the connector core from it."""
    source_registry = load_source_registry(path or DEFAULT_REGISTRY_PATH)
    return ConnectorRegistry(
        source_registry, factories=factories, transport=transport, cache=cache)
