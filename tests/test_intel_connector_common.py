"""Interface, bounded cache and connector registry tests (offline, #366).

A fixture connector proves the interface is implementable without touching
the core; the cache tests pin TTL/staleness, LRU eviction, oversize refusal
and invalidation; the registry tests pin the fail-closed rules — a source
without a validated operational contract never yields a connector, and the
transport policy is derived from the registry, not hand-written.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from intel.connectors.cache import BoundedTTLCache, CacheEntry, CachePolicy, freshness_for
from intel.connectors.contract import (
    UNSUPPORTED_OPERATION,
    ConnectorResponse,
    FreshnessState,
    IntelligenceConnector,
    Provenance,
    SourceQuery,
    error_payload,
)
from intel.connectors.registry import (
    NO_CONNECTOR_IMPLEMENTATION,
    SOURCE_NOT_OPERATIONAL,
    SOURCE_NOT_REGISTERED,
    SOURCE_WITHOUT_CONTRACT,
    ConnectorRegistry,
    ConnectorRegistryError,
    cache_policy_from_contract,
    host_policy_from_contract,
)
from knowledge.source_contract import ContractFinding, SourceRegistry, load_source_registry

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "knowledge" / "intelligence" / "sources.yaml"


class FixedConnector(IntelligenceConnector):
    """Minimal implementation proving new sources need no core changes."""

    source_id = "FIXED-SOURCE"

    def describe(self) -> dict[str, Any]:
        return {"source_id": self.source_id, "operations": ["lookup"]}

    def operations(self) -> tuple[str, ...]:
        return ("lookup",)

    def execute(self, query: SourceQuery) -> ConnectorResponse:
        if query.operation not in self.operations():
            return self._unsupported_operation(query)
        return ConnectorResponse(
            source_id=self.source_id,
            operation=query.operation,
            records=[{"echo": dict(query.params)}],
            provenance=Provenance(
                source_id=self.source_id, organization="Fixture Org",
                url="https://fixed.example.test/lookup",
                operation=query.operation, retrieved_at="2026-11-24T00:00:00+00:00"),
            freshness=FreshnessState.FRESH,
            coverage="fixture connector; offline only")


def test_error_payload_closes_the_code_set() -> None:
    payload = error_payload("NOT_FOUND", "source answered; record absent")
    assert payload == {"error": "NOT_FOUND", "message": "source answered; record absent"}
    with pytest.raises(ValueError):
        error_payload("MADE_UP_CODE", "must fail closed")


def test_fixed_connector_contract_roundtrip() -> None:
    connector = FixedConnector()
    query = SourceQuery(source_id="FIXED-SOURCE", operation="lookup",
                        params={"cve": "CVE-2026-1234"})
    response = connector.execute(query)
    assert response.ok
    assert response.freshness is FreshnessState.FRESH
    assert response.records == [{"echo": {"cve": "CVE-2026-1234"}}]
    payload = response.as_dict()
    assert payload["provenance"]["url"] == "https://fixed.example.test/lookup"
    assert payload["freshness"] == "fresh"

    other = connector.execute(SourceQuery(source_id="FIXED-SOURCE", operation="purge"))
    assert other.error is not None
    assert other.error["error"] == UNSUPPORTED_OPERATION
    assert other.freshness is FreshnessState.UNAVAILABLE
    error_payload = other.as_dict()
    assert error_payload["error"] == UNSUPPORTED_OPERATION
    assert "purge" in error_payload["message"]
    assert "records" not in error_payload
    assert "provenance" not in error_payload
    assert "coverage" not in error_payload
    assert other.ok is False


def _entry(retrieved_at: float) -> CacheEntry:
    return CacheEntry(body=b'{"a": 1}', content_type="application/json",
                      retrieved_at="2026-11-24T00:00:00+00:00",
                      retrieved_monotonic=retrieved_at, response_version="v1")


def test_cache_freshness_states() -> None:
    policy = CachePolicy(ttl_seconds=100, stale_after_seconds=200)
    assert freshness_for(_entry(1000.0), policy, now=1050.0) is FreshnessState.FRESH
    assert freshness_for(_entry(1000.0), policy, now=1150.0) is FreshnessState.STALE
    # Past stale_after_seconds the entry is expired (None): it is not a
    # servable state at all and must never be relabeled stale.
    assert freshness_for(_entry(1000.0), policy, now=1300.0) is None


def test_bounded_cache_lru_eviction_and_oversize_refusal() -> None:
    cache = BoundedTTLCache(max_entries=2, clock=lambda: 1.0)
    policy = CachePolicy(ttl_seconds=60, stale_after_seconds=120, max_entry_bytes=10)
    assert cache.put("one", _entry(1.0), policy)
    assert cache.put("two", _entry(1.0), policy)
    assert cache.get("one") is not None  # marks "one" recently used
    cache.put("three", _entry(1.0), policy)  # evicts "two" (least recent)
    assert cache.get("two") is None
    assert cache.get("one") is not None
    assert cache.get("three") is not None
    assert len(cache) == 2  # bounded: eviction kept exactly max_entries

    oversized = CacheEntry(body=b"x" * 11, content_type="application/json",
                           retrieved_at="t", retrieved_monotonic=1.0)
    assert not cache.put("big", oversized, policy)
    assert cache.get("big") is None


def test_cache_invalidation_and_snapshot() -> None:
    cache = BoundedTTLCache(max_entries=4, clock=lambda: 1.0)
    policy = CachePolicy(ttl_seconds=60, stale_after_seconds=120)
    cache.put("key", _entry(1.0), policy)
    snapshot = cache.snapshot()
    assert snapshot["key"]["response_version"] == "v1"
    assert snapshot["key"]["bytes"] == 8
    assert cache.invalidate("key") is True
    assert cache.invalidate("key") is False
    cache.put("key", _entry(1.0), policy)
    cache.clear()
    assert cache.get("key") is None


def _registry() -> SourceRegistry:
    return load_source_registry(REGISTRY_PATH)


def test_registry_derives_transport_policy_from_the_contract() -> None:
    entry = next(s for s in _registry().sources if s["id"] == "NVD")
    policy = host_policy_from_contract(entry)
    assert policy.host == "services.nvd.nist.gov"
    assert policy.allowed_paths == ("/rest/json/cves/2.0",)
    assert policy.allowed_content_types == ("application/json",)
    assert policy.response_max_bytes == 5242880
    assert policy.timeout_seconds == 15.0
    assert policy.max_retries == 2
    assert policy.min_request_interval_seconds == 6.0
    assert policy.circuit_failure_threshold == 5
    assert policy.circuit_cooldown_seconds == 300.0
    assert policy.max_concurrent_requests == 2
    assert policy.allowed_methods == frozenset({"GET", "HEAD"})

    cache_policy = cache_policy_from_contract(entry)
    assert cache_policy.ttl_seconds == 86400
    assert cache_policy.stale_after_seconds == 172800
    assert cache_policy.max_entry_bytes == 5242880


def test_registry_refuses_sources_without_operational_contracts() -> None:
    registry = ConnectorRegistry(_registry())
    with pytest.raises(ConnectorRegistryError) as excinfo:
        registry.get("NVD")
    assert excinfo.value.code == NO_CONNECTOR_IMPLEMENTATION

    with pytest.raises(ConnectorRegistryError) as excinfo:
        registry.get("SIEMENS-PRODUCTCERT")
    assert excinfo.value.code == SOURCE_WITHOUT_CONTRACT

    with pytest.raises(ConnectorRegistryError) as excinfo:
        registry.get("DOES-NOT-EXIST")
    assert excinfo.value.code == SOURCE_NOT_REGISTERED


def test_registry_builds_and_memoizes_connectors_from_factories() -> None:
    built: list[str] = []

    def factory(entry: dict[str, Any], **kwargs: Any) -> FixedConnector:
        built.append(str(entry["id"]))
        connector = FixedConnector()
        connector.source_id = str(entry["id"])
        return connector

    registry = ConnectorRegistry(_registry(), factories={"NVD": factory})
    assert registry.operational_source_ids() == ["CISA-KEV", "FIRST-EPSS", "NVD"]
    connector = registry.get("NVD")
    assert isinstance(connector, FixedConnector)
    assert registry.get("NVD") is connector  # memoized
    assert built == ["NVD"]


def test_registry_describes_operational_sources_honestly() -> None:
    registry = ConnectorRegistry(_registry())
    rows = {row["source_id"]: row for row in registry.describe()}
    assert set(rows) == {"NVD", "CISA-KEV", "FIRST-EPSS"}
    for row in rows.values():
        assert row["status"] == "operational"
        assert row["connector_implemented"] is False
        assert row["operations"]
        assert row["limitations"]


def test_registry_rejects_invalid_source_registries() -> None:
    invalid = SourceRegistry(
        path="broken", schema_version=2, reviewed_at="2026-11-24",
        sources=[{"id": "X", "organization": "", "type": "", "url": "http://x"}],
        findings=[ContractFinding("SOURCE_URL", "X.url", "must be https")])
    with pytest.raises(ConnectorRegistryError) as excinfo:
        ConnectorRegistry(invalid)
    assert excinfo.value.code == "INVALID_REGISTRY"


def test_load_connector_registry_uses_the_default_registry_path() -> None:
    from intel.connectors.registry import load_connector_registry

    registry = load_connector_registry()
    assert isinstance(registry.source_registry, SourceRegistry)
    assert registry.source_registry.path.endswith("sources.yaml")
    assert registry.operational_source_ids() == ["CISA-KEV", "FIRST-EPSS", "NVD"]


def test_source_not_operational_is_typed() -> None:
    source_registry = _registry()
    entry = next(s for s in source_registry.sources if s["id"] == "NVD")
    entry["contract"] = dict(entry["contract"], status="documented_reference")

    def factory(entry: dict[str, Any], **kwargs: Any) -> FixedConnector:
        return FixedConnector()

    registry = ConnectorRegistry(source_registry, factories={"NVD": factory})
    with pytest.raises(ConnectorRegistryError) as excinfo:
        registry.get("NVD")
    assert excinfo.value.code == SOURCE_NOT_OPERATIONAL
