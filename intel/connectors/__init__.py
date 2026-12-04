"""Common read-only intelligence connector interface.

Public surface: the query/response contract, the fail-closed HTTPS transport,
the bounded TTL cache, and the connector registry that only instantiates
sources with validated operational contracts. The built-in factories cover
the three initial sources (NVD, CISA KEV, FIRST EPSS).
"""
from __future__ import annotations

from pathlib import Path

from intel.connectors.cache import (
    BoundedTTLCache,
    CacheEntry,
    CachePolicy,
    freshness_for,
)
from intel.connectors.contract import (
    CIRCUIT_OPEN,
    DESTINATION_CHANGED,
    HOST_NOT_ALLOWED,
    INVALID_QUERY,
    LOCAL_RATE_LIMITED,
    MALFORMED_RESPONSE,
    NOT_FOUND,
    PARAMETER_VALIDATION,
    PRIVATE_ADDRESS_BLOCKED,
    PROVIDER_HTTP_ERROR,
    PROVIDER_UNAVAILABLE,
    QUERY_BUDGET_EXCEEDED,
    RATE_LIMITED,
    RESPONSE_TOO_LARGE,
    TIMEOUT,
    UNSUPPORTED_CONTENT_TYPE,
    UNSUPPORTED_OPERATION,
    ConnectorResponse,
    FreshnessState,
    IntelligenceConnector,
    Provenance,
    SourceQuery,
    error_payload,
)
from intel.connectors.epss import EpssConnector, build_epss_connector
from intel.connectors.kev import KevConnector, build_kev_connector
from intel.connectors.nvd import NvdConnector, build_nvd_connector
from intel.connectors.registry import (
    DEFAULT_REGISTRY_PATH,
    ConnectorRegistry,
    ConnectorRegistryError,
    cache_policy_from_contract,
    host_policy_from_contract,
    load_connector_registry,
)
from intel.connectors.transport import (
    HostPolicy,
    PinnedHTTPSConnection,
    SafeTransport,
    TransportError,
    TransportResponse,
    ip_is_public,
)

#: Factories for the sources this distribution implements. A source with an
#: operational contract but no factory here is reported as
#: NO_CONNECTOR_IMPLEMENTATION, never silently treated as integrated.
BUILTIN_FACTORIES = {
    "NVD": build_nvd_connector,
    "CISA-KEV": build_kev_connector,
    "FIRST-EPSS": build_epss_connector,
}


def load_default_registry(
    path: str | Path | None = None, *,
    transport: SafeTransport | None = None,
    cache: BoundedTTLCache | None = None,
) -> ConnectorRegistry:
    """Connector registry with the built-in factories over the source registry."""
    return load_connector_registry(
        path, factories=BUILTIN_FACTORIES, transport=transport, cache=cache)


__all__ = [
    "BoundedTTLCache", "CacheEntry", "CachePolicy", "freshness_for",
    "ConnectorRegistry", "ConnectorRegistryError", "load_connector_registry",
    "load_default_registry", "BUILTIN_FACTORIES",
    "cache_policy_from_contract", "host_policy_from_contract",
    "DEFAULT_REGISTRY_PATH",
    "ConnectorResponse", "FreshnessState", "IntelligenceConnector",
    "Provenance", "SourceQuery", "error_payload",
    "HostPolicy", "PinnedHTTPSConnection", "SafeTransport", "TransportError",
    "TransportResponse", "ip_is_public",
    "NvdConnector", "KevConnector", "EpssConnector",
    "build_nvd_connector", "build_kev_connector", "build_epss_connector",
    "CIRCUIT_OPEN", "DESTINATION_CHANGED", "HOST_NOT_ALLOWED", "INVALID_QUERY",
    "LOCAL_RATE_LIMITED", "MALFORMED_RESPONSE", "NOT_FOUND",
    "PARAMETER_VALIDATION", "PRIVATE_ADDRESS_BLOCKED", "PROVIDER_HTTP_ERROR",
    "PROVIDER_UNAVAILABLE", "QUERY_BUDGET_EXCEEDED", "RATE_LIMITED",
    "RESPONSE_TOO_LARGE", "TIMEOUT", "UNSUPPORTED_CONTENT_TYPE",
    "UNSUPPORTED_OPERATION",
]
