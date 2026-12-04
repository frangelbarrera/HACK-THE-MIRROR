"""Digital twin package: data model, runtime state and adapters.

The twin is a *pure data model* of a simulated OT environment plus a
session-scoped runtime state (``twin.state.TwinState``) that technique
simulation mutates and reverts. Nothing in this package performs network
I/O or interacts with real devices.
"""

from twin.models import (
    ASSET_ROLES,
    ASSET_TYPES,
    CONTEXT_BASES,
    CRITICALITY_DIMENSIONS,
    CRITICALITY_LEVELS,
    DEPLOYMENT_GENERATIONS,
    SENSOR_CAPABILITIES,
    SERVICE_AUTH_MODES,
    SERVICE_DIRECTIONS,
    ZONE_KINDS,
    Asset,
    AssetCriticality,
    Connection,
    DigitalTwin,
    Monitoring,
    OperatingLimit,
    ProcessFunction,
    Service,
    TwinMeta,
    TwinQualityIssue,
    TwinValidationError,
    Zone,
)
from twin.state import STATE_OPS, StateDelta, TwinState

__all__ = [
    "ASSET_ROLES",
    "ASSET_TYPES",
    "CONTEXT_BASES",
    "CRITICALITY_DIMENSIONS",
    "CRITICALITY_LEVELS",
    "DEPLOYMENT_GENERATIONS",
    "SENSOR_CAPABILITIES",
    "SERVICE_AUTH_MODES",
    "SERVICE_DIRECTIONS",
    "STATE_OPS",
    "ZONE_KINDS",
    "Asset",
    "AssetCriticality",
    "Connection",
    "DigitalTwin",
    "Monitoring",
    "OperatingLimit",
    "ProcessFunction",
    "Service",
    "StateDelta",
    "TwinMeta",
    "TwinQualityIssue",
    "TwinState",
    "TwinValidationError",
    "Zone",
]
