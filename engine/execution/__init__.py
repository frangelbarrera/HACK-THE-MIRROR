"""Safe Execution Layer.

The only code paths the orchestrator may use to "do things" live here:
an action allowlist validated by SafetyGate, a network egress guard that
physically blocks outbound sockets, and an append-only hash-chained audit
log. Every action taken during an assessment passes through this layer.
"""

from engine.execution.audit import AuditLog, verify_audit_log
from engine.execution.net_guard import NetworkEgressBlocked, network_guard
from engine.execution.safety import (
    ALLOWED_ACTIONS,
    ActionType,
    KillSwitchTriggered,
    SafetyGate,
    SafetyViolation,
)

__all__ = [
    "ALLOWED_ACTIONS",
    "ActionType",
    "AuditLog",
    "KillSwitchTriggered",
    "NetworkEgressBlocked",
    "SafetyGate",
    "SafetyViolation",
    "network_guard",
    "verify_audit_log",
]
