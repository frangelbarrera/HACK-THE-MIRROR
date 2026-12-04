"""Deterministic multi-agent subsystem.

Read-only by construction: no sockets, no subprocess, and NO file writes of
any kind. The only permitted write is the caller-provided append-only
AuditLog, used single-writer by the coordinator thread. MAS exposes no
independent report writer: its evaluation is serialized in memory
(``MultiAgentEvaluation.to_dict``) and embedded in the Orchestrator's report,
which only the Orchestrator's own SafetyGate writes. LLM objection providers
are disabled: any injected provider is rejected at construction and the
coordinator uses only deterministic objections.

See docs/architecture/multiagent-design.md.
"""
from engine.mas.contracts import (
    CAPABILITIES,
    EXECUTION_STATUSES,
    SCHEMA_VERSION,
    SPECIALIST_STATUSES,
    TaskRequest,
)
from engine.mas.coordinator import (
    MASCoordinator,
    MASInputs,
    MultiAgentEvaluation,
    run_multiagent_evaluation,
)

__all__ = [
    "CAPABILITIES",
    "EXECUTION_STATUSES",
    "MASCoordinator",
    "MASInputs",
    "MultiAgentEvaluation",
    "SCHEMA_VERSION",
    "SPECIALIST_STATUSES",
    "TaskRequest",
    "run_multiagent_evaluation",
]
