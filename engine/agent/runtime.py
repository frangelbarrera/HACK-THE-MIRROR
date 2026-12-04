"""Bounded conditional runtime for registered read-only scenario actions."""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol, Sequence

from engine.agent.conditions import evaluate_condition
from engine.agent.decision import BranchChoice
from engine.agent.scenario import Scenario, ScenarioNode
from engine.execution.net_guard import network_guard
from engine.execution.safety import Action, ActionType, SafetyGate, SafetyViolation

_SAFE_TYPES = {"observe": ActionType.READ_TWIN_STATE, "check": ActionType.RUN_PROBE}
_STATUSES = {"ok", "not_found", "inconclusive", "blocked", "error"}


@dataclass(frozen=True)
class ActionResult:
    status: str
    facts: Mapping[str, Any] = field(default_factory=dict)
    evidence: tuple[Mapping[str, Any], ...] = ()
    summary: str = ""


class ScenarioAdapter(Protocol):
    twin: Any
    def observe(self, params: Mapping[str, Any]) -> ActionResult: ...
    def execute(self, action: str, params: Mapping[str, Any]) -> ActionResult: ...
    def recover(self) -> bool | None: ...


class DecisionProvider(Protocol):
    status: str
    detail: str
    def choose(self, facts: Mapping[str, Any],
               candidates: Sequence[tuple[str, str, str]]) -> BranchChoice | None: ...


@dataclass(frozen=True)
class EvidenceRecord:
    run_id: str
    sequence: int
    timestamp: str
    scenario_id: str
    node_id: str
    action: str
    status: str
    facts: Mapping[str, Any]
    evidence: tuple[Mapping[str, Any], ...]
    summary: str
    branch_taken: str | None = None
    decision_source: str = "deterministic"
    decision_rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["facts"] = dict(self.facts)
        data["evidence"] = [dict(item) for item in self.evidence]
        return data


@dataclass(frozen=True)
class RunResult:
    run_id: str
    scenario_id: str
    status: str
    steps: int
    final_facts: Mapping[str, Any]
    evidence: tuple[EvidenceRecord, ...]
    errors: tuple[str, ...] = ()
    recovery_attempted: bool = False
    recovery_succeeded: bool | None = None
    terminal_reached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "status": self.status,
            "steps": self.steps,
            "final_facts": dict(self.final_facts),
            "evidence": [item.to_dict() for item in self.evidence],
            "errors": list(self.errors),
            "recovery_attempted": self.recovery_attempted,
            "recovery_succeeded": self.recovery_succeeded,
            "terminal_reached": self.terminal_reached,
        }


class ScenarioRunner:
    """Run a scenario, gating and persisting each action and always attempting recovery."""

    def __init__(self, adapter: ScenarioAdapter, *, safety_gate: SafetyGate,
                 audit: Any = None, evidence_store: Any = None,
                 decision_provider: DecisionProvider | None = None,
                 require_recovery: bool = True, run_id: str | None = None) -> None:
        if type(safety_gate) is not SafetyGate:
            raise TypeError("ScenarioRunner requires the built-in SafetyGate instance")
        # The runtime's current safety contract is intentionally closed to the
        # built-in read-only adapter; arbitrary caller implementations could
        # attach mutating behavior to an otherwise authorised action.
        from engine.agent.adapters import TwinScenarioAdapter

        if type(adapter) is not TwinScenarioAdapter:
            raise TypeError("ScenarioRunner only accepts the built-in TwinScenarioAdapter")
        self.adapter = adapter
        self.safety_gate = safety_gate
        self.audit = audit
        self.evidence_store = evidence_store
        self.decision_provider = decision_provider
        self.require_recovery = require_recovery
        self.run_id = run_id or uuid.uuid4().hex

    def run(self, scenario: Scenario, initial_facts: Mapping[str, Any] | None = None) -> RunResult:
        facts = dict(initial_facts or {})
        records: list[EvidenceRecord] = []
        errors: list[str] = []
        current: str | None = scenario.start
        status, terminal_reached, steps = "running", False, 0
        recovery_attempted, recovery_succeeded = False, None
        try:
            scenario.validate_context({"facts": facts})
            while current is not None:
                if steps >= scenario.max_steps:
                    status = "step_limit"
                    errors.append(f"scenario exceeded max_steps={scenario.max_steps}")
                    break
                node: ScenarioNode = scenario.nodes[current]
                action_type = _SAFE_TYPES.get(node.action)
                if action_type is None:
                    record = self._record(
                        scenario, node, "blocked", {}, (),
                        "Action is not registered in the safe handler menu.", steps)
                    steps = self._commit(record, records, steps)
                    errors.append(f"node '{node.id}' requested unavailable/non-allowlisted action")
                    status = "blocked"
                    break
                adapter_twin = getattr(self.adapter, "twin", None)
                if (
                    adapter_twin is None
                    or getattr(getattr(adapter_twin, "meta", None), "simulation", None) is not True
                    or adapter_twin.meta.id != self.safety_gate.twin.meta.id
                    or adapter_twin is not self.safety_gate.twin
                ):
                    record = self._record(
                        scenario, node, "blocked", {}, (),
                        "Adapter target does not match the SafetyGate simulation twin.", steps)
                    steps = self._commit(record, records, steps)
                    errors.append("adapter twin identity/simulation binding mismatch")
                    status = "blocked"
                    break
                try:
                    # Handler execution must never touch a network: the egress
                    # guard wraps every handler call. LLM branch selection
                    # happens between steps, outside this guard, and is audited.
                    # Dispatch is fixed by the closed action menu: callers cannot
                    # replace the implementation associated with an authorised name.
                    def call(node=node):
                        with network_guard():
                            if node.action == "observe":
                                return self.adapter.observe(node.params)
                            return self.adapter.execute("check", node.params)

                    action = Action(
                        type=action_type,
                        description=node.description,
                        detail={"scenario_id": scenario.id, "node_id": node.id,
                                "action": node.action, "params": dict(node.params)},
                    )
                    result = self.safety_gate.execute(
                        action, call, target_twin_id=self.safety_gate.twin.meta.id)
                except SafetyViolation as exc:
                    record = self._record(
                        scenario, node, "blocked", {}, (),
                        f"SafetyGate rejected step ({type(exc).__name__}).", steps)
                    steps = self._commit(record, records, steps)
                    errors.append(f"node '{node.id}' blocked by SafetyGate")
                    status = "blocked"
                    break
                except Exception as exc:
                    detail = str(exc)[:200] or type(exc).__name__
                    record = self._record(
                        scenario, node, "error", {}, (),
                        f"Handler failed ({type(exc).__name__}).", steps)
                    steps = self._commit(record, records, steps)
                    errors.append(f"node '{node.id}' handler failed: {type(exc).__name__}: {detail}")
                    status = "failed"
                    break
                if not isinstance(result, ActionResult) or result.status not in _STATUSES:
                    record = self._record(
                        scenario, node, "error", {}, (),
                        "Handler returned invalid result/status.", steps)
                    steps = self._commit(record, records, steps)
                    errors.append(f"node '{node.id}' returned invalid result")
                    status = "failed"
                    break

                facts.update(dict(result.facts))
                next_node = None
                branch_taken = None
                decision_source = "terminal" if node.terminal else "condition"
                rationale = "Terminal node reached." if node.terminal else ""
                if result.status == "inconclusive":
                    status = "inconclusive"
                    errors.append(f"node '{node.id}' returned inconclusive evidence")
                elif result.status == "blocked":
                    status = "blocked"
                    errors.append(f"node '{node.id}' was blocked by adapter")
                elif result.status == "error":
                    status = "failed"
                    errors.append(f"node '{node.id}' reported adapter error")
                elif result.status == "not_found":
                    status = "inconclusive"
                    errors.append(f"node '{node.id}' returned not_found evidence")
                elif node.terminal:
                    terminal_reached, status = True, "completed"
                else:
                    context = {key: value for key, value in facts.items() if key != "facts"}
                    context["facts"] = dict(facts)
                    matched = []
                    for branch in node.branches:
                        if evaluate_condition(branch["when"], context):
                            matched.append(branch["next"])
                    matched = list(dict.fromkeys(matched))
                    if matched:
                        next_node, rationale = matched[0], "First YAML-ordered matching condition selected."
                        if len(matched) > 1 and self.decision_provider is not None:
                            candidates = [
                                (target, scenario.nodes[target].action,
                                 scenario.nodes[target].description)
                                for target in matched
                            ]
                            choice = self.decision_provider.choose(facts, candidates)
                            if choice and choice.next_node in matched:
                                next_node = choice.next_node
                                decision_source = choice.source
                                rationale = choice.rationale[:400]
                            elif choice:
                                decision_source = "deterministic_fallback"
                                rationale = "Unapproved target rejected."
                        branch_taken = next_node
                    elif node.default_next is not None:
                        next_node, branch_taken = node.default_next, node.default_next
                        decision_source, rationale = "default", "No condition matched; declared default selected."
                    else:
                        status, decision_source = "inconclusive", "no_match"
                        rationale = "No branch matched and no default_next was declared."
                        errors.append(f"node '{node.id}' had no matching branch or default_next")
                record = self._record(
                    scenario, node, result.status, result.facts, result.evidence,
                    result.summary, steps, branch_taken, decision_source, rationale)
                steps = self._commit(record, records, steps)
                if status != "running":
                    break
                current = next_node
                if current is None and not terminal_reached:
                    status = "inconclusive"
                    break
            if status == "running":
                status = "completed" if terminal_reached else "inconclusive"
        except SafetyViolation as exc:
            status = "safety_failure"
            errors.append(f"execution safety failure: {type(exc).__name__}")
        except Exception as exc:
            status = "failed"
            errors.append(f"execution exception: {type(exc).__name__}: {str(exc)[:200]}")
        finally:
            if self.require_recovery:
                recovery_attempted = True
                try:
                    recovery_result = self.adapter.recover()
                    verify = getattr(self.adapter, "verify_baseline", None)
                    baseline_ok = verify() if callable(verify) else None
                    recovery_succeeded = recovery_result is True and baseline_ok is True
                except Exception as exc:
                    recovery_succeeded = False
                    errors.append(
                        f"recovery exception: {type(exc).__name__}: {str(exc)[:200]}")
                if not recovery_succeeded:
                    status = "safety_failure"
                    errors.append("adapter recovery/baseline verification failed")
        return RunResult(self.run_id, scenario.id, status, steps, facts, tuple(records),
                         tuple(errors), recovery_attempted, recovery_succeeded, terminal_reached)

    def _commit(self, record: EvidenceRecord, records: list[EvidenceRecord], steps: int) -> int:
        """Append one record, count the step and persist it."""
        records.append(record)
        steps += 1
        self._persist(record)
        return steps

    def _record(self, scenario: Scenario, node: ScenarioNode, status: str,
                facts_delta: Mapping[str, Any], evidence: Sequence[Mapping[str, Any]], summary: str,
                sequence: int, branch_taken: str | None = None, decision_source: str = "deterministic",
                decision_rationale: str = "") -> EvidenceRecord:
        return EvidenceRecord(
            self.run_id, sequence + 1, datetime.now(timezone.utc).isoformat(),
            scenario.id, node.id, node.action, status, dict(facts_delta),
            tuple(dict(item) for item in evidence), summary, branch_taken,
            decision_source, decision_rationale)

    def _persist(self, record: EvidenceRecord) -> None:
        data = record.to_dict()
        try:
            if self.evidence_store is not None:
                self.evidence_store.append(data)
            if self.audit is not None:
                self.audit.append("scenario_step", data)
        except Exception as exc:
            raise SafetyViolation(f"cannot persist scenario evidence ({type(exc).__name__})") from exc

