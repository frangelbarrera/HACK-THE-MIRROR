"""Assessment planner.

The heuristic planner produces a complete, deterministic action plan from
the twin and knowledge base. Every step is a member of the closed
``ActionType`` allowlist: the planner *proposes from a constrained menu*
and the SafetyGate *enforces the menu* - an LLM or a bug cannot invent
out-of-scope actions.

Plan shape (v0.3):
  1. inventory            (READ_TWIN_STATE)
  2. probes               (RUN_PROBE, one per registered probe)
  3. vuln catalog match   (RUN_PROBE with detail)
  4. protocol posture     (RUN_PROBE: per-protocol misconfiguration match)
  5. path analysis        (RUN_PATH_ANALYSIS)
  6. technique simulation (SIMULATE_TECHNIQUE, one per candidate; each
                          application mutates the twin runtime state)
  7. malware comparison   (MATCH_MALWARE_PROFILE, one per profile)
  8. state revert         (REVERT_STATE - restore baseline, verify, audit)
  9. report               (WRITE_REPORT)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.execution.safety import ActionType
from engine.kb import KnowledgeBase
from engine.predicates import predicates_match
from engine.probes.config_probes import CONFIG_PROBES
from engine.probes.network_probes import NETWORK_PROBES
from twin.models import DigitalTwin


@dataclass(frozen=True)
class PlanStep:
    phase: str
    title: str
    action_type: ActionType
    detail: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""


@dataclass(frozen=True)
class Plan:
    twin_id: str
    planner: str
    steps: tuple[PlanStep, ...]

    @property
    def phase_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for step in self.steps:
            counts[step.phase] = counts.get(step.phase, 0) + 1
        return counts


def build_plan(twin: DigitalTwin, kb: KnowledgeBase) -> Plan:
    steps: list[PlanStep] = []
    steps.append(
        PlanStep(
            phase="inventory",
            title="Passive inventory of the twin (no traffic, model only)",
            action_type=ActionType.READ_TWIN_STATE,
            rationale="Establish the assessed scope and baseline before any reasoning.",
        )
    )
    for probe in [*CONFIG_PROBES, *NETWORK_PROBES]:
        steps.append(
            PlanStep(
                phase="probes",
                title=f"Run probe {probe.id}: {probe.name}",
                action_type=ActionType.RUN_PROBE,
                detail={"probe": probe.id},
                rationale="Deterministic configuration/architecture check.",
            )
        )
    steps.append(
        PlanStep(
            phase="vulns",
            title="Match OT vulnerability catalog against twin postures",
            action_type=ActionType.RUN_PROBE,
            detail={"vuln_catalog": True},
            rationale="Applicability of known OT weakness classes.",
        )
    )
    steps.append(
        PlanStep(
            phase="protocols",
            title="Match protocol posture catalog (auth model vs declared services)",
            action_type=ActionType.RUN_PROBE,
            detail={"protocol_posture": True},
            rationale="Per-protocol misconfigurations that enable techniques.",
        )
    )
    steps.append(
        PlanStep(
            phase="paths",
            title="Enumerate and classify IT-to-OT (direct / via DMZ) and to-SAFETY paths",
            action_type=ActionType.RUN_PATH_ANALYSIS,
            rationale="Cross-boundary reachability is the backbone of OT attack chains.",
        )
    )
    candidates: list[str] = []
    for playbook in kb.playbooks.values():
        if predicates_match(playbook.trigger, twin, source=f"playbook:{playbook.id}"):
            for tech_id in playbook.recommend.get("techniques", []):
                if tech_id not in candidates:
                    candidates.append(tech_id)
    for vuln in kb.vulns.values():
        if predicates_match(vuln.applicability, twin, source=f"vuln:{vuln.id}"):
            for tech_id in vuln.techniques:
                if tech_id not in candidates:
                    candidates.append(tech_id)
    for proto in kb.protocols.values():
        for warning in proto.posture_warnings:
            if predicates_match(warning.condition, twin,
                                source=f"protocol:{proto.id}:{warning.id}"):
                for tech_id in warning.enables:
                    if tech_id not in candidates:
                        candidates.append(tech_id)
    for tech_id in candidates:
        technique = kb.technique(tech_id)
        if technique is None:
            continue
        if not predicates_match(
            technique.preconditions, twin, source=f"technique:{tech_id}"
        ):
            continue
        steps.append(
            PlanStep(
                phase="techniques",
                title=f"Simulate {tech_id}: {technique.name} (ATT&CK for ICS)",
                action_type=ActionType.SIMULATE_TECHNIQUE,
                detail={"technique": tech_id},
                rationale=(
                    f"Preconditions met in twin; playbook/vuln/protocol-catalog evidence "
                    f"recommends this technique. Impact categories: "
                    f"{', '.join(technique.impact_categories) or 'n/a'}."
                ),
            )
        )
    for profile in kb.malware_profiles.values():
        steps.append(
            PlanStep(
                phase="malware",
                title=f"Compare twin against malware pathology {profile.id} ({profile.name})",
                action_type=ActionType.MATCH_MALWARE_PROFILE,
                detail={"profile": profile.id},
                rationale="Check whether known OT malware behavior would find purchase here.",
            )
        )
    steps.append(
        PlanStep(
            phase="revert",
            title="Revert twin runtime state to baseline and verify reversion",
            action_type=ActionType.REVERT_STATE,
            rationale=(
                "Every technique effect applied during simulation is undone; the "
                "reversion is verified field-by-field and recorded in the audit log."
            ),
        )
    )
    steps.append(
        PlanStep(
            phase="report",
            title="Build Markdown/JSON assessment report",
            action_type=ActionType.WRITE_REPORT,
            rationale="Consolidate findings, paths, chains, simulations and purple-team gaps.",
        )
    )
    return Plan(twin_id=twin.meta.id, planner="heuristic", steps=tuple(steps))
