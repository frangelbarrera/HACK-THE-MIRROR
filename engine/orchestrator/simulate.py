"""Technique simulation and malware pathology comparison.

All simulation happens against the in-memory twin model and its runtime
state. Techniques apply **typed state effects** (mode changes, setpoint
writes, logic modification, view decoupling...) and record before/after
deltas. Detection coverage is evaluated **per sensor class**: a technique/asset
pair is counted as covered only when every sensor class declared by the
technique is enabled in the asset's zone. A generic network IDS does not see
a PLC logic download and an OT protocol logger does not see a view decoupled
from the process; missing sensor classes remain explicit coverage gaps.
"""

from __future__ import annotations

from dataclasses import dataclass

from engine.kb import MalwareProfile, Technique
from engine.orchestrator.effects import (
    EffectResult,
    apply_technique_effects,
    build_procedure_steps,
)
from engine.predicates import matched_assets
from twin.models import DigitalTwin
from twin.state import TwinState


@dataclass(frozen=True)
class DetectionOutcome:
    """Per-asset detection verdict against the zone's declared sensors."""

    asset_id: str
    zone_id: str
    detected: bool
    sensors_needed: tuple[str, ...]     # sensors that could observe this technique
    sensors_available: tuple[str, ...]  # required sensor classes declared in the zone
    detected_by: tuple[str, ...]        # required classes available when full coverage is met

    @property
    def missing_sensors(self) -> tuple[str, ...]:
        return tuple(s for s in self.sensors_needed if s not in self.sensors_available)


@dataclass(frozen=True)
class SimulatedTechnique:
    technique_id: str
    name: str
    tactic: str
    matched_assets: tuple[str, ...]
    steps: tuple[str, ...]
    effects: tuple[str, ...]
    state_deltas: tuple[str, ...]
    skipped_effects: tuple[str, ...]
    impact_categories: tuple[str, ...]
    detection: tuple[DetectionOutcome, ...]
    mitigations: tuple[str, ...]
    references: tuple[str, ...]

    @property
    def detection_gaps(self) -> int:
        """Count technique/asset outcomes without complete modeled sensor coverage."""
        return sum(1 for outcome in self.detection if not outcome.detected)

    @property
    def detected_count(self) -> int:
        """Count technique/asset outcomes with every required sensor class available."""
        return sum(1 for outcome in self.detection if outcome.detected)


def evaluate_detection(technique, asset_id: str, twin: DigitalTwin) -> DetectionOutcome:
    """Single source of per-asset detection semantics.

    A technique is "detected" on an asset when every sensor it needs is
    enabled in the asset's zone. Both the assessment simulation and the lab
    check predictor MUST use this function so their verdicts cannot drift.
    """
    asset = twin.assets[asset_id]
    zone = twin.zones[asset.zone]
    enabled = set(zone.monitoring.enabled_sensors())
    needed = technique.detection_sensors
    available = tuple(s for s in needed if s in enabled)
    return DetectionOutcome(
        asset_id=asset_id,
        zone_id=zone.id,
        # An empty requirement set is not evidence of coverage. For a declared
        # sensor set, every required class must be present before this modeled
        # technique/asset pair is counted as covered.
        detected=bool(needed) and all(sensor in enabled for sensor in needed),
        sensors_needed=needed,
        sensors_available=available,
        detected_by=available if needed and all(sensor in enabled for sensor in needed) else (),
    )


def simulate_technique(
    technique: Technique,
    twin: DigitalTwin,
    state: TwinState | None = None,
) -> SimulatedTechnique | None:
    """Simulate a technique: match preconditions, apply state effects, evaluate detection."""
    assets = matched_assets(technique.preconditions, twin, source=f"technique:{technique.id}")
    if not assets:
        return None
    asset_ids = tuple(dict.fromkeys(assets))

    effect_result = EffectResult(technique_id=technique.id)
    deltas: list[str] = []
    if state is not None and technique.state_effects:
        effect_result = apply_technique_effects(technique, asset_ids, state)
        deltas = [a.delta_rendered for a in effect_result.applied if a.delta_rendered]
    steps = build_procedure_steps(technique, asset_ids, state, effect_result) \
        if state is not None else (f"(model) {technique.id} preconditions matched on "
                                   f"{', '.join(asset_ids)}.",)
    skipped = tuple(
        f"{a.asset_id}: {a.note}" for a in effect_result.skipped
    )

    detection: list[DetectionOutcome] = [
        evaluate_detection(technique, asset_id, twin)
        for asset_id in asset_ids
    ]
    return SimulatedTechnique(
        technique_id=technique.id,
        name=technique.name,
        tactic=technique.tactic,
        matched_assets=asset_ids,
        steps=steps,
        effects=technique.simulated_effects,
        state_deltas=tuple(deltas),
        skipped_effects=skipped,
        impact_categories=technique.impact_categories,
        detection=tuple(detection),
        mitigations=technique.mitigations,
        references=technique.references,
    )


@dataclass(frozen=True)
class BehaviorOutcome:
    behavior_id: str
    description: str
    satisfied: bool
    matched_assets: tuple[str, ...]
    conjunction_assets: tuple[str, ...]  # assets satisfying same-asset (all_asset) groups
    techniques: tuple[str, ...]
    impact: tuple[str, ...]


@dataclass(frozen=True)
class MalwareResult:
    profile_id: str
    name: str
    aliases: tuple[str, ...]
    first_seen_year: int
    target: str
    summary: str
    outcomes: tuple[BehaviorOutcome, ...]
    susceptibility: str  # none | partial | full
    impact_categories: tuple[str, ...]
    technique_ids: tuple[str, ...]
    detection_ideas: tuple[str, ...]
    references: tuple[str, ...]

    @property
    def satisfied_count(self) -> int:
        return sum(1 for o in self.outcomes if o.satisfied)


def compare_malware_profile(
    profile: MalwareProfile,
    twin: DigitalTwin,
    conjunctions: dict[str, tuple[str, ...]] | None = None,
) -> MalwareResult:
    """Compare a malware pathology profile against the twin.

    Malformed or unsatisfiable behavior predicates raise (fail loud) so a
    broken KB entry can never silently understate susceptibility.
    ``conjunctions`` optionally carries per-behavior the assets that satisfy
    same-asset conjunction groups, for honest reporting.
    """
    outcomes: list[BehaviorOutcome] = []
    impacts: list[str] = []
    techs: list[str] = []
    conjunctions = conjunctions or {}
    for behavior in profile.behaviors:
        assets = matched_assets(behavior.requires, twin, source=f"{profile.id}:{behavior.id}")
        conjunction = conjunctions.get(behavior.id, ())
        outcomes.append(
            BehaviorOutcome(
                behavior_id=behavior.id,
                description=behavior.description,
                satisfied=bool(assets),
                matched_assets=tuple(assets),
                conjunction_assets=tuple(conjunction),
                techniques=behavior.techniques,
                impact=behavior.impact,
            )
        )
        for imp in behavior.impact:
            if imp not in impacts:
                impacts.append(imp)
        for tech in behavior.techniques:
            if tech not in techs:
                techs.append(tech)
    satisfied = sum(1 for o in outcomes if o.satisfied)
    if satisfied == 0:
        susceptibility = "none"
    elif satisfied == len(outcomes):
        susceptibility = "full"
    else:
        susceptibility = "partial"
    return MalwareResult(
        profile_id=profile.id,
        name=profile.name,
        aliases=profile.aliases,
        first_seen_year=profile.first_seen_year,
        target=profile.target,
        summary=profile.summary,
        outcomes=tuple(outcomes),
        susceptibility=susceptibility,
        impact_categories=tuple(impacts),
        technique_ids=tuple(techs),
        detection_ideas=profile.detection_ideas,
        references=profile.references,
    )

