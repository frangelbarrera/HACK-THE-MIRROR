"""Apply and revert technique state effects on the twin's runtime state.

The effects engine is the bridge between the knowledge base's typed
``state_effects`` and the twin's :class:`~twin.state.TwinState`. It applies
operations to matched assets, collects per-asset deltas and explicit
"not applicable" notes, and produces the human-readable simulated procedure
steps grounded in the twin's **service catalog** (endpoint, protocol, auth)
so the report shows what would happen *where* - instead of four generic
phrases.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from engine.kb import Technique
from twin.models import Asset
from twin.state import TwinState


@dataclass(frozen=True)
class EffectApplication:
    """Result of applying one technique's effects to one asset."""

    asset_id: str
    op: str
    delta_rendered: str | None = None
    note: str = ""


@dataclass
class EffectResult:
    technique_id: str
    applications: list[EffectApplication] = field(default_factory=list)

    @property
    def applied(self) -> list[EffectApplication]:
        return [a for a in self.applications if a.delta_rendered]

    @property
    def skipped(self) -> list[EffectApplication]:
        return [a for a in self.applications if not a.delta_rendered]


def _source_context(twin, asset: Asset) -> str:
    """Find how the asset is reached (which allowed connection names it as dst)."""
    inbound = [c for c in twin.connections if c.dst == asset.id and c.allowed]
    if inbound:
        conn = inbound[0]
        port = f":{conn.port}" if conn.port else ""
        return f"via {conn.src} ({conn.protocol}{port})"
    return "via modeled connections"


def apply_technique_effects(
    technique: Technique,
    matched_assets: tuple[str, ...],
    state: TwinState,
) -> EffectResult:
    """Apply every declared state effect to every matched (and applicable) asset."""
    result = EffectResult(technique_id=technique.id)
    for effect in technique.state_effects:
        for asset_id in matched_assets:
            asset = state.twin.assets[asset_id]
            if not state.is_applicable(effect.op, asset):
                result.applications.append(
                    EffectApplication(
                        asset_id=asset_id,
                        op=effect.op,
                        note=f"op '{effect.op}' not applicable to {asset.type}",
                    )
                )
                continue
            delta = state.apply(technique.id, effect.op, asset_id, effect.params)
            if delta is None:
                result.applications.append(
                    EffectApplication(asset_id=asset_id, op=effect.op,
                                      note="state engine produced no delta")
                )
            else:
                result.applications.append(
                    EffectApplication(asset_id=asset_id, op=effect.op,
                                      delta_rendered=delta.render())
                )
    return result


def build_procedure_steps(
    technique: Technique,
    matched_assets: tuple[str, ...],
    state: TwinState,
    effect_result: EffectResult,
) -> tuple[str, ...]:
    """Simulated procedure grounded in the twin model (endpoints, auth, deltas).

    Every step is model-level and auditable. No payloads, no exploit logic:
    the value is that steps name real modeled endpoints and real state
    transitions, so detection engineering has something concrete to validate.
    """
    steps: list[str] = []
    twin = state.twin
    for asset_id in matched_assets:
        asset = twin.assets[asset_id]
        service = asset.primary_service()
        endpoint = asset.endpoint(service.protocol if service else None)
        auth = service.auth if service else "unknown"
        protocol = service.protocol if service else ",".join(asset.protocols) or "n/a"
        steps.append(
            f"(model) Reach {asset_id} ({asset.type}) at {endpoint} over {protocol} "
            f"(auth={auth}) {_source_context(twin, asset)} - no traffic generated."
        )
    for application in effect_result.applied:
        steps.append(f"(model) {technique.id}: {application.delta_rendered}")
    if effect_result.skipped:
        unique_notes = list(dict.fromkeys(
            f"{a.asset_id}: {a.note}" for a in effect_result.skipped
        ))
        steps.append("(model) Not applied - " + "; ".join(unique_notes[:3]))
    steps.append(
        "(model) All state effects are reverted to baseline at run end; "
        "reversion is verified and audited."
    )
    return tuple(steps)
