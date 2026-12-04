"""Closed specialist registry and deterministic dynamic selection.

There is no plugin mechanism: ``SPECIALIST_IDS`` is a closed tuple and the
selection predicates are pure functions over the evidence snapshot. An empty
specialty NEVER produces speculative conclusions — it is simply not activated.
"""
from __future__ import annotations

from collections.abc import Mapping as _Mapping
from typing import Callable

from engine.mas.contracts import SpecialistResult, TaskRequest
from engine.mas.scheduler import ExecutionContext
from engine.mas.snapshot import EnvironmentSnapshot

SpecialistFn = Callable[
    [TaskRequest, ExecutionContext, EnvironmentSnapshot], SpecialistResult
]

SPECIALIST_IDS: tuple[str, ...] = ("intelligence", "evidence", "platforms")

#: Capabilities each role needs (the coordinator grants exactly these; a task
#: can never request anything outside its role).
ROLE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "intelligence": ("read_twin_state", "read_intel", "read_kb"),
    "evidence": ("read_evidence", "correlate_local"),
    "platforms": ("read_twin_state", "read_kb", "read_findings", "read_protocol_posture"),
}

#: Selection order is fixed so the plan (and its DAG) is deterministic.
_SELECTION_ORDER: tuple[str, ...] = ("platforms", "evidence", "intelligence")


def _asset_has_version(asset: object) -> bool:
    if not isinstance(asset, _Mapping):
        return False
    product = asset.get("product") or asset.get("name")
    version = asset.get("version") or asset.get("firmware_version")
    return bool(product) and bool(version)


def assets_with_versions(snapshot: EnvironmentSnapshot) -> tuple[str, ...]:
    """Asset ids that declare both a product and a version (identity basis)."""
    matched: list[str] = []
    for asset_id in snapshot.available_asset_ids:
        asset = snapshot._twin_assets.get(asset_id)  # noqa: SLF001 - same package
        if _asset_has_version(asset):
            matched.append(asset_id)
    return tuple(sorted(matched))


def specialist_dispositions(snapshot: EnvironmentSnapshot) -> dict[str, tuple[str, str]]:
    """Pre-run disposition for EVERY specialist (nothing can silently vanish).

    Dispositions: selected | not_applicable | not_evaluable. Applicability is
    about the assessment dimensions; not_evaluable means the dimension IS
    applicable but the inputs needed to evaluate it are missing.
    """
    dispositions: dict[str, tuple[str, str]] = {}
    versioned = assets_with_versions(snapshot)
    if snapshot.available_asset_ids:
        dispositions["platforms"] = ("selected", "twin assets present")
    else:
        dispositions["platforms"] = ("not_applicable", "no twin assets to interpret")
    if len(snapshot._evidence_records) == 0:  # noqa: SLF001 - same package
        dispositions["evidence"] = ("not_applicable", "no ingested offline evidence")
    elif not snapshot.detection_rules_provided:  # noqa: SLF001 - same package
        dispositions["evidence"] = (
            "not_evaluable",
            "ingested evidence present but no detection rules were provided",
        )
    else:
        dispositions["evidence"] = ("selected", "evidence and detection rules available")
    if not versioned:
        dispositions["intelligence"] = (
            "not_applicable",
            "no assets with declared product/version",
        )
    elif not snapshot.cve_assessments_provided:  # noqa: SLF001 - same package
        dispositions["intelligence"] = (
            "not_evaluable",
            "applicable assets but engine CVE assessments were not provided",
        )
    elif snapshot.intel_missing:
        dispositions["intelligence"] = (
            "not_evaluable",
            "applicable assets but the local intel index is missing",
        )
    else:
        dispositions["intelligence"] = (
            "selected",
            "versioned assets, engine assessments and local intel index present",
        )
    return dispositions


def select_specialists(snapshot: EnvironmentSnapshot) -> tuple[str, ...]:
    """Ids selected pre-run; deterministic order; never speculative."""
    dispositions = specialist_dispositions(snapshot)
    return tuple(
        specialist_id
        for specialist_id in _SELECTION_ORDER
        if dispositions[specialist_id][0] == "selected"
    )


def get_specialist(specialist_id: str) -> SpecialistFn:
    """Return the specialist function; unknown ids are a hard error."""
    from engine.mas.specialists import (
        evidence_specialist,
        intelligence_specialist,
        platforms_specialist,
    )

    table: dict[str, SpecialistFn] = {
        "intelligence": intelligence_specialist,
        "evidence": evidence_specialist,
        "platforms": platforms_specialist,
    }
    if specialist_id not in table:
        raise ValueError(f"registry: unknown specialist {specialist_id!r}")
    return table[specialist_id]
