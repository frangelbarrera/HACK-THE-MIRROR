"""Deterministic planner for bounded, read-only twin baseline assessments."""
from __future__ import annotations

import re
from typing import Any

from engine.agent.scenario import Scenario, ScenarioNode


def plan_read_only_assessment(twin: Any) -> Scenario:
    """Build a fixed allowlisted scenario from a simulation twin's declared inventory.

    The planner creates no network traffic and no write actions. It only schedules
    inventory, explicit product identity, declared service-catalog and (when the
    twin declares any) declared process-dependency reporting checks. The
    dependency check is scheduled only when at least one asset declares
    ``depends_on``, so twins without declarations keep the exact scenario they
    had before that check existed.
    """
    meta = getattr(twin, "meta", None)
    if meta is None or getattr(meta, "simulation", None) is not True:
        raise ValueError("read-only assessment planning requires an explicit simulation twin")
    assets = getattr(twin, "assets", None)
    if not isinstance(assets, dict):
        raise ValueError("twin assets must be a mapping")
    checks: list[tuple[str, str, dict[str, Any]]] = [
        ("inventory", "asset_inventory", {}),
        ("identity", "product_identity", {}),
    ]
    if any(getattr(asset, "depends_on", ()) for asset in assets.values()):
        checks.append(("dependencies", "declared_process_dependencies", {}))
    protocols = sorted({
        service.protocol
        for asset in assets.values()
        for service in getattr(asset, "services", ())
        if isinstance(getattr(service, "protocol", None), str)
    })
    for index, protocol in enumerate(protocols):
        check = "modbus_read_only_posture" if protocol == "modbus-tcp" else "protocol_exposure"
        params = {"check": check}
        if check == "protocol_exposure":
            params["protocol"] = protocol
        checks.append((f"protocol_{index}", check, params))
    nodes: dict[str, ScenarioNode] = {}
    for index, (node_id, check, params) in enumerate(checks):
        terminal = index == len(checks) - 1
        next_id = checks[index + 1][0] if not terminal else None
        nodes[node_id] = ScenarioNode(
            id=node_id, action="check",
            description=f"Read-only assessment check: {check}",
            params={"check": check, **{key: value for key, value in params.items() if key != "check"}},
            branches=(), default_next=next_id, terminal=terminal,
        )
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", str(getattr(meta, "id", "twin"))).strip("-")
    scenario_id = ("baseline-" + (slug or "twin"))[:96]
    return Scenario(
        id=scenario_id, version=1,
        title="Read-only industrial twin baseline assessment",
        description="Deterministic inventory, identity and declared-service checks against a simulation twin only.",
        start=checks[0][0], max_steps=len(checks), nodes=nodes,
    )
