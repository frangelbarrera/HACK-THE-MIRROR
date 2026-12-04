"""Phase 6 playbook gap fill: PB-OT-MANAGEMENT-PROTOCOL.

Focused tests for the single playbook added by the Phase 6 defensive
playbook gap review. They prove that the new record:

- loads under the strict knowledge-base loader and references only
  cataloged techniques;
- uses only the documented predicate vocabulary (no invented attributes,
  no service_auth=unknown);
- fires on the intended posture (IT management protocol on a control-zone
  control asset) and drives only allowlisted plan actions;
- does NOT fire on IT-zone hosts, vendor web interfaces, gateways,
  historians or any of the five example lab twins (false-positive control);
- does not weaken existing runtime restrictions (SafetyGate still rejects
  non-allowlisted actions for the same twin).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engine.execution.safety import Action, ActionType, SafetyGate, SafetyViolation
from engine.kb import KnowledgeBase
from engine.orchestrator.planner import build_plan
from engine.predicates import parse_query, predicates_match
from twin.adapters.yaml_loader import load_twin
from twin.models import ASSET_TYPES, KNOWN_ATTRIBUTES

NEW_PLAYBOOK_ID = "PB-OT-MANAGEMENT-PROTOCOL"

# The action vocabulary documented in engine/orchestrator/planner.py (v0.3).
EXPECTED_PLAN_ACTIONS = {
    ActionType.READ_TWIN_STATE,
    ActionType.RUN_PROBE,
    ActionType.RUN_PATH_ANALYSIS,
    ActionType.SIMULATE_TECHNIQUE,
    ActionType.MATCH_MALWARE_PROFILE,
    ActionType.REVERT_STATE,
    ActionType.WRITE_REPORT,
}

FIXTURE_TWIN = """
meta:
  id: phase6-fixture
  name: Phase 6 playbook fixture
  industry: generic
  version: 0.1.0
  simulation: true
  description: Minimal twin proving PB-OT-MANAGEMENT-PROTOCOL behavior.
zones:
  - id: Z-IT
    name: Office IT
    kind: IT
    trust: 1
  - id: Z-OT
    name: Process Cell
    kind: OT
    trust: 4
assets:
  - id: WS-01
    name: Admin Workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: [rdp]
    services:
      - { protocol: rdp, port: 3389, auth: password, direction: connects }
  - id: HMI-77
    name: Operator HMI with management services
    type: HMI
    zone: Z-OT
    vendor: SimVendor
    model: ViewPanel 22
    firmware: "5.1"
    ip: 10.0.1.77
    protocols: [rdp, modbus-tcp]
    services:
      - { protocol: rdp, port: 3389, auth: password, direction: listens }
      - { protocol: modbus-tcp, port: 502, auth: none, direction: listens }
connections:
  - src: WS-01
    dst: HMI-77
    protocol: rdp
    port: 3389
    allowed: true
"""

IT_ZONE_CONTROL_TWIN = """
meta:
  id: phase6-negative-fixture
  name: Phase 6 negative fixture (IT zone host)
  industry: generic
  version: 0.1.0
  simulation: true
  description: RDP on an IT-zone workstation must not trip the OT playbook.
zones:
  - id: Z-IT
    name: Office IT
    kind: IT
    trust: 1
assets:
  - id: WS-RDP
    name: Admin Workstation with RDP
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.11
    protocols: [rdp]
    services:
      - { protocol: rdp, port: 3389, auth: password, direction: listens }
connections: []
"""


def _write_twin(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


@pytest.fixture()
def phase6_twin(tmp_path):
    return load_twin(_write_twin(tmp_path, "phase6_fixture.yaml", FIXTURE_TWIN))


@pytest.fixture()
def it_zone_twin(tmp_path):
    return load_twin(_write_twin(tmp_path, "phase6_negative.yaml", IT_ZONE_CONTROL_TWIN))


def test_new_playbook_loads_and_references_cataloged_techniques(knowledge):
    pb = knowledge.playbooks[NEW_PLAYBOOK_ID]
    assert pb.severity == "high"
    techniques = pb.recommend.get("techniques", [])
    assert techniques == ["T0886"]
    assert set(techniques) <= set(knowledge.techniques)
    # The trigger's supported protocol list must stay aligned with the
    # existing T0886 preconditions; expanding it requires a reviewed
    # technique-catalog change rather than a silent no-op playbook trigger.
    trigger = knowledge.playbooks[NEW_PLAYBOOK_ID].trigger[0]["any_asset"]
    trigger_protocols = set(trigger["service_protocol"])
    technique_protocols = set(
        knowledge.techniques["T0886"].preconditions[0]["all_asset"][0]["protocol"]
    )
    assert trigger_protocols == {"rdp", "ssh", "sql"}
    assert trigger_protocols <= technique_protocols
    assert trigger["reachable_from_zone_kind"] == ["IT"]


def test_new_playbook_trigger_uses_only_schema_vocabulary():
    pb = KnowledgeBase.load(Path(__file__).resolve().parent.parent / "knowledge").playbooks[
        NEW_PLAYBOOK_ID
    ]
    for index, item in enumerate(pb.trigger):
        for key in ("any_asset", "all_asset"):
            if key not in item:
                continue
            queries = item[key] if isinstance(item[key], list) else [item[key]]
            for query in queries:
                parsed = parse_query(query, f"test:{NEW_PLAYBOOK_ID}[{index}]")
                assert set(parsed.types) <= set(ASSET_TYPES)
                assert not (set(parsed.attributes) - set(KNOWN_ATTRIBUTES))
                assert "unknown" not in parsed.service_auths


def test_new_playbook_fires_on_ot_control_asset_with_management_protocol(
    phase6_twin, knowledge
):
    pb = knowledge.playbooks[NEW_PLAYBOOK_ID]
    assert predicates_match(pb.trigger, phase6_twin, source=NEW_PLAYBOOK_ID)
    matched = [
        p.id
        for p in knowledge.playbooks.values()
        if predicates_match(p.trigger, phase6_twin, source=p.id)
    ]
    assert NEW_PLAYBOOK_ID in matched
    # The fixture has none of the other trigger postures: the match is
    # attributable to the new playbook alone.
    assert matched == [NEW_PLAYBOOK_ID]


def test_new_playbook_drives_only_allowlisted_plan_actions(phase6_twin, knowledge):
    plan = build_plan(phase6_twin, knowledge)
    assert {step.action_type for step in plan.steps} <= EXPECTED_PLAN_ACTIONS
    # The recommended lateral-movement technique is simulated in the twin.
    simulated = {
        step.detail.get("technique")
        for step in plan.steps
        if step.action_type is ActionType.SIMULATE_TECHNIQUE
    }
    assert "T0886" in simulated
    # RDP on this fixture requires a password. A separate Modbus service is
    # unauthenticated; it must not cause this RDP playbook to recommend the
    # unrelated T0882 operational-information-theft simulation.
    assert "T0882" not in simulated


def test_new_playbook_not_fired_on_it_zone_host(it_zone_twin, knowledge):
    pb = knowledge.playbooks[NEW_PLAYBOOK_ID]
    assert not predicates_match(pb.trigger, it_zone_twin, source=NEW_PLAYBOOK_ID)


@pytest.mark.parametrize(
    "lab",
    [
        "minimal_lab.yaml",
        "modbus_docker_lab.yaml",
        "water_treatment_lab.yaml",
        "power_substation_lab.yaml",
        "multi_vendor_utility_lab.yaml",
    ],
)
def test_new_playbook_absent_on_example_labs(lab, knowledge, repo_root):
    twin = load_twin(repo_root / "twin" / "labs" / lab)
    pb = knowledge.playbooks[NEW_PLAYBOOK_ID]
    assert not predicates_match(pb.trigger, twin, source=NEW_PLAYBOOK_ID), lab


def test_safety_gate_still_enforces_allowlist_for_matching_twin(phase6_twin):
    """The new knowledge must not weaken runtime restrictions: for a twin
    that matches the new playbook, the gate still rejects non-allowlisted
    actions and unknown targets."""
    gate = SafetyGate(phase6_twin, max_actions_total=10)
    gate.validate(
        Action(ActionType.READ_TWIN_STATE, "self-test", {}),
        target_twin_id=phase6_twin.meta.id,
    )
    with pytest.raises(SafetyViolation):
        gate.validate(
            Action("deploy_exploit", "must fail", {}),
            target_twin_id=phase6_twin.meta.id,
        )
    with pytest.raises(SafetyViolation):
        gate.validate(
            Action(ActionType.READ_TWIN_STATE, "wrong target", {}),
            target_twin_id="other-twin",
        )


def test_new_playbook_content_contract(knowledge):
    """The analyst-facing safety contract is pinned in the record itself."""
    pb = knowledge.playbooks[NEW_PLAYBOOK_ID]
    text = pb.rationale.lower()
    assert "unknown" in text, "insufficient evidence must stay UNKNOWN"
    assert "escalat" in text, "escalation path must be stated"
    assert "stop" in text, "stop conditions must be stated"
    assert "never authorizes" in text, "no autonomous/executable actions"
    assert "change management" in text, "remediation is owner-approved"
    assert "two-person" in text, "SIS-affecting guidance needs dual review"
