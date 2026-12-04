import pytest

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.planner import plan_read_only_assessment
from engine.agent.runtime import ScenarioRunner
from engine.execution.safety import SafetyGate


def test_planner_builds_only_allowlisted_read_only_checks(water_twin):
    scenario = plan_read_only_assessment(water_twin)
    scenario.validate_context()
    assert scenario.nodes
    assert all(node.action == "check" for node in scenario.nodes.values())
    assert all(node.params["check"] in {
        "asset_inventory", "product_identity", "protocol_exposure",
        "modbus_read_only_posture",
    } for node in scenario.nodes.values())
    assert sum(1 for node in scenario.nodes.values() if node.terminal) == 1


def test_planned_assessment_runs_on_the_bound_simulation_twin(water_twin):
    scenario = plan_read_only_assessment(water_twin)
    adapter = TwinScenarioAdapter(water_twin)
    result = ScenarioRunner(adapter, safety_gate=SafetyGate(water_twin)).run(scenario)
    assert result.status == "completed"
    assert result.terminal_reached is True
    assert result.steps == len(scenario.nodes)
    assert all(record.action == "check" for record in result.evidence)


def test_planner_rejects_non_simulation_twin():
    class Meta:
        id = "physical"
        simulation = False
    class Twin:
        meta = Meta()
        assets = {}
    with pytest.raises(ValueError, match="simulation twin"):
        plan_read_only_assessment(Twin())
