from engine.agent.scenario import load_scenario


def test_modbus_observation_scenario_loads(repo_root):
    scenario = load_scenario(repo_root / "knowledge" / "scenarios" / "modbus-observation.yaml")
    assert scenario.id == "modbus_observation"
    assert scenario.start == "inventory"
    assert scenario.nodes["inventory"].default_next == "unsupported_protocol"
