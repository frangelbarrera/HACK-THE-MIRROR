# ruff: noqa: E701, E702, E731
import pytest

from engine.agent.scenario import ScenarioError, load_scenario


def write(tmp_path, text):
    path=tmp_path/"scenario.yaml"; path.write_text(text,encoding="utf-8"); return path


def test_validates_graph(tmp_path):
    path=write(tmp_path,"""
id: demo
version: 1
title: Demo
description: Demo scenario
start: inventory
max_steps: 3
nodes:
  - id: inventory
    action: observe
    description: Read-only observation
    branches:
      - when: {path: facts.protocol, op: eq, value: modbus-tcp}
        next: check
    default_next: done
  - id: check
    action: check
    description: Read-only check
    terminal: true
  - id: done
    action: observe
    description: Done
    terminal: true
""")
    result=load_scenario(path)
    assert result.start=="inventory" and len(result.nodes)==3


def test_rejects_unknown_fields_unreachable_and_bad_targets(tmp_path):
    with pytest.raises(ScenarioError,match="unknown scenario fields"):
        load_scenario(write(tmp_path,"""
id: demo
version: 1
title: Demo
description: Demo
start: done
extra: true
nodes:
  - {id: done, action: observe, description: Done, terminal: true}
"""))
    with pytest.raises(ScenarioError,match="unreachable"):
        load_scenario(write(tmp_path,"""
id: demo
version: 1
title: Demo
description: Demo
start: done
nodes:
  - {id: done, action: observe, description: Done, terminal: true}
  - {id: unused, action: observe, description: Unused, terminal: true}
"""))
    with pytest.raises(ScenarioError,match="unknown next node"):
        load_scenario(write(tmp_path,"""
id: demo
version: 1
title: Demo
description: Demo
start: a
nodes:
  - id: a
    action: observe
    description: A
    default_next: missing
"""))


def test_scenario_loader_rejects_duplicate_yaml_keys(tmp_path):
    path = tmp_path / "duplicate-scenario.yaml"
    path.write_text("id: one\nid: two\n", encoding="utf-8")
    with pytest.raises(ScenarioError, match="invalid YAML"):
        load_scenario(path)
