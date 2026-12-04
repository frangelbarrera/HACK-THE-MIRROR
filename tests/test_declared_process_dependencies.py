"""Declared process-dependency reporting (depends_on consumer).

The ``declared_process_dependencies`` check reports ONLY the asset-to-asset
process dependencies explicitly declared in the twin manifest
(``Asset.depends_on``, added in the twin schema PR). These tests pin the
contract that matters for assessment honesty:

- declared dependencies appear as modeled evidence with explicit provenance
  ("declared in digital twin");
- nothing is inferred from network connections, protocols, zones or
  telemetry - a twin with connections but no declarations reports none;
- dependencies are never treated as network reachability: declaring them
  neither creates graph edges nor changes reachability/path results;
- absent declarations produce an empty, unknown-safe result, not a finding,
  and the planner does not even schedule the check for such twins (their
  scenarios stay exactly as they were before this consumer existed).
"""

from __future__ import annotations

import json

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.planner import plan_read_only_assessment
from engine.agent.runtime import ScenarioRunner
from engine.execution.safety import SafetyGate
from scripts import run_read_only_assessment
from twin.models import DigitalTwin


def _twin(connections=None, dependencies=True):
    assets = [
        {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT",
         "protocols": ["http"]},
        {"id": "PLC-01", "type": "PLC", "zone": "Z-OT",
         "protocols": ["modbus-tcp"]},
    ]
    if dependencies:
        assets[0]["depends_on"] = ["PLC-01"]
        assets[1]["depends_on"] = ["WS"]
        # This synthetic reciprocal declaration is an intentional process
        # feedback loop, not an accidental prerequisite cycle.
        assets[1]["feedback_dependencies"] = ["WS"]
    data = {"meta": {"name": "Dep Twin", "simulation": True},
            "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
            "assets": assets}
    if connections is not None:
        data["connections"] = connections
    return DigitalTwin.from_dict(data)


def _run(twin):
    scenario = plan_read_only_assessment(twin)
    result = ScenarioRunner(
        TwinScenarioAdapter(twin), safety_gate=SafetyGate(twin)
    ).run(scenario)
    return scenario, result


def test_declared_dependencies_reported_with_provenance():
    adapter = TwinScenarioAdapter(_twin())
    result = adapter.execute("check", {"check": "declared_process_dependencies"})
    assert result.status == "ok"
    assert result.facts["dependency_status"] == "declared"
    assert result.facts["declared_dependency_count"] == 2
    # Entries are sorted by asset id; declaration order inside each list is
    # preserved.
    assert result.facts["declared_dependencies"] == [
        {"asset_id": "PLC-01", "depends_on": ["WS"],
         "provenance": "declared in digital twin"},
        {"asset_id": "WS", "depends_on": ["PLC-01"],
         "provenance": "declared in digital twin"},
    ]
    assert result.evidence == (
        {"kind": "simulated_declared_process_dependency", "source": "digital_twin",
         "asset_id": "PLC-01", "depends_on": ["WS"],
         "provenance": "declared in digital twin"},
        {"kind": "simulated_declared_process_dependency", "source": "digital_twin",
         "asset_id": "WS", "depends_on": ["PLC-01"],
         "provenance": "declared in digital twin"},
    )
    summary = result.summary.lower()
    assert "declared in the digital twin" in summary
    assert "not observed facts" in summary
    assert "network reachability" in summary


def test_absent_dependencies_empty_safe_and_not_scheduled(water_twin):
    # Direct invocation on a twin without declarations: empty, unknown-safe,
    # and not a finding.
    adapter = TwinScenarioAdapter(water_twin)
    result = adapter.execute("check", {"check": "declared_process_dependencies"})
    assert result.status == "ok"
    assert result.facts == {"declared_dependencies": [],
                            "declared_dependency_count": 0,
                            "dependency_status": "none_declared"}
    assert result.evidence == ()

    # The planner does not schedule the check for such twins, so pre-existing
    # twins keep the exact scenario (and therefore report shape) they had.
    scenario = plan_read_only_assessment(water_twin)
    scheduled = {node.params["check"] for node in scenario.nodes.values()}
    assert "declared_process_dependencies" not in scheduled


def test_no_dependencies_inferred_from_connections_protocols_or_zones():
    # Same topology (services, zones, an explicit connection) but NO
    # depends_on anywhere: the report must not invent a single dependency.
    twin = _twin(dependencies=False,
                 connections=[{"src": "WS", "dst": "PLC-01",
                               "protocol": "modbus-tcp", "port": 502}])
    result = TwinScenarioAdapter(twin).execute(
        "check", {"check": "declared_process_dependencies"})
    assert result.status == "ok"
    assert result.facts["declared_dependencies"] == []
    assert result.facts["declared_dependency_count"] == 0
    assert result.facts["dependency_status"] == "none_declared"
    assert result.evidence == ()


def test_dependencies_do_not_alter_network_reachability():
    # Reciprocal declarations, zero connections: the dependency layer must
    # not create graph edges or reachability.
    no_conn = _twin()
    scenario, result = _run(no_conn)
    assert result.status == "completed" and result.terminal_reached is True
    dep_records = [r for r in result.evidence
                   if r.facts.get("dependency_status") == "declared"]
    assert len(dep_records) == 1
    assert dep_records[0].node_id == "dependencies"
    assert dep_records[0].facts["declared_dependencies"] == [
        {"asset_id": "PLC-01", "depends_on": ["WS"],
         "provenance": "declared in digital twin"},
        {"asset_id": "WS", "depends_on": ["PLC-01"],
         "provenance": "declared in digital twin"},
    ]
    # The twin graph stays connection-only: no edges, no path, not reachable.
    assert no_conn.adjacency() == {"WS": set(), "PLC-01": set()}
    assert no_conn.asset_path_between("WS", "PLC-01") is None
    assert "PLC-01" not in no_conn.reachable_from(("IT",))
    # The dependency step reports declarations only - no reachability facts.
    for key in ("reachable", "paths", "adjacency"):
        assert not any(key in record_key for record_key in dep_records[0].facts)

    # Complement: adding a connection changes reachability, NOT the
    # dependency report - the modeled layer and the network layer are
    # independent, and the declaration output is byte-identical either way.
    connected = _twin(connections=[{"src": "WS", "dst": "PLC-01",
                                    "protocol": "modbus-tcp", "port": 502}])
    assert connected.asset_path_between("WS", "PLC-01") == ["WS", "PLC-01"]
    result_connected = TwinScenarioAdapter(connected).execute(
        "check", {"check": "declared_process_dependencies"})
    assert result_connected.facts["declared_dependencies"] == \
        dep_records[0].facts["declared_dependencies"]


def test_planner_schedules_dependency_check_only_when_declared():
    scheduled_with = {node.params["check"]
                      for node in plan_read_only_assessment(_twin()).nodes.values()}
    assert "declared_process_dependencies" in scheduled_with

    data = {"meta": {"name": "NoDep", "simulation": True},
            "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
            "assets": [{"id": "WS", "type": "WORKSTATION", "zone": "Z-IT"},
                       {"id": "PLC-01", "type": "PLC", "zone": "Z-OT"}]}
    no_dep_twin = DigitalTwin.from_dict(data)
    scheduled_without = {node.params["check"]
                         for node in plan_read_only_assessment(no_dep_twin).nodes.values()}
    assert "declared_process_dependencies" not in scheduled_without


def test_assessment_report_includes_declared_dependencies(monkeypatch, capsys, tmp_path):
    twin_path = tmp_path / "dep_twin.yaml"
    twin_path.write_text("fixture: supplied to monkeypatched loader\n", encoding="utf-8")
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: _twin())
    code = run_read_only_assessment.main(["--twin", str(twin_path)])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["status"] == "completed"
    dep_steps = [record for record in output["evidence"]
                 if record["node_id"] == "dependencies"]
    assert len(dep_steps) == 1
    assert dep_steps[0]["facts"]["declared_dependencies"] == [
        {"asset_id": "PLC-01", "depends_on": ["WS"],
         "provenance": "declared in digital twin"},
        {"asset_id": "WS", "depends_on": ["PLC-01"],
         "provenance": "declared in digital twin"},
    ]
    assert dep_steps[0]["evidence"][0]["source"] == "digital_twin"
    from engine.assessment_manifest import verify_report_integrity
    assert verify_report_integrity(output) is True
