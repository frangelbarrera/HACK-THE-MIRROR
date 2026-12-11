"""Digital twin model tests: loading, validation, safety flag, graph.

The graph-bound tests in the second half pin the reopened Phase 1
criterion: EVERY resource limit of graph construction and path enumeration
is explicit and verifiable, truncation is never hidden (budget exhaustion
fails closed), and the global input/preprocessing cost - including the
repeated per-zone endpoint expansion - is bounded.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import twin.models as models
from twin.adapters.yaml_loader import load_twin, load_twin_from_dict
from twin.models import DigitalTwin, TwinComplexityError, TwinValidationError

VALID_TWIN = {
    "meta": {"name": "Test Twin", "simulation": True},
    "zones": [
        {"id": "Z-IT", "name": "IT", "kind": "IT"},
        {"id": "Z-OT", "name": "OT", "kind": "OT"},
    ],
    "assets": [
        {"id": "WS", "name": "WS", "type": "WORKSTATION", "zone": "Z-IT"},
        {
            "id": "PLC",
            "name": "PLC",
            "type": "PLC",
            "zone": "Z-OT",
            "protocols": ["modbus-tcp"],
            "attributes": {"unauthenticated_write": True},
        },
    ],
    "connections": [{"src": "WS", "dst": "PLC", "protocol": "modbus-tcp", "port": 502}],
}


def test_valid_twin_loads():
    twin = DigitalTwin.from_dict(VALID_TWIN)
    assert twin.meta.simulation is True
    assert len(twin.assets) == 2
    assert twin.zones["Z-OT"].kind == "OT"
    assert twin.assets["PLC"].technology_domain_ids == ()


def test_technology_domain_tags_require_explicit_unique_normalized_ids():
    import copy

    data = copy.deepcopy(VALID_TWIN)
    data["assets"][1]["technology_domain_ids"] = ["PLC-AND-CONTROL-SYSTEMS"]
    twin = DigitalTwin.from_dict(data)
    assert twin.assets["PLC"].technology_domain_ids == ("PLC-AND-CONTROL-SYSTEMS",)

    for value in ("PLC-AND-CONTROL-SYSTEMS", ["lowercase-domain"],
                  ["PLC-AND-CONTROL-SYSTEMS", "PLC-AND-CONTROL-SYSTEMS"],
                  ["A" * 65], ["VALID-DOMAIN"] * 33):
        invalid = copy.deepcopy(VALID_TWIN)
        invalid["assets"][1]["technology_domain_ids"] = value
        with pytest.raises(TwinValidationError, match="technology_domain_ids|duplicate technology domain"):
            DigitalTwin.from_dict(invalid)


def test_simulation_flag_is_mandatory():
    bad = {"meta": {"name": "X", "simulation": False}, **VALID_TWIN}
    bad["meta"] = {"name": "X", "simulation": False}
    with pytest.raises(TwinValidationError, match="simulation: true"):
        DigitalTwin.from_dict(bad)


def test_missing_simulation_flag_rejected():
    bad = {"meta": {"name": "X"}, "zones": VALID_TWIN["zones"], "assets": VALID_TWIN["assets"]}
    with pytest.raises(TwinValidationError, match="simulation"):
        DigitalTwin.from_dict(bad)



@pytest.mark.parametrize("port", [True, False, "502", "not-a-port", 502.0])
def test_service_port_rejects_boolean_and_non_integer_values(port):
    bad = {
        "meta": {"name": "Invalid service port", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [{
            "id": "PLC", "type": "PLC", "zone": "Z",
            "services": [{"protocol": "modbus-tcp", "port": port}],
        }],
    }
    with pytest.raises(TwinValidationError, match="port must be an integer"):
        DigitalTwin.from_dict(bad)


@pytest.mark.parametrize("port", [True, False, "502", "not-a-port", 502.0])
def test_connection_port_rejects_boolean_and_non_integer_values(port):
    bad = {
        "meta": {"name": "Invalid connection port", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z"},
            {"id": "B", "type": "PLC", "zone": "Z"},
        ],
        "connections": [{"src": "A", "dst": "B", "protocol": "tcp", "port": port}],
    }
    with pytest.raises(TwinValidationError, match="port must be an integer"):
        DigitalTwin.from_dict(bad)


@pytest.mark.parametrize("trust", [True, False, "3", 3.0])
def test_zone_trust_rejects_boolean_and_non_integer_values(trust):
    bad = {
        "meta": {"name": "Invalid trust type", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT", "trust": trust}],
        "assets": [{"id": "A", "type": "PLC", "zone": "Z"}],
    }
    with pytest.raises(TwinValidationError, match="trust must be an integer"):
        DigitalTwin.from_dict(bad)


def test_monitoring_and_connection_flags_require_boolean_values():
    bad_monitoring = {
        "meta": {"name": "Invalid monitoring flag", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT", "monitoring": {"network_ids": "false"}}],
        "assets": [{"id": "A", "type": "PLC", "zone": "Z"}],
    }
    with pytest.raises(TwinValidationError, match=r"monitoring.network_ids: must be a boolean"):
        DigitalTwin.from_dict(bad_monitoring)

    bad_connection = {
        "meta": {"name": "Invalid connection flag", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z"},
            {"id": "B", "type": "PLC", "zone": "Z"},
        ],
        "connections": [{
            "src": "A", "dst": "B", "protocol": "tcp", "allowed": "false",
        }],
    }
    with pytest.raises(TwinValidationError, match=r"connections\[0\].allowed: must be a boolean"):
        DigitalTwin.from_dict(bad_connection)


def test_yaml_adapter_rejects_invalid_service_port_without_coercion(tmp_path):
    from twin.adapters.yaml_loader import load_twin

    manifest = tmp_path / "invalid-service-port.yaml"
    manifest.write_text(
        "meta:\n  name: invalid service port\n  simulation: true\n"
        "zones:\n  - id: Z\n    kind: OT\n"
        "assets:\n  - id: PLC\n    type: PLC\n    zone: Z\n"
        "    services:\n      - protocol: modbus-tcp\n        port: true\n",
        encoding="utf-8",
    )
    with pytest.raises(TwinValidationError, match="port must be an integer"):
        load_twin(manifest)


def test_unknown_zone_kind_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z", "kind": "WAN"}], "assets": [{"id": "A", "type": "PLC", "zone": "Z"}]}
    with pytest.raises(TwinValidationError, match="zone kind"):
        DigitalTwin.from_dict(bad)


def test_unknown_asset_type_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z", "kind": "OT"}],
           "assets": [{"id": "A", "type": "TOASTER", "zone": "Z"}]}
    with pytest.raises(TwinValidationError, match="asset type"):
        DigitalTwin.from_dict(bad)


def test_unknown_risk_attribute_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z", "kind": "OT"}],
           "assets": [{"id": "A", "type": "PLC", "zone": "Z", "attributes": {"exploit_me": True}}]}
    with pytest.raises(TwinValidationError, match="unknown risk attribute"):
        DigitalTwin.from_dict(bad)


def test_duplicate_ids_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z", "kind": "OT"}, {"id": "Z", "kind": "IT"}],
           "assets": [{"id": "A", "type": "PLC", "zone": "Z"}]}
    with pytest.raises(TwinValidationError, match="duplicate zone"):
        DigitalTwin.from_dict(bad)


def test_duplicate_asset_ids_rejected_regardless_of_order():
    # Regression guard for the asset-loading loop in DigitalTwin.from_dict():
    # two entries sharing one asset id must fail closed with a deterministic
    # TwinValidationError instead of the dict silently overwriting one entry
    # with the other. Last-write-wins would make reachability, path analysis
    # and every per-asset conclusion depend on manifest ordering, and would
    # silently drop one asset's posture (type, zone, risk attributes) from
    # the model. The two entries are otherwise different, so an overwrite
    # would be observable and lossy; rejection must not depend on which
    # entry is listed first.
    asset_plc = {
        "id": "PLC-01",
        "name": "Sim PLC",
        "type": "PLC",
        "zone": "Z-OT",
        "vendor": "VendorA",
        "firmware": "1.0.0",
        "protocols": ["modbus-tcp"],
        "attributes": {"unauthenticated_write": True},
    }
    asset_hmi = {
        "id": "PLC-01",
        "name": "Twin HMI",
        "type": "HMI",
        "zone": "Z-IT",
        "vendor": "VendorB",
        "firmware": "2.0.0",
        "protocols": ["http"],
    }
    base = {"meta": {"name": "X", "simulation": True},
            "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}]}
    for assets in ([asset_plc, asset_hmi], [asset_hmi, asset_plc]):
        bad = {**base, "assets": assets}
        with pytest.raises(TwinValidationError, match="duplicate asset id 'PLC-01'"):
            DigitalTwin.from_dict(bad)

    # The same bodies with unique ids still load: rejection keys on declared
    # identity only, valid twin loading is preserved.
    ok = {**base, "assets": [{**asset_plc, "id": "PLC-01"}, {**asset_hmi, "id": "HMI-01"}]}
    twin = DigitalTwin.from_dict(ok)
    assert set(twin.assets) == {"PLC-01", "HMI-01"}


def test_dangling_connection_endpoint_rejected():
    bad = dict(VALID_TWIN)
    bad["connections"] = [{"src": "WS", "dst": "GHOST", "protocol": "tcp"}]
    with pytest.raises(TwinValidationError, match="unknown endpoint"):
        DigitalTwin.from_dict(bad)


# --------------------------------------------------------------------------- #
# Asset process dependencies (depends_on)                                     #
#                                                                             #
# depends_on is directed PROCESS dependency metadata, separate from           #
# `connections`. Unmarked prerequisite edges must form a DAG. An intentional   #
# process feedback loop is allowed only when a closing edge is also listed in  #
# `feedback_dependencies`. Neither field creates network adjacency.            #
# --------------------------------------------------------------------------- #


def test_asset_dependencies_declared_and_loaded():
    data = {"meta": {"name": "X", "simulation": True},
            "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
            "assets": [
                {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT",
                 "depends_on": ["HIST", "PLC-01"]},
                {"id": "PLC-01", "type": "PLC", "zone": "Z-OT", "depends_on": []},
                {"id": "HIST", "type": "HISTORIAN", "zone": "Z-IT"},
            ]}
    twin = DigitalTwin.from_dict(data)
    # Declaration order is preserved; forward references (targets declared
    # later in the manifest) are valid; empty list is equivalent to omitted.
    assert twin.assets["WS"].depends_on == ("HIST", "PLC-01")
    assert twin.assets["PLC-01"].depends_on == ()
    assert twin.assets["HIST"].depends_on == ()


def test_existing_twins_load_without_depends_on(water_twin):
    # Backward compatibility: twins authored before depends_on existed keep
    # loading unchanged; the field defaults to no dependencies.
    assert all(a.depends_on == () for a in water_twin.assets.values())


@pytest.mark.parametrize("raw", [
    "PLC-01",           # bare string (classic YAML authoring mistake)
    5,                  # scalar instead of list
    {"PLC-01": True},   # mapping instead of list
    [5],                # non-string entry
    [None],             # null entry
    [""],               # empty id
    ["   "],            # whitespace-only id
])
def test_asset_dependencies_malformed_rejected(raw):
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z-OT", "kind": "OT"}],
           "assets": [{"id": "PLC-01", "type": "PLC", "zone": "Z-OT",
                       "depends_on": raw}]}
    with pytest.raises(TwinValidationError, match="depends_on"):
        DigitalTwin.from_dict(bad)


def test_asset_dependencies_duplicate_entries_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z-OT", "kind": "OT"}],
           "assets": [{"id": "PLC-01", "type": "PLC", "zone": "Z-OT"},
                      {"id": "PLC-02", "type": "PLC", "zone": "Z-OT",
                       "depends_on": ["PLC-01", "PLC-01"]}]}
    with pytest.raises(TwinValidationError,
                       match="depends_on lists asset 'PLC-01' more than once"):
        DigitalTwin.from_dict(bad)


def test_asset_dependencies_self_reference_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z-OT", "kind": "OT"}],
           "assets": [{"id": "PLC-01", "type": "PLC", "zone": "Z-OT",
                       "depends_on": ["PLC-01"]}]}
    with pytest.raises(TwinValidationError, match="must not reference the asset itself"):
        DigitalTwin.from_dict(bad)


def test_asset_dependencies_dangling_reference_rejected():
    bad = {"meta": {"name": "X", "simulation": True},
           "zones": [{"id": "Z-IT", "kind": "IT"}],
           "assets": [{"id": "WS", "type": "WORKSTATION", "zone": "Z-IT",
                       "depends_on": ["GHOST"]}]}
    with pytest.raises(TwinValidationError,
                       match=r"asset 'WS': depends_on references unknown asset 'GHOST'"):
        DigitalTwin.from_dict(bad)


def test_dependencies_do_not_create_network_adjacency():
    # depends_on is process metadata: it must never produce edges in the
    # network graph, which is derived exclusively from `connections`. Here
    # two assets declare RECIPROCAL process dependencies and the twin has no
    # connections at all - the graph must stay edge-free.
    base = {"meta": {"name": "X", "simulation": True},
            "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
            "assets": [
                {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT",
                 "depends_on": ["PLC-01"]},
                {"id": "PLC-01", "type": "PLC", "zone": "Z-OT",
                 "depends_on": ["WS"], "feedback_dependencies": ["WS"]},
            ]}
    twin = DigitalTwin.from_dict(base)
    assert twin.assets["PLC-01"].feedback_dependencies == ("WS",)
    assert twin.adjacency() == {"WS": set(), "PLC-01": set()}
    assert twin.asset_path_between("WS", "PLC-01") is None
    assert "PLC-01" not in twin.reachable_from(("IT",))

    # Complement: it is the declared CONNECTION - not the dependency - that
    # creates reachability between the same pair of assets.
    connected = dict(base)
    connected["connections"] = [
        {"src": "WS", "dst": "PLC-01", "protocol": "modbus-tcp", "port": 502}
    ]
    twin2 = DigitalTwin.from_dict(connected)
    assert twin2.asset_path_between("WS", "PLC-01") == ["WS", "PLC-01"]



def test_unmarked_two_asset_dependency_cycle_is_rejected_with_path():
    bad = {
        "meta": {"name": "Accidental prerequisite cycle", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z", "depends_on": ["B"]},
            {"id": "B", "type": "PLC", "zone": "Z", "depends_on": ["A"]},
        ],
    }
    with pytest.raises(
        TwinValidationError,
        match=r"undeclared process dependency cycle: A -> B -> A",
    ):
        DigitalTwin.from_dict(bad)


def test_explicit_two_asset_feedback_cycle_is_allowed_and_not_network_reachability():
    data = {
        "meta": {"name": "Declared two-asset feedback loop", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z", "depends_on": ["B"]},
            {
                "id": "B", "type": "PLC", "zone": "Z",
                "depends_on": ["A"], "feedback_dependencies": ["A"],
            },
        ],
    }
    twin = DigitalTwin.from_dict(data)
    assert twin.assets["A"].depends_on == ("B",)
    assert twin.assets["B"].depends_on == ("A",)
    assert twin.assets["B"].feedback_dependencies == ("A",)
    assert twin.adjacency() == {"A": set(), "B": set()}


def test_explicit_longer_process_feedback_cycle_is_allowed():
    data = {
        "meta": {"name": "Declared three-stage feedback loop", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z", "depends_on": ["B"]},
            {"id": "B", "type": "PLC", "zone": "Z", "depends_on": ["C"]},
            {
                "id": "C", "type": "PLC", "zone": "Z",
                "depends_on": ["A"], "feedback_dependencies": ["A"],
            },
        ],
    }
    twin = DigitalTwin.from_dict(data)
    assert twin.assets["A"].depends_on == ("B",)
    assert twin.assets["B"].depends_on == ("C",)
    assert twin.assets["C"].feedback_dependencies == ("A",)
    assert twin.adjacency() == {"A": set(), "B": set(), "C": set()}


def test_accidental_cycle_is_rejected_even_when_another_feedback_loop_is_declared():
    data = {
        "meta": {"name": "Mixed declared and accidental cycles", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z", "depends_on": ["B"]},
            {
                "id": "B", "type": "PLC", "zone": "Z",
                "depends_on": ["A"], "feedback_dependencies": ["A"],
            },
            {"id": "C", "type": "PLC", "zone": "Z", "depends_on": ["D"]},
            {"id": "D", "type": "PLC", "zone": "Z", "depends_on": ["C"]},
        ],
    }
    with pytest.raises(TwinValidationError, match="undeclared process dependency cycle"):
        DigitalTwin.from_dict(data)


def test_feedback_dependency_must_be_a_declared_dependency_and_close_a_cycle():
    not_declared = {
        "meta": {"name": "Feedback edge not declared", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {
                "id": "A", "type": "PLC", "zone": "Z",
                "depends_on": ["B"], "feedback_dependencies": ["C"],
            },
            {"id": "B", "type": "PLC", "zone": "Z"},
            {"id": "C", "type": "PLC", "zone": "Z"},
        ],
    }
    with pytest.raises(TwinValidationError, match="must also appear in depends_on"):
        DigitalTwin.from_dict(not_declared)

    not_a_cycle = {
        "meta": {"name": "Feedback marker without a cycle", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {
                "id": "A", "type": "PLC", "zone": "Z",
                "depends_on": ["B"], "feedback_dependencies": ["B"],
            },
            {"id": "B", "type": "PLC", "zone": "Z"},
        ],
    }
    with pytest.raises(TwinValidationError, match="does not participate in a directed process cycle"):
        DigitalTwin.from_dict(not_a_cycle)


def test_acyclic_prerequisite_dependency_graph_loads():
    data = {
        "meta": {"name": "Acyclic prerequisites", "simulation": True},
        "zones": [{"id": "Z", "kind": "OT"}],
        "assets": [
            {"id": "A", "type": "PLC", "zone": "Z", "depends_on": ["B"]},
            {"id": "B", "type": "PLC", "zone": "Z", "depends_on": ["C"]},
            {"id": "C", "type": "PLC", "zone": "Z"},
        ],
    }
    twin = DigitalTwin.from_dict(data)
    assert twin.assets["A"].depends_on == ("B",)
    assert twin.assets["B"].depends_on == ("C",)
    assert twin.assets["C"].depends_on == ()


def test_reachability_and_paths(water_twin):
    reachable = water_twin.reachable_from(("IT",))
    assert "PLC-01" in reachable
    assert "SIS-01" in reachable  # via PLC-01 -> SIS-01 connection

    paths = water_twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=3)
    assert paths
    assert paths[0][0] == "EWS-01"
    assert paths[0][-1] == "SIS-01"


def test_blocked_connection_not_traversable():
    twin_def = dict(VALID_TWIN)
    twin_def["connections"] = [
        {"src": "WS", "dst": "PLC", "protocol": "modbus-tcp", "port": 502, "allowed": False}
    ]
    twin = DigitalTwin.from_dict(twin_def)
    assert "PLC" not in twin.reachable_from(("IT",))
    assert twin.paths(from_kinds=("IT",), to_kinds=("OT",)) == []


def test_water_lab_fixture_expected_shape(water_twin):
    summary = water_twin.summary()
    assert summary["assets"] == 7
    assert summary["zones"] == 4
    assert summary["zones_by_kind"]["SAFETY"] == 1


def test_twin_inventory_preserves_catalog_and_hardware_identity():
    twin_data = {
        "meta": {"name": "Identity retention test", "simulation": True},
        "zones": [{"id": "OT", "kind": "OT"}],
        "assets": [{
            "id": "PLC-IDENTITY", "type": "PLC", "zone": "OT",
            "vendor": "Acme", "product": "Controller", "model": "X1",
            "hardware_revision": "B", "catalog_number": "1756-L83E",
            "firmware": "2.4.1", "software_version": "unknown",
        }],
    }
    asset = DigitalTwin.from_dict(twin_data).assets["PLC-IDENTITY"]
    assert asset.catalog_number == "1756-L83E"
    assert asset.hardware_revision == "B"
    assert asset.model == "X1"
    assert asset.firmware == "2.4.1"


def _dense_bipartite_twin(n: int, *, connect_safety: bool) -> DigitalTwin:
    """K_n,n via one zone-level bidirectional connection (+ optional SIS)."""
    assets = ([{"id": f"HMI-{i:02d}", "type": "HMI", "zone": "IT"} for i in range(n)]
              + [{"id": f"PLC-{i:02d}", "type": "PLC", "zone": "OT"} for i in range(n)])
    zones = [{"id": "IT", "kind": "IT"}, {"id": "OT", "kind": "OT"}]
    connections = [
        {"src": "IT", "dst": "OT", "protocol": "modbus-tcp", "port": 502, "allowed": True}
    ]
    if connect_safety:
        assets.append({"id": "AAA-SIS", "type": "SIS", "zone": "SAFETY"})
        zones.append({"id": "SAFETY", "kind": "SAFETY"})
        connections.append(
            {"src": "OT", "dst": "SAFETY", "protocol": "modbus-tcp", "port": 502, "allowed": True}
        )
    return DigitalTwin.from_dict({
        "meta": {"name": "dense bipartite twin", "simulation": True},
        "zones": zones,
        "assets": assets,
        "connections": connections,
    })


def test_paths_with_empty_goal_set_returns_immediately_on_dense_twin():
    # Zone-level connections expand to complete bipartite graphs. A twin that
    # models no asset of the target kind must answer [] without walking that
    # product graph (regression: the walk previously hung unbounded).
    twin = _dense_bipartite_twin(30, connect_safety=False)
    assert twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=5) == []


def test_paths_early_return_skips_adjacency_construction(monkeypatch):
    # Phase 1: an unanswerable query must not even pay the graph-construction
    # cost; adjacency building is skipped entirely when no path can exist.
    import twin.models as models

    twin = _dense_bipartite_twin(30, connect_safety=False)

    def _forbidden(self, allowed_only=True):
        raise AssertionError("adjacency must not be constructed when no path can exist")

    monkeypatch.setattr(models.DigitalTwin, "adjacency", _forbidden)
    assert twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=5) == []
    assert twin.paths(from_kinds=("SAFETY",), to_kinds=("OT",), max_paths=5) == []


def test_adjacency_construction_budget_fails_closed(monkeypatch):
    # Phase 1: graph CONSTRUCTION is budget-bounded. A pathologically dense
    # twin raises TwinComplexityError with an informative message instead of
    # silently consuming unbounded resources.
    import twin.models as models
    from twin.models import TwinComplexityError

    twin = _dense_bipartite_twin(60, connect_safety=False)
    monkeypatch.setattr(models, "_ADJACENCY_EDGE_BUDGET", 100)
    with pytest.raises(TwinComplexityError, match="budget"):
        twin.adjacency()


def test_adjacency_builds_completely_on_large_dense_twin():
    # Regression: a large dense twin (60x60 complete bipartite, bidirectional
    # = 7200 directed edge writes) still builds fully under the default budget.
    twin = _dense_bipartite_twin(60, connect_safety=False)
    graph = twin.adjacency()
    assert sum(len(neighbors) for neighbors in graph.values()) == 2 * 60 * 60
    # paths() over the same graph stays bounded and correct.
    found = twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=3)
    assert len(found) == 3
    assert all(path[0].startswith("HMI-") and path[-1].startswith("PLC-") for path in found)


def test_paths_expansion_budget_exhaustion_raises_not_partial(monkeypatch):
    # Phase 1 (reopened): exhausting the expansion budget must NOT return a
    # partial list that consumers could mistake for the complete enumeration.
    # The failure is deterministic (sorted traversal) and fail-closed.
    twin = _dense_bipartite_twin(3, connect_safety=True)
    monkeypatch.setattr(models, "_PATH_EXPANSION_BUDGET", 5)
    with pytest.raises(TwinComplexityError, match="expansion"):
        twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=50, max_depth=8)


def test_paths_returns_complete_results_when_budget_not_exhausted(monkeypatch):
    # Companion of the fail-closed semantics: with the default budget the
    # same query still returns full, goal-terminated results (consumer
    # compatibility - the list contract is unchanged for well-posed queries).
    twin = _dense_bipartite_twin(3, connect_safety=True)
    found = twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=50, max_depth=8)
    assert len(found) == 50
    assert all(path[-1] == "AAA-SIS" for path in found)


def test_asset_path_between_is_bounded_on_dense_twins():
    # A visited-set BFS bounds the search by graph size: a far destination is
    # answered immediately (the previous trail-based queue enumerated every
    # simple trail before giving up on unreachable targets).
    twin = _dense_bipartite_twin(30, connect_safety=False)
    assert twin.asset_path_between("HMI-00", "PLC-29") == ["HMI-00", "PLC-29"]
    assert twin.asset_path_between("HMI-00", "HMI-29") == ["HMI-00", "PLC-00", "HMI-29"]


# --------------------------------------------------------------------------
# Reopened Phase 1: global input / preprocessing bounds
# --------------------------------------------------------------------------


def test_twin_input_budget_fails_closed(monkeypatch):
    # Global INPUT budget: zones + assets + connections together are bounded
    # at load time, so load/preprocessing work is O(_TWIN_INPUT_BUDGET).
    monkeypatch.setattr(models, "_TWIN_INPUT_BUDGET", 4)
    with pytest.raises(TwinComplexityError, match="entity budget"):
        DigitalTwin.from_dict(VALID_TWIN)  # 2 zones + 2 assets + 1 connection = 5


def test_twin_input_budget_counts_all_entity_classes(monkeypatch):
    # The three entity classes share one budget: growing any single class
    # past it is rejected (no per-class escape hatch).
    monkeypatch.setattr(models, "_TWIN_INPUT_BUDGET", 5)
    DigitalTwin.from_dict(VALID_TWIN)  # boundary: exactly 5 entities is accepted
    over = dict(VALID_TWIN)
    over["connections"] = VALID_TWIN["connections"] + [
        {"src": "PLC", "dst": "WS", "protocol": "modbus-tcp"},
    ]
    with pytest.raises(TwinComplexityError, match="entity budget"):
        DigitalTwin.from_dict(over)


def test_packaged_lab_twins_load_within_default_budgets():
    # Compatibility with every current twin: all packaged lab manifests load
    # and build their adjacency under the DEFAULT budgets.
    labs_dir = Path(__file__).resolve().parent.parent / "twin" / "labs"
    from twin.adapters.yaml_loader import load_twin

    manifests = sorted(labs_dir.glob("*.yaml"))
    assert manifests, "packaged lab manifests must exist"
    for manifest in manifests:
        twin = load_twin(manifest)
        graph = twin.adjacency()
        assert all(aid in graph for aid in twin.assets)


def test_adjacency_resolves_zone_endpoints_once_not_per_connection(monkeypatch):
    # Phase 1 (reopened): the repeated per-connection endpoint expansion was
    # an O(connections x assets) preprocessing cost invisible to every
    # budget. adjacency() must resolve zone endpoints through the single-pass
    # zone index - the per-connection scan helper is never called.
    zones = [{"id": "Z-EMPTY", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}]
    assets = [{"id": f"PLC-{i:03d}", "type": "PLC", "zone": "Z-OT"} for i in range(400)]
    connections = [
        {"src": "Z-EMPTY", "dst": "Z-OT", "protocol": "modbus-tcp"}
        for _ in range(20_000)
    ]
    twin = DigitalTwin.from_dict({
        "meta": {"name": "empty-source twin", "simulation": True},
        "zones": zones,
        "assets": assets,
        "connections": connections,
    })

    def _forbidden(self, endpoint):
        raise AssertionError("per-connection endpoint scans must not happen")

    monkeypatch.setattr(models.DigitalTwin, "_endpoint_assets", _forbidden)
    graph = twin.adjacency()
    # The empty source zone expands to nothing: a well-formed graph with zero
    # edges, computed in O(assets + connections).
    assert all(not neighbors for neighbors in graph.values())


def test_zero_expansion_connections_stay_within_edge_budget(monkeypatch):
    # Budgets compose: connections whose endpoint zones expand to nothing
    # are not charged to the edge budget (they are bounded by the input
    # budget instead), so a tiny edge budget must not reject them.
    zones = [{"id": "Z-EMPTY", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}]
    assets = [{"id": f"PLC-{i:03d}", "type": "PLC", "zone": "Z-OT"} for i in range(50)]
    connections = [
        {"src": "Z-EMPTY", "dst": "Z-OT", "protocol": "modbus-tcp"}
        for _ in range(2_000)
    ]
    twin = DigitalTwin.from_dict({
        "meta": {"name": "zero-expansion twin", "simulation": True},
        "zones": zones,
        "assets": assets,
        "connections": connections,
    })
    monkeypatch.setattr(models, "_ADJACENCY_EDGE_BUDGET", 10)
    graph = twin.adjacency()
    assert all(not neighbors for neighbors in graph.values())


# --------------------------------------------------------------------------
# Reopened Phase 1: depth caps, recursion and explicit argument validation
# --------------------------------------------------------------------------


def _chain_twin_with_far_goal(n: int) -> DigitalTwin:
    """A single IT workstation chained to n-1 OT assets, SIS at the FAR end.

    Enumerating IT->SAFETY on this twin makes the DFS recurse one frame per
    hop; with an unbounded depth parameter that used to crash with
    RecursionError BEFORE the expansion budget could fire. Only ONE asset
    lives in the IT zone so the walk is a single bounded traversal.
    """
    assets = [{"id": "WS-000", "type": "WORKSTATION", "zone": "Z-IT"}]
    assets += [{"id": f"WS-{i:03d}", "type": "PLC", "zone": "Z-OT"} for i in range(1, n)]
    assets.append({"id": "AAA-SIS", "type": "SIS", "zone": "Z-SAFETY"})
    connections = [
        {"src": f"WS-{i:03d}", "dst": f"WS-{i + 1:03d}", "protocol": "tcp"}
        for i in range(n - 1)
    ]
    connections.append({"src": f"WS-{n - 1:03d}", "dst": "AAA-SIS", "protocol": "tcp"})
    return DigitalTwin.from_dict({
        "meta": {"name": "chain twin", "simulation": True},
        "zones": [
            {"id": "Z-IT", "kind": "IT"},
            {"id": "Z-OT", "kind": "OT"},
            {"id": "Z-SAFETY", "kind": "SAFETY"},
        ],
        "assets": assets,
        "connections": connections,
    })


def test_paths_rejects_depth_above_hard_cap():
    # Explicit rejection, never a silent clamp and never a RecursionError.
    twin = _dense_bipartite_twin(3, connect_safety=False)
    with pytest.raises(ValueError, match="hard cap"):
        twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_depth=models._PATH_DEPTH_CAP + 1)


def test_paths_rejects_invalid_budget_arguments():
    twin = _dense_bipartite_twin(3, connect_safety=False)
    with pytest.raises(ValueError, match="max_paths"):
        twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=0)
    with pytest.raises(ValueError, match="max_paths"):
        twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=-5)
    with pytest.raises(ValueError, match="max_depth"):
        twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_depth=0)


def test_long_chain_depth_capped_no_recursion_error():
    # Regression for the RecursionError crash: 2000-asset chain, goal at the
    # far end, unbounded depth. The depth cap rejects the query outright.
    # Within the cap the DFS recursion is bounded by the cap, not by the twin
    # size: the goal is 2000 hops away, so nothing is found within 64 hops
    # and the well-posed query returns an honest empty list (no crash, no
    # partial-looking result).
    twin = _chain_twin_with_far_goal(2000)
    with pytest.raises(ValueError, match="hard cap"):
        twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=10, max_depth=10_000)
    assert twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=10, max_depth=64) == []


def test_long_chain_budget_exhaustion_raises_not_partial(monkeypatch):
    # The same well-posed query with a tiny expansion budget fails CLOSED
    # with a deterministic error - never a partial or misleadingly-empty
    # result that a consumer could read as "no path exists".
    twin = _chain_twin_with_far_goal(2000)
    monkeypatch.setattr(models, "_PATH_EXPANSION_BUDGET", 32)
    with pytest.raises(TwinComplexityError, match="expansion"):
        twin.paths(from_kinds=("IT",), to_kinds=("SAFETY",), max_paths=10, max_depth=64)


def test_asset_path_between_rejects_nonpositive_depth():
    twin = _dense_bipartite_twin(3, connect_safety=False)
    with pytest.raises(ValueError, match="max_depth"):
        twin.asset_path_between("HMI-00", "PLC-00", max_depth=0)


# ---------------------------------------------------------------------------
# Phase 4: optional asset role, process context, criticality and deployment
# generation. These fields are additive: legacy manifests remain loadable.
# ---------------------------------------------------------------------------


def _phase4_twin(asset: dict) -> dict:
    return {
        "meta": {"name": "Phase 4 context test", "simulation": True},
        "zones": [{"id": "Z-OT", "kind": "OT"}],
        "assets": [{**asset, "zone": "Z-OT"}],
    }


def test_phase4_context_is_optional_for_existing_manifest_shapes():
    twin = DigitalTwin.from_dict(VALID_TWIN)
    asset = twin.assets["PLC"]

    assert asset.role == "unknown"
    assert asset.process_function is None
    assert asset.criticality is None
    assert asset.operating_limits == ()
    assert asset.deployment_generation == "unknown"
    assert asset.deployment_generation_basis == "unknown"
    assert asset.depends_on == ()


def test_asset_role_vocabulary_and_asset_type_compatibility_are_enforced():
    bad_role = _phase4_twin({"id": "A", "type": "PLC", "role": "operator"})
    with pytest.raises(TwinValidationError, match="role must be one of"):
        DigitalTwin.from_dict(bad_role)

    mismatch = _phase4_twin({"id": "A", "type": "PLC", "role": "process_sensor"})
    with pytest.raises(TwinValidationError, match="inconsistent with asset type 'PLC'"):
        DigitalTwin.from_dict(mismatch)

    valid = _phase4_twin({"id": "A", "type": "SENSOR", "role": "process_sensor"})
    assert DigitalTwin.from_dict(valid).assets["A"].role == "process_sensor"


def test_process_function_requires_explicit_area_function_and_description():
    valid = {
        "process_area": "raw_water_intake",
        "function": "measure_intake_flow",
        "description": "Provides the modeled intake measurement.",
        "inputs": ["raw_water"],
        "outputs": ["flow_rate"],
        "basis": "modeled",
    }
    data = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "process_function": valid,
    })
    asset = DigitalTwin.from_dict(data).assets["FLOW-01"]
    assert asset.process_function is not None
    assert asset.process_function.function == "measure_intake_flow"
    assert asset.process_function.basis == "modeled"

    missing = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "process_function": {
            "process_area": "raw_water_intake",
            "basis": "modeled",
        },
    })
    with pytest.raises(TwinValidationError, match="process_function.function"):
        DigitalTwin.from_dict(missing)

    missing_basis = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "process_function": {
            "process_area": "raw_water_intake",
            "function": "measure_intake_flow",
            "description": "Function basis omitted.",
        },
    })
    with pytest.raises(TwinValidationError, match="basis: is required"):
        DigitalTwin.from_dict(missing_basis)

    unknown_field = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "process_function": {**valid, "source_url": "https://invalid.example/"},
    })
    with pytest.raises(TwinValidationError, match="unknown fields"):
        DigitalTwin.from_dict(unknown_field)


def test_criticality_is_contextual_and_never_accepts_a_universal_score():
    criticality = {
        "level": "high",
        "basis": "modeled",
        "rationale": "The synthetic process depends on the modeled measurement.",
        "consequence_of_loss": "The modeled loop would lose its measurement input.",
        "impact_dimensions": ["availability", "quality"],
    }
    data = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "criticality": criticality,
    })
    asset = DigitalTwin.from_dict(data).assets["FLOW-01"]
    assert asset.criticality is not None
    assert asset.criticality.level == "high"
    assert asset.criticality.basis == "modeled"
    assert asset.criticality.consequence_of_loss.startswith("The modeled loop")

    scored = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "criticality": {**criticality, "score": 92},
    })
    with pytest.raises(TwinValidationError, match="unknown fields"):
        DigitalTwin.from_dict(scored)

    ungrounded = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "criticality": {
            "level": "critical", "basis": "unknown",
            "rationale": "Not assessed.",
        },
    })
    with pytest.raises(TwinValidationError, match="known level requires basis"):
        DigitalTwin.from_dict(ungrounded)


def test_operating_limits_require_units_valid_bounds_and_explicit_basis():
    valid = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "operating_limits": [{
            "parameter": "flow_rate", "minimum": 10, "maximum": 300,
            "unit": "m3/h", "basis": "modeled",
        }],
    })
    limit = DigitalTwin.from_dict(valid).assets["FLOW-01"].operating_limits[0]
    assert (limit.minimum, limit.maximum, limit.unit, limit.basis) == (
        10.0, 300.0, "m3/h", "modeled",
    )

    reversed_range = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "operating_limits": [{
            "parameter": "flow_rate", "minimum": 300, "maximum": 10,
            "unit": "m3/h", "basis": "modeled",
        }],
    })
    with pytest.raises(TwinValidationError, match="minimum cannot exceed maximum"):
        DigitalTwin.from_dict(reversed_range)

    missing_unit = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "operating_limits": [{
            "parameter": "flow_rate", "minimum": 10, "maximum": 300,
            "unit": "UNKNOWN", "basis": "modeled",
        }],
    })
    with pytest.raises(TwinValidationError, match="requires a known unit"):
        DigitalTwin.from_dict(missing_unit)

    invalid_number = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "operating_limits": [{
            "parameter": "flow_rate", "minimum": True, "maximum": 300,
            "unit": "m3/h", "basis": "modeled",
        }],
    })
    with pytest.raises(TwinValidationError, match="must be a finite number or null"):
        DigitalTwin.from_dict(invalid_number)

    duplicate = _phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
        "operating_limits": [
            {"parameter": "flow_rate", "minimum": 1, "unit": "m3/h", "basis": "modeled"},
            {"parameter": "FLOW_RATE", "maximum": 5, "unit": "m3/h", "basis": "modeled"},
        ],
    })
    with pytest.raises(TwinValidationError, match="duplicate operating limit parameter"):
        DigitalTwin.from_dict(duplicate)


def test_deployment_generation_is_site_declared_and_requires_its_basis():
    data = _phase4_twin({
        "id": "PLC-LEGACY", "type": "PLC", "role": "process_controller",
        "deployment_generation": "legacy",
        "deployment_generation_basis": "modeled",
        "deployment_generation_rationale": "Assigned to the site's first fictional rollout.",
    })
    asset = DigitalTwin.from_dict(data).assets["PLC-LEGACY"]
    assert asset.deployment_generation == "legacy"
    assert asset.deployment_generation_basis == "modeled"

    no_rationale = _phase4_twin({
        "id": "PLC-LEGACY", "type": "PLC", "role": "process_controller",
        "deployment_generation": "legacy",
        "deployment_generation_basis": "modeled",
    })
    with pytest.raises(TwinValidationError, match="requires basis 'modeled' or 'inferred'"):
        DigitalTwin.from_dict(no_rationale)

    no_basis = _phase4_twin({
        "id": "PLC-LEGACY", "type": "PLC", "role": "process_controller",
        "deployment_generation": "legacy",
    })
    with pytest.raises(TwinValidationError, match="requires basis 'modeled' or 'inferred'"):
        DigitalTwin.from_dict(no_basis)


def test_asset_context_quality_rules_report_missing_and_inferred_fields():
    missing = DigitalTwin.from_dict(_phase4_twin({
        "id": "FLOW-01", "type": "SENSOR", "role": "process_sensor",
    }))
    missing_codes = {issue.code for issue in missing.quality_issues()}
    assert {
        "PROCESS_FUNCTION_MISSING",
        "CRITICALITY_UNASSESSED",
        "OPERATING_LIMITS_MISSING",
        "DEPLOYMENT_GENERATION_UNKNOWN",
    } <= missing_codes

    role_unknown = DigitalTwin.from_dict(_phase4_twin({
        "id": "UNKNOWN-ROLE", "type": "PLC",
    }))
    assert "ASSET_ROLE_UNKNOWN" in {
        issue.code for issue in role_unknown.quality_issues()
    }

    inferred = DigitalTwin.from_dict(_phase4_twin({
        "id": "FLOW-02", "type": "SENSOR", "role": "process_sensor",
        "vendor": "UNKNOWN", "model": "UNKNOWN", "firmware": "UNKNOWN",
        "software_version": "UNKNOWN",
        "deployment_generation": "transitional",
        "deployment_generation_basis": "inferred",
        "deployment_generation_rationale": "Inferred site cohort; exact rollout record is absent.",
        "process_function": {
            "process_area": "intake", "function": "measure_flow",
            "description": "Inferred function from the synthetic scenario.",
            "basis": "inferred",
        },
        "criticality": {
            "level": "moderate", "basis": "inferred",
            "rationale": "Inferred from the declared modeled dependency.",
            "consequence_of_loss": "The inferred function may become unavailable.",
        },
        "operating_limits": [{
            "parameter": "flow_rate", "minimum": 0, "maximum": 100,
            "unit": "m3/h", "basis": "inferred",
        }],
    }))
    inferred_codes = {issue.code for issue in inferred.quality_issues()}
    assert {
        "PROCESS_FUNCTION_INFERRED",
        "CRITICALITY_INFERRED",
        "OPERATING_LIMIT_INFERRED",
        "DEPLOYMENT_GENERATION_INFERRED",
        "VERSION_EVIDENCE_UNKNOWN",
    } <= inferred_codes
    assert all(issue.severity == "WARNING" for issue in inferred.quality_issues())


def test_hostnames_protocols_and_ports_do_not_infer_generation_or_firmware():
    twin = DigitalTwin.from_dict(_phase4_twin({
        "id": "LEGACY-PLC-502", "name": "Legacy PLC", "type": "PLC",
        "role": "process_controller", "vendor": "UNKNOWN", "model": "UNKNOWN",
        "firmware": "UNKNOWN", "software_version": "UNKNOWN",
        "protocols": ["modbus-tcp"],
        "services": [{"protocol": "modbus-tcp", "port": 502}],
    }))
    asset = twin.assets["LEGACY-PLC-502"]
    assert asset.deployment_generation == "unknown"
    assert asset.firmware == "UNKNOWN"
    assert asset.software_version == "UNKNOWN"
    assert asset.model == "UNKNOWN"


def test_multi_generation_fixture_keeps_cohorts_as_distinct_assets_and_labels_context():
    from twin.adapters.yaml_loader import load_twin

    fixture = Path(__file__).resolve().parent.parent / "twin" / "labs" / (
        "multi_generation_water_plant_lab.yaml"
    )
    twin = load_twin(fixture)

    legacy = twin.assets["LEGACY-PLC-01"]
    modern = twin.assets["MODERN-PLC-01"]
    assert legacy.id != modern.id
    assert legacy.deployment_generation == "legacy"
    assert modern.deployment_generation == "modern"
    assert legacy.deployment_generation_basis == "modeled"
    assert modern.deployment_generation_basis == "modeled"
    assert legacy.firmware == "UNKNOWN"
    assert modern.firmware == "UNKNOWN"
    assert legacy.software_version == "UNKNOWN"
    assert modern.software_version == "UNKNOWN"
    assert legacy.model == "UNKNOWN"
    assert modern.model == "UNKNOWN"
    assert legacy.process_function is not None
    assert modern.process_function is not None
    assert legacy.process_function.basis == "modeled"
    assert modern.process_function.basis == "modeled"
    assert legacy.criticality is not None
    assert modern.criticality is not None
    assert legacy.criticality.basis == "modeled"
    assert modern.criticality.basis == "modeled"
    assert legacy.criticality.consequence_of_loss
    assert modern.criticality.consequence_of_loss
    assert legacy.operating_limits[0].basis == "modeled"
    assert modern.operating_limits[0].basis == "modeled"

    historian = twin.assets["PROCESS-HIST-01"]
    # #133: depends_on names the actual producers of the declared inputs
    # (intake_flow_rate comes from LEGACY-FLOW-01, process_ph from
    # MODERN-PH-01), not just same-cell controllers.
    assert historian.depends_on == ("LEGACY-FLOW-01", "MODERN-PH-01")
    assert "VERSION_EVIDENCE_UNKNOWN" in {
        issue.code for issue in twin.quality_issues()
    }


def test_phase4_process_dependencies_remain_separate_from_network_connections():
    from twin.adapters.yaml_loader import load_twin
    from twin.strict_yaml import load_yaml_text

    fixture = Path(__file__).resolve().parent.parent / "twin" / "labs" / (
        "multi_generation_water_plant_lab.yaml"
    )
    data = load_yaml_text(fixture.read_text(encoding="utf-8"))
    data["connections"] = []
    twin = DigitalTwin.from_dict(data)

    historian = twin.assets["PROCESS-HIST-01"]
    # #133: depends_on names the actual producers of the declared inputs
    # (intake_flow_rate comes from LEGACY-FLOW-01, process_ph from
    # MODERN-PH-01), not just same-cell controllers.
    assert historian.depends_on == ("LEGACY-FLOW-01", "MODERN-PH-01")
    assert all(not neighbours for neighbours in twin.adjacency().values())
    assert load_twin(fixture).assets["PROCESS-HIST-01"].depends_on == historian.depends_on


def test_strict_loader_rejects_connection_with_undeclared_protocol():
    """#133: a file-loaded twin cannot assert a protocol an endpoint never
    declares — the model would describe a network that cannot exist."""
    twin_def = {
        "meta": {"name": "Undeclared protocol", "simulation": True},
        "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
        "assets": [
            {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT", "services": []},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT",
             "services": [{"protocol": "modbus-tcp", "port": 502,
                           "direction": "listens"}]},
        ],
        "connections": [{"src": "WS", "dst": "PLC", "protocol": "modbus-tcp",
                          "port": 502}],
    }
    # In-memory synthetic graphs stay accepted (documented opt-out), but the
    # file loader path rejects the undeclared client side.
    DigitalTwin.from_dict(twin_def)
    with pytest.raises(TwinValidationError, match="'WS' declares no"):
        load_twin_from_dict(twin_def, source="bad.yaml")


def test_strict_loader_rejects_destination_without_listening_service():
    """The ControlLogix case: a destination that does not expose the protocol
    the connection asserts is rejected with the declared services named."""
    twin_def = {
        "meta": {"name": "Destination mismatch", "simulation": True},
        "zones": [{"id": "Z-OT", "kind": "OT"}],
        "assets": [
            {"id": "M340", "type": "PLC", "zone": "Z-OT",
             "services": [{"protocol": "modbus-tcp", "port": 502,
                           "direction": "listens"},
                          {"protocol": "modbus-tcp", "port": 502,
                           "direction": "connects"}]},
            {"id": "L5X", "type": "PLC", "zone": "Z-OT",
             "services": [{"protocol": "ethernet-ip", "port": 44818,
                           "direction": "listens"}]},
        ],
        "connections": [{"src": "M340", "dst": "L5X", "protocol": "modbus-tcp",
                          "port": 502}],
    }
    with pytest.raises(TwinValidationError, match="'L5X' declares no"):
        load_twin_from_dict(twin_def, source="bad.yaml")


def test_strict_loader_accepts_declared_and_rejects_port_mismatch():
    twin_def = {
        "meta": {"name": "Direction agreement", "simulation": True},
        "zones": [{"id": "Z-OT", "kind": "OT"}],
        "assets": [
            {"id": "CLIENT", "type": "HMI", "zone": "Z-OT",
             "services": [{"protocol": "modbus-tcp", "port": 502,
                           "direction": "connects"}]},
            {"id": "SERVER", "type": "PLC", "zone": "Z-OT",
             "services": [{"protocol": "modbus-tcp", "port": 502,
                           "direction": "listens"}]},
        ],
        "connections": [{"src": "CLIENT", "dst": "SERVER", "protocol": "modbus-tcp",
                          "port": 502}],
    }
    twin = load_twin_from_dict(twin_def)
    assert len(twin.connections) == 1

    wrong_port = {
        **twin_def,
        "connections": [{"src": "CLIENT", "dst": "SERVER", "protocol": "modbus-tcp",
                          "port": 1502}],
    }
    with pytest.raises(TwinValidationError, match="'CLIENT' declares no"):
        load_twin_from_dict(wrong_port)


def test_strict_loader_exempts_zone_endpoints_from_service_checks():
    """Zone endpoints carry no service declarations; the direction check
    applies to asset endpoints only."""
    twin_def = {
        "meta": {"name": "Zone-level path", "simulation": True},
        "zones": [{"id": "Z-IT", "kind": "IT"}, {"id": "Z-OT", "kind": "OT"}],
        "assets": [
            {"id": "HMI", "type": "HMI", "zone": "Z-IT"},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT"},
        ],
        "connections": [{"src": "Z-IT", "dst": "Z-OT", "protocol": "modbus-tcp",
                          "port": 502}],
    }
    twin = load_twin_from_dict(twin_def)
    assert len(twin.connections) == 1


def test_process_inputs_must_be_sourced_from_declared_dependencies():
    """#133 deliverable 3: an input signal another asset produces must be
    sourced from a declared depends_on provider; ambient inputs stay exempt."""
    def twin_def(hmi_depends):
        return {
            "meta": {"name": "Process sourcing", "simulation": True},
            "zones": [{"id": "Z-OT", "kind": "OT"}],
            "assets": [
                {"id": "SENSOR", "type": "SENSOR", "zone": "Z-OT",
                 "process_function": {
                     "process_area": "intake", "function": "measure_flow",
                     "description": "Models the intake measurement.",
                     "inputs": ["raw_water_flow"],
                     "outputs": ["intake_flow_rate"], "basis": "modeled"}},
                {"id": "PLC", "type": "PLC", "zone": "Z-OT",
                 "depends_on": ["SENSOR"],
                 "process_function": {
                     "process_area": "intake", "function": "regulate",
                     "description": "Models the intake regulation.",
                     "inputs": ["intake_flow_rate", "operator_enable"],
                     "outputs": ["pump_command"], "basis": "modeled"}},
                {"id": "HMI", "type": "HMI", "zone": "Z-OT",
                 "depends_on": hmi_depends,
                 "process_function": {
                     "process_area": "intake", "function": "display",
                     "description": "Models the operator display.",
                     "inputs": ["pump_command"],
                     "outputs": ["status_display"], "basis": "modeled"}},
            ],
        }

    good = load_twin_from_dict(twin_def(["PLC"]))
    assert len(good.assets) == 3

    missing = twin_def([])
    with pytest.raises(TwinValidationError,
                       match="'pump_command' is produced by .*'PLC'.*depends_on"):
        load_twin_from_dict(missing)


def test_packaged_labs_keep_protocol_direction_agreement():
    """Every packaged lab twin passes the strict endpoint-service check."""
    labs_dir = Path(__file__).resolve().parent.parent / "twin" / "labs"
    manifests = sorted(labs_dir.glob("*.yaml"))
    assert len(manifests) >= 6
    for manifest in manifests:
        twin = load_twin(manifest)  # strict enforcement happens inside
        # and each asset-to-asset connection is fully declared
        for conn in twin.connections:
            for endpoint, role in ((conn.src, "connects"), (conn.dst, "listens")):
                asset = twin.assets.get(endpoint)
                if asset is None:
                    continue
                assert any(
                    svc.protocol == conn.protocol and svc.direction == role
                    and (conn.port is None or svc.port == conn.port)
                    for svc in asset.services
                ), (manifest.name, conn.render(), endpoint, role)
