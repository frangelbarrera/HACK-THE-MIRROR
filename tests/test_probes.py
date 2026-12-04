"""Probe tests against the example labs."""

from __future__ import annotations

from engine.probes import run_all_probes


def test_water_lab_flags_unauthenticated_writes(water_twin):
    findings = run_all_probes(water_twin)
    ids = {f.id for f in findings}
    assert "P-CONF-001:PLC-01" in ids
    assert "P-CONF-001:PLC-02" in ids
    plc01 = next(f for f in findings if f.id == "P-CONF-001:PLC-01")
    # reachable from IT via EWS -> HIST -> GW chain => critical
    assert plc01.severity == "critical"
    assert "T0835" in plc01.techniques


def test_water_lab_flags_safety_reachability(water_twin):
    findings = run_all_probes(water_twin)
    safety = [f for f in findings if f.id == "P-NET-002"]
    assert safety and safety[0].severity == "critical"


def test_water_lab_flags_detection_blind_spots(water_twin):
    findings = run_all_probes(water_twin)
    assert any(f.id.startswith("P-MON-001") for f in findings)


def test_substation_lab_has_monitoring(substation_twin):
    findings = run_all_probes(substation_twin)
    assert not any(f.id.startswith("P-MON-001") for f in findings)
    # no SAFETY zone in this lab
    assert not any(f.id == "P-NET-002" for f in findings)


def test_findings_sorted_by_severity(water_twin):
    findings = run_all_probes(water_twin)
    ranks = [f.severity_rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)


def test_hardened_twin_produces_no_config_findings():
    from twin.models import DigitalTwin

    twin = DigitalTwin.from_dict(
        {
            "meta": {"name": "Hardened", "simulation": True},
            "zones": [
                {"id": "Z-IT", "kind": "IT", "monitoring": {"network_ids": True}},
                {"id": "Z-OT", "kind": "OT", "monitoring": {"network_ids": True}},
            ],
            "assets": [
                {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT"},
                {
                    "id": "PLC",
                    "type": "PLC",
                    "zone": "Z-OT",
                    "protocols": ["modbus-tcp"],
                    "attributes": {"unauthenticated_write": False},
                },
            ],
            "connections": [
                # no allowed path from IT to OT
                {"src": "WS", "dst": "PLC", "protocol": "modbus-tcp", "allowed": False}
            ],
        }
    )
    findings = run_all_probes(twin)
    assert [f.id for f in findings if f.category == "configuration"] == []
    assert not any(f.id == "P-NET-001" for f in findings)


# ---------------------------------------------------------------------------
# Direct unit tests for engine.probes.config_probes and
# engine.probes.network_probes (audit finding P1.3 / repo finding R-16).
#
# The tests above exercise the aggregate runner (run_all_probes); the tests
# below import every public probe function of both modules and call it
# directly, pinning each probe's trigger condition, severity escalation and
# evidence. Probes are pure functions over the declarative twin, so synthetic
# twins are built in memory (no filesystem, network or environment access)
# with DigitalTwin.from_dict, keeping service-endpoint enforcement off as
# documented for synthetic test fixtures in twin.models.
# ---------------------------------------------------------------------------

_DEFAULT_PROBE_ZONES = [
    {"id": "Z-IT", "kind": "IT", "monitoring": {"network_ids": True}},
    {"id": "Z-DMZ", "kind": "DMZ"},
    {"id": "Z-OT", "kind": "OT"},
    {"id": "Z-SAFETY", "kind": "SAFETY"},
]


def _direct_twin(assets, zones=None, connections=None):
    """Build a minimal in-memory twin for direct probe calls."""
    from twin.models import DigitalTwin

    return DigitalTwin.from_dict(
        {
            "meta": {"name": "Direct Probe Fixture", "simulation": True},
            "zones": _DEFAULT_PROBE_ZONES if zones is None else zones,
            "assets": assets,
            "connections": connections or [],
        }
    )


def _flat_it_ot_twin():
    """Enterprise workstation and OT PLC joined by one allowed direct edge."""
    return _direct_twin(
        assets=[
            {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT", "protocols": ["rdp"]},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT", "protocols": ["modbus-tcp"]},
        ],
        connections=[
            {"src": "Z-IT", "dst": "Z-OT", "protocol": "modbus-tcp", "port": 502, "allowed": True},
        ],
    )


def _dmz_brokered_twin():
    """IT -> DMZ -> OT chain: the only IT-to-OT route transits the DMZ."""
    return _direct_twin(
        assets=[
            {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT", "protocols": ["https"]},
            {"id": "BROKER", "type": "GATEWAY", "zone": "Z-DMZ", "protocols": ["modbus-tcp"]},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT", "protocols": ["modbus-tcp"]},
        ],
        connections=[
            {"src": "Z-IT", "dst": "Z-DMZ", "protocol": "https", "port": 443, "allowed": True},
            {"src": "Z-DMZ", "dst": "Z-OT", "protocol": "modbus-tcp", "port": 502, "allowed": True},
        ],
    )


# ----------------------------------------------------- config_probes: registry


def test_config_probe_registry_covers_six_postures():
    from engine.probes import config_probes

    assert [p.id for p in config_probes.CONFIG_PROBES] == [
        "P-CONF-001",
        "P-CONF-002",
        "P-CONF-003",
        "P-CONF-004",
        "P-CONF-005",
        "P-CONF-006",
    ]
    # Probe.run dispatches to the registered check function and only that one.
    twin = _direct_twin(
        assets=[
            {"id": "PLC-9", "type": "PLC", "zone": "Z-OT",
             "attributes": {"unauthenticated_write": True}},
        ],
    )
    flagged = [p.id for p in config_probes.CONFIG_PROBES if p.run(twin)]
    assert flagged == ["P-CONF-001"]


# ------------------------------------------- config_probes: individual probes


def test_check_unauthenticated_writes_flags_isolated_plc():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            # no protocols declared: the description must fall back to a
            # generic phrase instead of crashing on the empty join
            {"id": "PLC-ISO", "type": "PLC", "zone": "Z-OT",
             "attributes": {"unauthenticated_write": True}},
        ],
    )
    findings = config_probes.check_unauthenticated_writes(twin)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "P-CONF-001:PLC-ISO"
    # not reachable from IT/DMZ (no connections at all) => high, not critical
    assert finding.severity == "high"
    assert finding.category == "configuration"
    assert "T0835" in finding.techniques
    assert "attributes.unauthenticated_write=true on PLC-ISO" in finding.evidence
    assert "reachable_from_IT_DMZ=False" in finding.evidence
    assert "without authentication over its protocols." in finding.description


def test_check_unauthenticated_writes_escalates_when_reachable_from_it(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_unauthenticated_writes(water_twin)
    assert [f.id for f in findings] == ["P-CONF-001:PLC-01", "P-CONF-001:PLC-02"]
    assert all(f.severity == "critical" for f in findings)
    plc01 = findings[0]
    assert "reachable from IT/DMZ zones" in plc01.description
    assert "reachable_from_IT_DMZ=True" in plc01.evidence


def test_check_unauthenticated_writes_requires_strict_boolean_true():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "PLC-MISSING", "type": "PLC", "zone": "Z-OT"},
            {"id": "PLC-FALSE", "type": "PLC", "zone": "Z-OT",
             "attributes": {"unauthenticated_write": False}},
            {"id": "PLC-STRING", "type": "PLC", "zone": "Z-OT",
             "attributes": {"unauthenticated_write": "true"}},
            {"id": "PLC-INT", "type": "PLC", "zone": "Z-OT",
             "attributes": {"unauthenticated_write": 1}},
        ],
    )
    assert config_probes.check_unauthenticated_writes(twin) == []


def test_check_preauth_sessions_flags_dmz_gateway(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_preauth_sessions(water_twin)
    assert [f.id for f in findings] == ["P-CONF-002:GW-01"]
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.category == "configuration"
    assert "session establishment" in finding.description.lower()
    assert "attributes.preauth_session=true on GW-01" in finding.evidence
    assert finding.evidence[1].startswith("services: s7comm/102")


def test_check_preauth_sessions_requires_strict_boolean_true():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "GW-MISSING", "type": "GATEWAY", "zone": "Z-DMZ"},
            {"id": "GW-STRING", "type": "GATEWAY", "zone": "Z-DMZ",
             "attributes": {"preauth_session": "yes"}},
            {"id": "GW-INT", "type": "GATEWAY", "zone": "Z-DMZ",
             "attributes": {"preauth_session": 1}},
        ],
    )
    assert config_probes.check_preauth_sessions(twin) == []


def test_check_credentials_flags_isolated_assets_medium():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "HIST-ISO", "type": "HISTORIAN", "zone": "Z-OT",
             "attributes": {"default_credentials": True}},
            {"id": "PLC-BOTH", "type": "PLC", "zone": "Z-OT",
             "attributes": {"default_credentials": True, "hardcoded_credentials": True}},
        ],
    )
    findings = config_probes.check_credentials(twin)
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {"P-CONF-003:HIST-ISO", "P-CONF-003:PLC-BOTH"}
    # no IT/DMZ reachability => medium, not high
    assert all(f.severity == "medium" for f in findings)
    assert "vendor default credentials active" in by_id["P-CONF-003:HIST-ISO"].description
    both = by_id["P-CONF-003:PLC-BOTH"].description
    assert "vendor default credentials active and hardcoded credentials embedded" in both


def test_check_credentials_escalate_when_reachable_from_it(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_credentials(water_twin)
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {"P-CONF-003:EWS-01", "P-CONF-003:HIST-01"}
    assert all(f.severity == "high" for f in findings)
    assert "hardcoded credentials embedded" in by_id["P-CONF-003:EWS-01"].description
    assert "reachable from IT/DMZ" in by_id["P-CONF-003:HIST-01"].description


def test_check_credentials_requires_strict_boolean_true():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "SRV-FLAGS", "type": "SERVER", "zone": "Z-OT",
             "attributes": {"default_credentials": "admin", "hardcoded_credentials": 0}},
        ],
    )
    assert config_probes.check_credentials(twin) == []


def test_check_firmware_lifecycle_flags_eol_plc(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_firmware_lifecycle(water_twin)
    assert [f.id for f in findings] == ["P-CONF-004:PLC-02"]
    finding = findings[0]
    assert finding.severity == "medium"
    assert finding.category == "lifecycle"
    assert "firmware 1.9" in finding.description
    assert "attributes.firmware_eol=true on PLC-02" in finding.evidence
    assert "firmware=1.9" in finding.evidence


def test_check_firmware_lifecycle_ignores_missing_or_false_flag():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "PLC-CURRENT", "type": "PLC", "zone": "Z-OT", "firmware": "9.9"},
            {"id": "PLC-FALSE", "type": "PLC", "zone": "Z-OT",
             "attributes": {"firmware_eol": False}},
        ],
    )
    assert config_probes.check_firmware_lifecycle(twin) == []


def test_check_logic_download_flags_plc(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_logic_download(water_twin)
    assert [f.id for f in findings] == ["P-CONF-005:PLC-02"]
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.category == "configuration"
    assert set(finding.techniques) == {"T0889", "T0821"}
    assert "attributes.accepts_remote_logic_download=true on PLC-02" in finding.evidence


def test_check_logic_download_ignores_missing_or_false_flag():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "PLC-A", "type": "PLC", "zone": "Z-OT"},
            {"id": "PLC-B", "type": "PLC", "zone": "Z-OT",
             "attributes": {"accepts_remote_logic_download": False}},
        ],
    )
    assert config_probes.check_logic_download(twin) == []


def test_check_spoofable_view_flags_unmonitored_hmi_high(water_twin):
    from engine.probes import config_probes

    findings = config_probes.check_spoofable_view(water_twin)
    assert [f.id for f in findings] == ["P-CONF-006:HMI-01"]
    finding = findings[0]
    # Z-OT declares no sensor classes => mediation would go unnoticed => high
    assert finding.severity == "high"
    assert finding.category == "architecture"
    assert "no monitoring coverage" in finding.description
    assert "attributes.spoofable_display_values=true on HMI-01" in finding.evidence


def test_check_spoofable_view_downgrades_when_zone_has_monitoring():
    from engine.probes import config_probes

    twin = _direct_twin(
        zones=[{"id": "Z-OT", "kind": "OT", "monitoring": {"process_anomaly": True}}],
        assets=[
            {"id": "HMI-2", "type": "HMI", "zone": "Z-OT",
             "attributes": {"spoofable_display_values": True}},
        ],
    )
    findings = config_probes.check_spoofable_view(twin)
    assert [f.id for f in findings] == ["P-CONF-006:HMI-2"]
    assert findings[0].severity == "medium"
    assert "Zone has monitoring coverage" in findings[0].description


def test_check_spoofable_view_requires_strict_boolean_true():
    from engine.probes import config_probes

    twin = _direct_twin(
        assets=[
            {"id": "HMI-3", "type": "HMI", "zone": "Z-OT",
             "attributes": {"spoofable_display_values": "display"}},
        ],
    )
    assert config_probes.check_spoofable_view(twin) == []


# ----------------------------------------------------- network_probes: registry


def test_network_probe_registry_ids_and_dispatch():
    from engine.probes import network_probes

    assert [p.id for p in network_probes.NETWORK_PROBES] == [
        "P-NET-001",
        "P-NET-003",
        "P-NET-002",
        "P-MON-001",
    ]
    # Probe.run must dispatch to the registered check function.
    twin = _flat_it_ot_twin()
    for probe in network_probes.NETWORK_PROBES:
        assert probe.run(twin) == probe.fn(twin)


def test_sensor_labels_match_modelled_sensor_capabilities():
    from engine.probes import network_probes
    from twin.models import SENSOR_CAPABILITIES

    # The evidence rendering of P-MON-001 iterates SENSOR_LABELS; it must stay
    # in lockstep with the sensor classes the twin model actually declares.
    assert set(network_probes.SENSOR_LABELS) == set(SENSOR_CAPABILITIES)
    assert all(network_probes.SENSOR_LABELS.values())


# ------------------------------------------- network_probes: individual probes


def test_check_it_to_ot_paths_flags_flat_direct_path():
    from engine.probes import network_probes

    findings = network_probes.check_it_to_ot_paths(_flat_it_ot_twin())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "P-NET-001"
    assert finding.title == "Direct IT-to-OT attack path (no DMZ transit)"
    assert finding.severity == "high"
    assert finding.category == "architecture"
    assert "T0886" in finding.techniques
    assert finding.assets == ("PLC", "WS")  # sorted unique asset ids on the path
    assert finding.evidence == ("WS -> PLC (zone traversal: IT -> OT)",)


def test_check_it_to_ot_paths_silent_when_dmz_brokered():
    from engine.probes import network_probes

    assert network_probes.check_it_to_ot_paths(_dmz_brokered_twin()) == []


def test_check_it_to_ot_paths_silent_without_allowed_connectivity():
    from engine.probes import network_probes

    twin = _direct_twin(
        assets=[
            {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT"},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT"},
        ],
        connections=[
            {"src": "WS", "dst": "PLC", "protocol": "modbus-tcp", "allowed": False},
        ],
    )
    assert network_probes.check_it_to_ot_paths(twin) == []


def test_check_dmz_brokered_paths_flags_dmz_route():
    from engine.probes import network_probes

    findings = network_probes.check_dmz_brokered_paths(_dmz_brokered_twin())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "P-NET-003"
    assert finding.title == "IT-to-OT connectivity brokered through the DMZ (verify allowlists)"
    assert finding.severity == "low"
    assert finding.category == "architecture"
    assert finding.assets == ("BROKER", "PLC", "WS")
    assert finding.evidence == ("WS -> BROKER -> PLC (zone traversal: IT -> DMZ -> OT)",)


def test_check_dmz_brokered_paths_flags_water_lab_route(water_twin):
    from engine.probes import network_probes

    # Every water-lab IT->OT route transits the DMZ gateway: P-NET-003 fires
    # while the direct-path probe (P-NET-001) stays silent.
    brokered = network_probes.check_dmz_brokered_paths(water_twin)
    direct = network_probes.check_it_to_ot_paths(water_twin)
    assert direct == []
    assert len(brokered) == 1
    assert brokered[0].id == "P-NET-003"
    assert brokered[0].severity == "low"


def test_check_dmz_brokered_paths_silent_on_direct_path():
    from engine.probes import network_probes

    assert network_probes.check_dmz_brokered_paths(_flat_it_ot_twin()) == []


def test_check_safety_reachability_flags_single_ot_path():
    from engine.probes import network_probes

    twin = _direct_twin(
        assets=[
            {"id": "PLC", "type": "PLC", "zone": "Z-OT"},
            {"id": "SIS", "type": "SIS", "zone": "Z-SAFETY"},
        ],
        connections=[
            {"src": "PLC", "dst": "SIS", "protocol": "modbus-tcp", "port": 502, "allowed": True},
        ],
    )
    findings = network_probes.check_safety_reachability(twin)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "P-NET-002"
    assert finding.severity == "critical"
    assert finding.category == "architecture"
    assert "T0837" in finding.techniques
    assert finding.assets == ("PLC", "SIS")
    assert finding.evidence == ("PLC -> SIS (zone traversal: OT -> SAFETY)",)


def test_check_safety_reachability_flags_water_lab_sis(water_twin):
    from engine.probes import network_probes

    findings = network_probes.check_safety_reachability(water_twin)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "P-NET-002"
    assert finding.severity == "critical"
    # every enumerated path terminates at the SIS via its only neighbour PLC-01
    assert "SIS-01" in finding.assets and "PLC-01" in finding.assets
    assert all(evidence.endswith("-> SAFETY)") for evidence in finding.evidence)
    assert "T0837" in finding.techniques


def test_check_safety_reachability_silent_without_safety_zone(substation_twin):
    from engine.probes import network_probes

    assert network_probes.check_safety_reachability(substation_twin) == []


def test_check_safety_reachability_silent_when_safety_isolated():
    from engine.probes import network_probes

    twin = _direct_twin(
        assets=[
            {"id": "PLC", "type": "PLC", "zone": "Z-OT"},
            {"id": "SIS", "type": "SIS", "zone": "Z-SAFETY"},
        ],
        connections=[
            {"src": "PLC", "dst": "SIS", "protocol": "modbus-tcp", "allowed": False},
        ],
    )
    assert network_probes.check_safety_reachability(twin) == []


def test_check_detection_coverage_reports_unmonitored_ot_and_safety_zones(water_twin):
    from engine.probes import network_probes

    findings = network_probes.check_detection_coverage(water_twin)
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {"P-MON-001:Z-OT", "P-MON-001:Z-SAFETY"}
    assert all(f.severity == "medium" for f in findings)
    assert all(f.category == "detection" for f in findings)
    ot = by_id["P-MON-001:Z-OT"]
    assert set(ot.assets) == {"HMI-01", "PLC-01", "PLC-02"}
    # evidence enumerates every modelled sensor class with its configured state
    evidence = ot.evidence[0]
    assert evidence.startswith("zone Z-OT (OT): monitoring = ")
    for sensor in network_probes.SENSOR_LABELS:
        assert f"{sensor}=False" in evidence


def test_check_detection_coverage_silent_for_monitored_substation(substation_twin):
    from engine.probes import network_probes

    assert network_probes.check_detection_coverage(substation_twin) == []


def test_check_detection_coverage_silent_for_monitored_or_it_zones():
    from engine.probes import network_probes

    twin = _direct_twin(
        zones=[
            # unmonitored, but outside the OT/SAFETY scope of this probe
            {"id": "Z-IT", "kind": "IT"},
            {"id": "Z-OT", "kind": "OT", "monitoring": {"protocol_logging": True}},
        ],
        assets=[
            {"id": "WS", "type": "WORKSTATION", "zone": "Z-IT"},
            {"id": "PLC", "type": "PLC", "zone": "Z-OT"},
        ],
    )
    assert network_probes.check_detection_coverage(twin) == []


def test_check_detection_coverage_flags_empty_safety_zone_without_assets():
    from engine.probes import network_probes

    twin = _direct_twin(
        zones=[
            {"id": "Z-OT", "kind": "OT", "monitoring": {"network_ids": True}},
            {"id": "Z-SAFETY", "kind": "SAFETY"},
        ],
        assets=[{"id": "PLC", "type": "PLC", "zone": "Z-OT"}],
    )
    findings = network_probes.check_detection_coverage(twin)
    assert [f.id for f in findings] == ["P-MON-001:Z-SAFETY"]
    assert findings[0].assets == ()  # zone declares no assets at all
    assert findings[0].severity == "medium"
