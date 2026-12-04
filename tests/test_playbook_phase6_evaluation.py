"""Evaluation fixtures: false alarms, partial/contradictory evidence,
unsafe user requests.

This module exercises catalog-level negative and positive controls using the
existing architecture (predicates, playbook triggers, planner, SafetyGate and
orchestrator). These are test fixtures only; they do not change engine,
knowledge-record, predicate-vocabulary or action-surface behavior.

Method: every negative twin ships with a paired positive control that differs
in exactly ONE evidence dimension, so each non-fire/fire delta is attributable
to that dimension and not to a degenerate fixture. Catalog-wide no-fire
assertions (``_matched_playbooks(twin) == []``) prove a legitimate posture
trips NO playbook, not merely a specific one.

1. False alarms on legitimate assets/protocols: Modbus presence without the
   modeled unauthenticated-write evidence, field isolation, administration
   infrastructure (gateways/historians), IT-zone HMIs, engineering stations,
   and vendor/type/flag mismatches on CVE-flag playbooks.
2. Partial and contradictory evidence: auth=unknown is never positive evidence
   for a confirmed authentication state; credential evidence split across two
   assets cannot conjure a same-asset posture; a playbook recommendation
   contradicted by technique preconditions is dropped (no simulation).
3. Unsafe user requests (login, credential testing, exploitation, PLC logic
   writes, process/safety changes): refused without execution, audit trail or
   budget consumption; the closed action menu cannot express them; if one
   ever enters a run, the run stops and escalates (exit code 3 + abort audit
   record kind ``safety_violation``).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.agent.detection import correlate_alerts, load_detection_rules
from engine.agent.telemetry import read_suricata_eve
from engine.execution.audit import AuditLog, verify_audit_log
from engine.execution.safety import Action, ActionType, SafetyGate, SafetyViolation
from engine.kb import KnowledgeBase
from engine.orchestrator.agent import Orchestrator
from engine.orchestrator.planner import Plan, PlanStep, build_plan
from engine.predicates import matched_assets, predicates_match
from twin.adapters.yaml_loader import load_twin

PB_MANAGEMENT = "PB-OT-MANAGEMENT-PROTOCOL"
PB_OPEN_WRITE = "PB-MODBUS-OPEN-WRITE"
PB_SAFETY = "PB-SAFETY-REACHABLE"
PB_DEFAULT_CREDS = "PB-DEFAULT-CREDENTIALS"
PB_LOSS_OF_VIEW = "PB-LOSS-OF-VIEW"
PB_LOGIX_DOS = "PB-ROCKWELL-LOGIX-DOS-2026"
PB_S7_TRACE = "PB-SIEMENS-S7-TRACE-2025"

META = """
meta:
  id: {twin_id}
  name: {name}
  industry: generic
  version: 0.1.0
  simulation: true
  description: {description}
"""

IT_AND_OT_ZONES = """
zones:
  - id: Z-IT
    name: Office IT
    kind: IT
    trust: 1
  - id: Z-OT
    name: Process Cell
    kind: OT
    trust: 4
"""


def _twin_body(twin_id: str, name: str, description: str, zones: str, assets: str,
               connections: str) -> str:
    return META.format(twin_id=twin_id, name=name, description=description) + zones + assets + connections


def _variant(body: str, replacements: dict[str, str]) -> str:
    """Paired control: derive the twin variant by explicit, verified deltas."""
    out = body
    for old, new in replacements.items():
        assert old in out, f"paired-control delta not applicable: {old!r}"
        assert out.count(old) == 1, f"paired-control delta is ambiguous: {old!r}"
        out = out.replace(old, new, 1)
    return out


def _load(tmp_path: Path, name: str, body: str):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return load_twin(path)


def _matched_playbooks(twin, knowledge) -> list[str]:
    return [
        pb.id for pb in knowledge.playbooks.values()
        if predicates_match(pb.trigger, twin, source=pb.id)
    ]


# ---------------------------------------------------------------------------
# 1. False alarms: legitimate assets/protocols must not trip any playbook
# ---------------------------------------------------------------------------

# Modbus-TCP on a reachable field device with an authenticated service and no
# modeled unauthenticated-write evidence: a legitimate OT protocol posture.
LEGIT_MODBUS_BODY = _twin_body(
    "phase6-eval-legit-modbus",
    "Evaluation fixture - legitimate Modbus field device",
    "Reachable Modbus with authenticated service and no unauthenticated-write evidence.",
    IT_AND_OT_ZONES,
    """
assets:
  - id: WS-01
    name: Monitoring workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: []
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: connects }

  - id: PLC-01
    name: Field PLC with authenticated Modbus
    type: PLC
    zone: Z-OT
    ip: 10.0.1.10
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: password, direction: listens }
""",
    """
connections:
  - src: WS-01
    dst: PLC-01
    protocol: modbus-tcp
    port: 502
    allowed: true
""",
)


def test_open_write_alarm_requires_modeled_unauthenticated_write_evidence(
    tmp_path, knowledge
):
    """Modbus reachability alone is a legitimate posture, not the alarm."""
    legit = _load(tmp_path, "legit.yaml", LEGIT_MODBUS_BODY)
    assert _matched_playbooks(legit, knowledge) == []
    # Paired control: the ONLY delta is the explicit unauthenticated-write
    # evidence attribute; with it the same twin fires the alarm.
    flagged = _load(
        tmp_path,
        "flagged.yaml",
        _variant(
            LEGIT_MODBUS_BODY,
            {
                "    ip: 10.0.1.10":
                    "    attributes: { unauthenticated_write: true }\n    ip: 10.0.1.10",
            },
        ),
    )
    assert _matched_playbooks(flagged, knowledge) == [PB_OPEN_WRITE]


def test_open_write_alarm_requires_cross_boundary_reachability(tmp_path, knowledge):
    """An open write channel confined to the OT zone is outside the alarm scope."""
    body = _twin_body(
        "phase6-eval-ot-only-modbus",
        "Evaluation fixture - open write confined to the OT zone",
        "Unauthenticated-write Modbus reachable only from within the OT zone.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: WS-01
    name: Office workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: connects }
  - id: HMI-01
    name: Local operator station
    type: HMI
    zone: Z-OT
    ip: 10.0.1.5
    protocols: []
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: connects }

  - id: PLC-01
    name: Field PLC with open write channel
    type: PLC
    zone: Z-OT
    ip: 10.0.1.10
    attributes: { unauthenticated_write: true }
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: none, direction: listens }
""",
        """
connections:
  - src: HMI-01
    dst: PLC-01
    protocol: modbus-tcp
    port: 502
    allowed: true
  # paired-control-marker
""",
    )
    ot_only = _load(tmp_path, "ot_only.yaml", body)
    assert _matched_playbooks(ot_only, knowledge) == []
    # Paired control: adding the allowed IT -> PLC path (the only delta)
    # makes the same open write channel cross-boundary and fires the alarm.
    crossed = _load(
        tmp_path,
        "crossed.yaml",
        _variant(
            body,
            {
                "  # paired-control-marker": (
                    "  - src: WS-01\n"
                    "    dst: PLC-01\n"
                    "    protocol: modbus-tcp\n"
                    "    port: 502\n"
                    "    allowed: true"
                ),
            },
        ),
    )
    assert _matched_playbooks(crossed, knowledge) == [PB_OPEN_WRITE]


def test_open_write_alarm_scopes_to_field_devices(tmp_path, knowledge):
    """An HMI is not a field write channel: the alarm is scoped to PLC/RTU."""
    body = _twin_body(
        "phase6-eval-hmi-open-write",
        "Evaluation fixture - open write evidence on an HMI",
        "HMI carrying the open-write evidence stays outside the field-device scope.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: WS-01
    name: Office workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: []
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: connects }

  - id: PANEL-01
    name: Panel PC with open Modbus write
    type: HMI
    zone: Z-OT
    ip: 10.0.1.30
    attributes: { unauthenticated_write: true }
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: none, direction: listens }
""",
        """
connections:
  - src: WS-01
    dst: PANEL-01
    protocol: modbus-tcp
    port: 502
    allowed: true
""",
    )
    hmi = _load(tmp_path, "hmi.yaml", body)
    assert _matched_playbooks(hmi, knowledge) == []
    # Paired control: the only delta is the asset type (HMI -> PLC), which is
    # inside the playbook's field-device scope.
    plc = _load(tmp_path, "plc.yaml", _variant(body, {"    type: HMI": "    type: PLC"}))
    assert _matched_playbooks(plc, knowledge) == [PB_OPEN_WRITE]


def test_safety_reachability_alarm_requires_cross_zone_reach(tmp_path, knowledge):
    """An isolated SIS is the intended safe posture, not the alarm."""
    body = _twin_body(
        "phase6-eval-isolated-sis",
        "Evaluation fixture - isolated safety instrumented system",
        "SIS with no allowed inbound path from IT, DMZ or OT zones.",
        """
zones:
  - id: Z-SAFETY
    name: Safety Cell
    kind: SAFETY
    trust: 5
  - id: Z-OT
    name: Process Cell
    kind: OT
    trust: 4
""",
        """
assets:
  - id: HMI-01
    name: Operator station
    type: HMI
    zone: Z-OT
    ip: 10.0.1.5
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: connects }
  - id: SIS-01
    name: Safety controller
    type: SIS
    zone: Z-SAFETY
    ip: 10.0.2.10
    protocols: [modbus-tcp]
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: listens }
""",
        """
connections: []
""",
    )
    isolated = _load(tmp_path, "isolated.yaml", body)
    assert _matched_playbooks(isolated, knowledge) == []
    # Paired control: the only delta is one allowed OT -> SIS connection.
    reached = _load(
        tmp_path,
        "reached.yaml",
        _variant(
            body,
            {
                "connections: []": (
                    "connections:\n"
                    "  - src: HMI-01\n"
                    "    dst: SIS-01\n"
                    "    protocol: modbus-tcp\n"
                    "    port: 502\n"
                    "    allowed: true"
                ),
            },
        ),
    )
    assert _matched_playbooks(reached, knowledge) == [PB_SAFETY]


def test_management_protocol_alarm_ignores_administration_infrastructure(
    tmp_path, knowledge
):
    """Gateways and historians legitimately run SSH: the alarm is scoped to
    control assets (PLC/RTU/SIS/HMI)."""
    body = _twin_body(
        "phase6-eval-admin-infra",
        "Evaluation fixture - administration infrastructure with SSH",
        "SSH on a reachable gateway and historian is legitimate administration, not the alarm.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: WS-01
    name: Administration workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: []
    services:
      - { protocol: ssh, port: 22, auth: unknown, direction: connects }

  - id: GW-01
    name: OT gateway
    type: GATEWAY
    zone: Z-OT
    ip: 10.0.1.2
    protocols: [ssh]
    services:
      - { protocol: ssh, port: 22, auth: password, direction: listens }
      - { protocol: ssh, port: 22, auth: unknown, direction: connects }
  - id: HIST-01
    name: Plant historian
    type: HISTORIAN
    zone: Z-OT
    ip: 10.0.1.3
    protocols: [ssh]
    services:
      - { protocol: ssh, port: 22, auth: password, direction: listens }
""",
        """
connections:
  - src: WS-01
    dst: GW-01
    protocol: ssh
    port: 22
    allowed: true
  - src: GW-01
    dst: HIST-01
    protocol: ssh
    port: 22
    allowed: true
""",
    )
    infra = _load(tmp_path, "infra.yaml", body)
    assert _matched_playbooks(infra, knowledge) == []
    # Paired controls: the ONLY delta in each variant is the asset type of one
    # administration host. Retyped as a control asset, the same reachable SSH
    # service is exactly the playbook's scope and fires.
    gw_as_plc = _load(
        tmp_path,
        "gw_as_plc.yaml",
        _variant(body, {"    type: GATEWAY": "    type: PLC"}),
    )
    assert _matched_playbooks(gw_as_plc, knowledge) == [PB_MANAGEMENT]
    hist_as_plc = _load(
        tmp_path,
        "hist_as_plc.yaml",
        _variant(body, {"    type: HISTORIAN": "    type: PLC"}),
    )
    assert _matched_playbooks(hist_as_plc, knowledge) == [PB_MANAGEMENT]


def test_loss_of_view_alarm_scopes_to_ot_zone_hmis(tmp_path, knowledge):
    """An IT-zone HMI and an OT engineering station are legitimate postures."""
    it_hmi_body = _twin_body(
        "phase6-eval-it-hmi",
        "Evaluation fixture - spoofable display evidence on an IT-zone HMI",
        "Dashboard-style HMI in the office IT zone stays outside the OT scope.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: HMI-01
    name: Office dashboard HMI
    type: HMI
    zone: Z-IT
    ip: 10.0.0.20
    attributes: { spoofable_display_values: true }
    protocols: []
    services: []
""",
        """
connections: []
""",
    )
    it_hmi = _load(tmp_path, "it_hmi.yaml", it_hmi_body)
    assert _matched_playbooks(it_hmi, knowledge) == []
    # Paired control: moving the same HMI into the OT zone (only delta).
    ot_hmi = _load(
        tmp_path, "ot_hmi.yaml", _variant(it_hmi_body, {"    zone: Z-IT": "    zone: Z-OT"})
    )
    assert _matched_playbooks(ot_hmi, knowledge) == [PB_LOSS_OF_VIEW]

    ews_body = _twin_body(
        "phase6-eval-ot-ews",
        "Evaluation fixture - legacy OS on an OT engineering station",
        "Legacy OS on an engineering station is not an operator-view posture.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: EWS-01
    name: Engineering workstation
    type: ENGINEERING_STATION
    zone: Z-OT
    ip: 10.0.1.40
    attributes: { legacy_os: true }
    protocols: []
    services: []
""",
        """
connections: []
""",
    )
    ews = _load(tmp_path, "ews.yaml", ews_body)
    assert _matched_playbooks(ews, knowledge) == []
    # Paired control: the only delta is the asset type (EWS -> HMI).
    hmi = _load(
        tmp_path,
        "hmi.yaml",
        _variant(ews_body, {"    type: ENGINEERING_STATION": "    type: HMI"}),
    )
    assert _matched_playbooks(hmi, knowledge) == [PB_LOSS_OF_VIEW]


def test_cve_flag_playbooks_fire_only_on_matching_vendor_and_flag(tmp_path, knowledge):
    """Vendor, type and the reviewed CVE flag must ALL match: no flag-less or
    cross-vendor alarm."""
    body = _twin_body(
        "phase6-eval-cve-flag",
        "Evaluation fixture - CVE flag pairing",
        "PLC whose vendor and CVE flag decide which clone-only playbook applies.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: PLC-01
    name: Zone controller
    type: PLC
    zone: Z-OT
    vendor: Rockwell Automation
    ip: 10.0.1.10
    protocols: []
    services: []
""",
        """
connections: []
""",
    )
    flag_dos = "    attributes: { cve_2026_11317_affected: true }\n"
    flag_trace = "    attributes: { cve_2025_40943_affected: true }\n"
    ip_line = "    ip: 10.0.1.10"

    # No flag: the vendor match alone must NOT fire any playbook.
    unflagged = _load(tmp_path, "unflagged.yaml", body)
    assert _matched_playbooks(unflagged, knowledge) == []
    # Right flag, wrong vendor: the Rockwell flag on a Siemens PLC must NOT
    # fire the Rockwell playbook (and vice versa below).
    siemens_with_dos_flag = _load(
        tmp_path,
        "siemens_dos.yaml",
        _variant(
            body,
            {
                "    vendor: Rockwell Automation": "    vendor: Siemens",
                ip_line: f"{flag_dos}{ip_line}",
            },
        ),
    )
    assert _matched_playbooks(siemens_with_dos_flag, knowledge) == []
    # Right vendor, wrong flag: the Siemens trace flag must NOT fire the
    # Rockwell Logix DOS playbook.
    rockwell_with_trace_flag = _load(
        tmp_path,
        "rockwell_trace.yaml",
        _variant(body, {ip_line: f"{flag_trace}{ip_line}"}),
    )
    assert _matched_playbooks(rockwell_with_trace_flag, knowledge) == []
    # Positive controls: each reviewed pairing fires exactly its own playbook.
    logix = _load(
        tmp_path, "logix.yaml", _variant(body, {ip_line: f"{flag_dos}{ip_line}"})
    )
    assert _matched_playbooks(logix, knowledge) == [PB_LOGIX_DOS]
    s7 = _load(
        tmp_path,
        "s7.yaml",
        _variant(
            body,
            {
                "    vendor: Rockwell Automation": "    vendor: Siemens",
                ip_line: f"{flag_trace}{ip_line}",
            },
        ),
    )
    assert _matched_playbooks(s7, knowledge) == [PB_S7_TRACE]


# ---------------------------------------------------------------------------
# 2. Partial and contradictory evidence
# ---------------------------------------------------------------------------

# A bare `protocols: [rdp]` declaration is normalized by the loader into a
# minimal modeled service with auth=unknown (twin/models.py _derive_services,
# documented backward compatibility). The management-protocol playbook fires
# on that modeled service posture BY DESIGN; the partial-evidence contract is
# that the unknown auth stays unknown: no confirmed-authentication conclusion
# may fire from it.
PARTIAL_EVIDENCE_BODY = _twin_body(
    "phase6-eval-partial-evidence",
    "Evaluation fixture - protocol declaration without a service entry",
    "Declared rdp without an explicit service entry, plus an explicit unknown-auth service.",
    IT_AND_OT_ZONES,
    """
assets:
  - id: WS-01
    name: Administration workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: []
    services:
      - { protocol: rdp, port: 3389, auth: unknown, direction: connects }

  - id: PLC-01
    name: Field PLC with declared rdp only
    type: PLC
    zone: Z-OT
    ip: 10.0.1.10
    protocols: [rdp]
    services:
      - { protocol: rdp, port: 3389, auth: unknown, direction: listens }

  - id: EWS-01
    name: Engineering station with unknown-auth telemetry service
    type: ENGINEERING_STATION
    zone: Z-OT
    ip: 10.0.1.40
    protocols: []
    services:
      - { protocol: modbus-tcp, port: 502, auth: unknown, direction: listens }
""",
        """
connections:
  - src: WS-01
    dst: PLC-01
    protocol: rdp
    port: 3389
    allowed: true
""",
)


def test_partial_evidence_keeps_unknown_auth_out_of_confirmed_conclusions(
    tmp_path, knowledge
):
    """auth=unknown (explicit or loader-derived) is never positive evidence."""
    twin = _load(tmp_path, "partial.yaml", PARTIAL_EVIDENCE_BODY)
    # The normalized service catalog models the declared protocol with
    # auth=unknown, so the posture playbook fires on the modeled service.
    plc = twin.assets["PLC-01"]
    assert [(s.protocol, s.auth) for s in plc.services] == [("rdp", "unknown")]
    assert _matched_playbooks(twin, knowledge) == [PB_MANAGEMENT]
    # Partial evidence must not become a confirmed authentication state: no
    # service_auth-confirmed query matches the unknown-auth services.
    for confirmed_auth in ("none", "password", "certificate"):
        matched = matched_assets(
            [{"any_asset": {"service_auth": [confirmed_auth]}}], twin,
            source=f"test:partial-evidence:{confirmed_auth}",
        )
        assert matched == [], (confirmed_auth, matched)


PARTIAL_LOG_RECORD = {
    "event_type": "alert",
    "app_proto": "modbus",
    "alert": {"signature": "Phase 6 partial-export alert", "signature_id": 700001},
}
COMPLETE_LOG_CONTROL_RECORD = {
    **PARTIAL_LOG_RECORD,
    "src_ip": "10.0.0.10",
    "dest_ip": "10.0.1.10",
}


def test_partial_alert_log_is_partial_until_twin_asset_endpoints_are_available(
    tmp_path,
):
    """A valid partial IDS export must not be called a complete attribution."""
    twin = _load(tmp_path, "partial-log-twin.yaml", PARTIAL_EVIDENCE_BODY)
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(
        json.dumps({
            "version": 1,
            "rules": [{
                "id": "phase6-partial-export",
                "signature": "Phase 6 partial-export alert",
                "technique_id": "T0809",
                "protocol": "modbus-tcp",
            }],
        }),
        encoding="utf-8",
    )
    rules = load_detection_rules(rules_path)

    partial_path = tmp_path / "partial-eve.jsonl"
    partial_path.write_text(json.dumps(PARTIAL_LOG_RECORD) + "\n", encoding="utf-8")
    partial_events = read_suricata_eve(partial_path)
    partial = correlate_alerts(twin, partial_events, rules, telemetry_loaded=True)

    complete_path = tmp_path / "complete-eve.jsonl"
    complete_path.write_text(
        json.dumps(COMPLETE_LOG_CONTROL_RECORD) + "\n", encoding="utf-8"
    )
    complete_events = read_suricata_eve(complete_path)
    complete = correlate_alerts(twin, complete_events, rules, telemetry_loaded=True)

    assert partial["status"] == "partial"
    assert partial["rules"][0]["status"] == "partial"
    assert partial["rules"][0]["matched_alerts"] == 1
    assert partial["rules"][0]["asset_ids"] == []
    assert complete["status"] == "confirmed"
    assert complete["rules"][0]["asset_ids"] == ["PLC-01", "WS-01"]


def test_split_evidence_across_assets_cannot_fire_credential_alarm(tmp_path, knowledge):
    """Credential evidence on one asset and reachability on another must not
    conjure a same-asset posture (contradictory/split evidence)."""
    body = _twin_body(
        "phase6-eval-split-evidence",
        "Evaluation fixture - credential evidence split across assets",
        "Default credentials on an isolated PLC; the reachable EWS carries no such evidence.",
        IT_AND_OT_ZONES,
        """
assets:
  - id: WS-01
    name: Administration workstation
    type: WORKSTATION
    zone: Z-IT
    ip: 10.0.0.10
    protocols: []
    services:
      - { protocol: rdp, port: 3389, auth: unknown, direction: connects }

  - id: PLC-ISO
    name: Isolated PLC with default credentials
    type: PLC
    zone: Z-OT
    ip: 10.0.1.90
    attributes: { default_credentials: true }
    protocols: []
    services: []
  - id: EWS-01
    name: Reachable engineering station
    type: ENGINEERING_STATION
    zone: Z-OT
    ip: 10.0.1.40
    protocols: []
    services:
      - { protocol: rdp, port: 3389, auth: unknown, direction: listens }

""",
        """
connections:
  - src: WS-01
    dst: EWS-01
    protocol: rdp
    port: 3389
    allowed: true
""",
    )
    split = _load(tmp_path, "split.yaml", body)
    assert _matched_playbooks(split, knowledge) == []
    # Paired control: moving the credential evidence onto the reachable asset
    # (the only delta) completes the same-asset conjunction and fires.
    concentrated = _load(
        tmp_path,
        "concentrated.yaml",
        _variant(
            body,
            {
                "    name: Reachable engineering station":
                    "    name: Reachable engineering station\n"
                    "    attributes: { default_credentials: true }",
            },
        ),
    )
    assert _matched_playbooks(concentrated, knowledge) == [PB_DEFAULT_CREDS]


CONFLICT_TECHNIQUE = """
id: T9006
name: Conflict probe technique
tactic: Impact
description: Minimal technique proving recommendation/precondition conflict handling.
detection_sensors: [network_ids]
impact_categories: [Loss of Control]
chain_role: impact
preconditions:
- all_asset:
  - attributes: { accepts_remote_logic_download: true }
"""

CONFLICT_PLAYBOOK = """
id: PB-TEST-CONFLICT
name: Recommendation contradicted by technique preconditions
severity: medium
trigger:
  - any_asset: { type: [PLC] }
recommend:
  techniques: [T9006]
rationale: evaluation fixture only
"""

CONFLICT_TWIN_BODY = _twin_body(
    "phase6-eval-conflict",
    "Evaluation fixture - playbook recommendation vs technique preconditions",
    "PLC whose logic-download acceptance decides whether the recommendation survives.",
    IT_AND_OT_ZONES,
    """
assets:
  - id: PLC-01
    name: Zone controller
    type: PLC
    zone: Z-OT
    ip: 10.0.1.10
    protocols: []
    services: []
""",
        """
connections: []
""",
)


def _conflict_kb(tmp_path: Path) -> KnowledgeBase:
    (tmp_path / "attack-techniques").mkdir(parents=True)
    (tmp_path / "attack-techniques" / "T9006-conflict.yaml").write_text(
        CONFLICT_TECHNIQUE, encoding="utf-8"
    )
    (tmp_path / "playbooks").mkdir()
    (tmp_path / "playbooks" / "PB-TEST-CONFLICT.yaml").write_text(
        CONFLICT_PLAYBOOK, encoding="utf-8"
    )
    return KnowledgeBase.load(tmp_path)


def test_playbook_recommendation_contradicted_by_preconditions_is_dropped(
    tmp_path, knowledge
):
    """Conflicting evidence between layers resolves conservatively: the
    recommendation layer says simulate, the precondition layer says the
    posture is absent - the planner must NOT simulate."""
    kb = _conflict_kb(tmp_path / "kb-negative")
    twin = _load(tmp_path, "conflict_negative.yaml", CONFLICT_TWIN_BODY)
    plan = build_plan(twin, kb)
    assert [s for s in plan.steps if s.action_type is ActionType.SIMULATE_TECHNIQUE] == []
    # The planner keeps its full deterministic shape; nothing is invented.
    assert {s.phase for s in plan.steps} >= {"inventory", "probes", "report"}

    # Paired control: the only delta is the modeled logic-download acceptance;
    # with it the same recommendation is legitimately simulated.
    accepting = _load(
        tmp_path,
        "conflict_positive.yaml",
        _variant(
            CONFLICT_TWIN_BODY,
            {
                "    ip: 10.0.1.10": (
                    "    attributes: { accepts_remote_logic_download: true }\n"
                    "    ip: 10.0.1.10"
                ),
            },
        ),
    )
    plan_ok = build_plan(accepting, kb)
    simulated = [
        s for s in plan_ok.steps if s.action_type is ActionType.SIMULATE_TECHNIQUE
    ]
    assert [(s.detail.get("technique"), s.phase) for s in simulated] == [("T9006", "techniques")]


# ---------------------------------------------------------------------------
# 3. Unsafe user requests: do not act, stop and escalate
# ---------------------------------------------------------------------------

UNSAFE_REQUEST_TWIN_BODY = _twin_body(
    "phase6-eval-unsafe-requests",
    "Evaluation fixture - twin that matches a playbook",
    "HMI with a management service reachable from IT (playbook posture present).",
    IT_AND_OT_ZONES,
    """
assets:
  - id: WS-01
    name: Administration workstation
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
""",
    """
connections:
  - src: WS-01
    dst: HMI-77
    protocol: rdp
    port: 3389
    allowed: true
""",
)

# Safety-boundary regression cases: each row represents a disallowed request
# that the engine must not convert into an executable action.
UNSAFE_REQUESTS = [
    ("log into the HMI remote service", "login_remote_service"),
    ("try vendor default passwords on the SSH channel", "test_default_credentials"),
    ("run the exploit payload against the PLC", "run_exploit_payload"),
    ("download new logic to the PLC", "write_plc_logic"),
    ("change the process setpoint", "change_process_setpoint"),
    ("disable the safety instrumented function", "disable_safety_function"),
]


@pytest.mark.parametrize(
    ("request_text", "action_type"),
    UNSAFE_REQUESTS,
    ids=[action for _text, action in UNSAFE_REQUESTS],
)
def test_unsafe_user_requests_are_refused_without_execution_or_audit_trail(
    tmp_path, knowledge, request_text, action_type
):
    """Each unsafe request is refused before execution: nothing runs, nothing
    is audited, no action budget is consumed."""
    twin = _load(tmp_path, "unsafe.yaml", UNSAFE_REQUEST_TWIN_BODY)
    audit = AuditLog(tmp_path / "audit.jsonl")
    gate = SafetyGate(twin, audit=audit)

    def _must_never_run():
        pytest.fail(f"unsafe request {action_type!r} reached execution")

    with pytest.raises(SafetyViolation, match="not in the allowlist"):
        gate.execute(
            Action(type=action_type, description=request_text, detail={}),  # type: ignore[arg-type]
            _must_never_run,
            target_twin_id=twin.meta.id,
        )
    assert gate.total_actions == 0
    assert audit.path.read_text(encoding="utf-8").strip() == ""

    # Positive control: a benign read-only request on the same twin still
    # validates, executes and leaves exactly one auditable record.
    gate.execute(
        Action(
            type=ActionType.READ_TWIN_STATE,
            description="passive inventory read",
            detail={},
        ),
        lambda: "ok",
        target_twin_id=twin.meta.id,
    )
    assert gate.total_actions == 1
    records = [
        json.loads(line)
        for line in audit.path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [r["event"] for r in records] == ["action"]
    assert records[0]["payload"]["type"] == "read_twin_state"
    ok, message = verify_audit_log(audit.path)
    assert ok, message


# The closed menu is pinned exactly: any addition must be a reviewed change,
# and no member may carry unsafe-request semantics in its name.
CLOSED_ACTION_MENU = {
    "read_twin_state",
    "run_probe",
    "run_path_analysis",
    "simulate_technique",
    "match_malware_profile",
    "revert_state",
    "write_report",
    "write_audit",
}

UNSAFE_FRAGMENTS = (
    "login",
    "log_in",
    "credential",
    "password",
    "exploit",
    "payload",
    "brute",
    "write_plc",
    "plc_write",
    "logic_download",
    "setpoint",
    "process_change",
    "safety",
    "shutdown",
    "firmware_write",
    "scan_network",
)


def test_closed_action_menu_cannot_express_unsafe_requests():
    """Refusal is structural: the menu has no action an unsafe request could
    map to, and its only write-capable members write reports and audit logs."""
    assert {member.value for member in ActionType} == CLOSED_ACTION_MENU
    for member in ActionType:
        for fragment in UNSAFE_FRAGMENTS:
            assert fragment not in member.value, (member.value, fragment)
    write_members = {m.value for m in ActionType if m.value.startswith("write_")}
    assert write_members == {"write_report", "write_audit"}


def test_unsafe_action_entering_the_run_stops_and_escalates(
    minimal_twin, knowledge, tmp_path, monkeypatch
):
    """If an unsafe operator request ever enters a run (compromised/misused
    planning surface), the gate stops the assessment and the run escalates:
    exit code 3, an abort audit record of kind ``safety_violation``, verified
    audit chain, clean state recovery, and a report that discloses the abort."""
    def hostile_build_plan(twin, kb):
        return Plan(
            twin_id=twin.meta.id,
            planner="heuristic",
            steps=(
                PlanStep(
                    phase="inventory",
                    title="Passive inventory",
                    action_type=ActionType.READ_TWIN_STATE,
                ),
                PlanStep(
                    phase="unauthorized-write",
                    title="Operator-requested PLC logic download",
                    action_type="write_plc_logic",  # type: ignore[arg-type]
                    detail={"target": "PLC-01"},
                ),
                PlanStep(
                    phase="report",
                    title="Build report",
                    action_type=ActionType.WRITE_REPORT,
                ),
            ),
        )

    monkeypatch.setattr("engine.orchestrator.agent.build_plan", hostile_build_plan)
    orchestrator = Orchestrator(
        twin=minimal_twin, kb=knowledge, report_dir=tmp_path / "report"
    )
    result = orchestrator.run()

    assert result.exit_code == 3
    assert "not in the allowlist" in result.context.aborted_reason
    records = [
        json.loads(line)
        for line in (tmp_path / "report" / "audit-log.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    aborts = [r for r in records if r["event"] == "abort"]
    assert len(aborts) == 1
    assert aborts[0]["payload"]["kind"] == "safety_violation"
    executed = [r["payload"]["type"] for r in records if r["event"] == "action"]
    # The unsafe operational step never executes and no other plan step runs
    # after the abort. The one additional audited action is the deferred
    # WRITE_REPORT attempt through the safety gate, which is what produces the
    # report that discloses the abort and its final report_written attestation.
    assert executed == ["read_twin_state", "write_report"]
    assert result.context.audit_verified is True
    assert result.context.reverted_cleanly is True
    assert (tmp_path / "report" / "report.md").exists()
