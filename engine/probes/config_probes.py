"""Configuration probes: dangerous postures on simulated assets.

Each probe evaluates the declarative twin only. Findings describe the
*risk posture* observed in the model, with evidence strings a reviewer can
trace back to the twin YAML (including the service catalog: protocol, port,
authentication). Standards references use IEC 62443-3-3 **SR** (system
requirements); CR references are reserved for IEC 62443-4-2 component
requirements.
"""

from __future__ import annotations

from engine.probes.base import Finding, Probe
from twin.models import DigitalTwin


def check_unauthenticated_writes(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    hits = [
        a
        for a in twin.assets.values()
        if a.attributes.get("unauthenticated_write") is True
    ]
    if not hits:
        return findings
    reachable = twin.reachable_from(("IT", "DMZ"))
    for asset in hits:
        cross_zone = asset.id in reachable
        findings.append(
            Finding(
                id=f"P-CONF-001:{asset.id}",
                title=f"Unauthenticated write channel on {asset.id} ({asset.type})",
                severity="critical" if cross_zone else "high",
                category="configuration",
                description=(
                    f"Simulated asset {asset.name} ({asset.type}) accepts write/command "
                    f"operations without authentication over {', '.join(asset.protocols) or 'its protocols'}."
                    + (
                        " The asset is reachable from IT/DMZ zones, exposing a cross-boundary control path."
                        if cross_zone
                        else ""
                    )
                ),
                assets=(asset.id,),
                evidence=(
                    f"attributes.unauthenticated_write=true on {asset.id}",
                    f"services: {asset.service_summary()}",
                    f"reachable_from_IT_DMZ={cross_zone}",
                ),
                techniques=("T0835", "T1692"),
                iec62443=(
                    "IEC 62443-3-3 SR 1.1 (human user identification and authentication)",
                    "IEC 62443-3-3 SR 5.1 (network segmentation)",
                ),
                recommendation=(
                    "Enable authentication on the write/command channel and remove cross-zone "
                    "reachability (gateway with strict allowlisting)."
                ),
                detection_note=(
                    "Log all write commands with source identity (protocol-aware logging); "
                    "alert on non-operator sources."
                ),
            )
        )
    return findings


def check_preauth_sessions(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    for asset in twin.assets.values():
        if asset.attributes.get("preauth_session") is not True:
            continue
        findings.append(
            Finding(
                id=f"P-CONF-002:{asset.id}",
                title=f"Pre-authentication session establishment on {asset.id}",
                severity="high",
                category="configuration",
                description=(
                    f"Simulated asset {asset.name} ({asset.type}) allows session establishment "
                    f"before authentication on {', '.join(asset.protocols) or 'its protocols'}, widening "
                    "the pre-auth attack surface of an engineering/telemetry channel."
                ),
                assets=(asset.id,),
                evidence=(
                    f"attributes.preauth_session=true on {asset.id}",
                    f"services: {asset.service_summary()}",
                ),
                techniques=("T0866", "T0858"),
                iec62443=(
                    "IEC 62443-3-3 SR 1.2 (software process and device identification)",
                ),
                recommendation=(
                    "Require authentication before any protocol session work; restrict who can "
                    "open engineering sessions at the network layer."
                ),
                detection_note="Alert on session setup bursts against engineering/telemetry ports.",
            )
        )
    return findings


def check_credentials(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    reachable = twin.reachable_from(("IT", "DMZ"))
    for asset in twin.assets.values():
        flags = []
        if asset.attributes.get("default_credentials") is True:
            flags.append("vendor default credentials active")
        if asset.attributes.get("hardcoded_credentials") is True:
            flags.append("hardcoded credentials embedded")
        if not flags:
            continue
        cross = asset.id in reachable
        findings.append(
            Finding(
                id=f"P-CONF-003:{asset.id}",
                title=f"Weak credential posture on {asset.id}",
                severity="high" if cross else "medium",
                category="configuration",
                description=(
                    f"Simulated asset {asset.name} ({asset.type}): " + " and ".join(flags) + "."
                    + (
                        " Asset is reachable from IT/DMZ, making valid-account abuse trivial."
                        if cross
                        else ""
                    )
                ),
                assets=(asset.id,),
                evidence=(f"credential flags on {asset.id}: {flags}",),
                techniques=("T0859",),
                iec62443=(
                    "IEC 62443-3-3 SR 1.1 (human user identification and authentication)",
                ),
                recommendation="Rotate defaults at commissioning; enforce unique per-user OT accounts.",
                detection_note="Alert on logins using vendor defaults or shared accounts.",
            )
        )
    return findings


def check_firmware_lifecycle(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    for asset in twin.assets.values():
        if asset.attributes.get("firmware_eol") is not True:
            continue
        findings.append(
            Finding(
                id=f"P-CONF-004:{asset.id}",
                title=f"End-of-life firmware on {asset.id}",
                severity="medium",
                category="lifecycle",
                description=(
                    f"Simulated asset {asset.name} ({asset.type}, firmware {asset.firmware}) is past "
                    "vendor support: vulnerabilities are unpatchable and security features are frozen."
                ),
                assets=(asset.id,),
                evidence=(f"attributes.firmware_eol=true on {asset.id}", f"firmware={asset.firmware}"),
                techniques=("T0866",),
                iec62443=("IEC 62443-3-3 SR 5.1 (network segmentation)",),
                recommendation="Replace or strictly isolate EOL devices; document compensating controls.",
                detection_note="Inventory exposure of services on EOL devices.",
            )
        )
    return findings


def check_logic_download(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    for asset in twin.assets.values():
        if asset.attributes.get("accepts_remote_logic_download") is not True:
            continue
        findings.append(
            Finding(
                id=f"P-CONF-005:{asset.id}",
                title=f"Remote logic download permitted on {asset.id}",
                severity="high",
                category="configuration",
                description=(
                    f"Simulated asset {asset.name} ({asset.type}) accepts remote program/logic "
                    "downloads. Without authentication and integrity verification this equals "
                    "remote control of controller behavior (T0889/T0821)."
                ),
                assets=(asset.id,),
                evidence=(
                    f"attributes.accepts_remote_logic_download=true on {asset.id}",
                    f"services: {asset.service_summary()}",
                ),
                techniques=("T0889", "T0821"),
                iec62443=(
                    "IEC 62443-3-3 SR 3.4 (software and information integrity)",
                    "IEC 62443-3-3 SR 1.1 (authentication)",
                ),
                recommendation=(
                    "Require authenticated engineering sessions and logic integrity checks; "
                    "restrict download rights to designated hosts."
                ),
                detection_note=(
                    "Alert on any logic/task download event (program-change audit); baseline them."
                ),
            )
        )
    return findings


def check_spoofable_view(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    for asset in twin.assets.values():
        if asset.attributes.get("spoofable_display_values") is not True:
            continue
        zone = twin.zones[asset.zone]
        monitored = zone.monitoring.covers()
        findings.append(
            Finding(
                id=f"P-CONF-006:{asset.id}",
                title=f"Operator view can be decoupled from process on {asset.id}",
                severity="medium" if monitored else "high",
                category="architecture",
                description=(
                    f"Simulated HMI {asset.name} can display values decoupled from process "
                    "reality (Stuxnet-class Loss of View pattern)."
                    + (
                        " Zone has monitoring coverage, which helps detect mediation."
                        if monitored
                        else " Zone has no monitoring coverage, so mediation would go unnoticed."
                    )
                ),
                assets=(asset.id,),
                evidence=(f"attributes.spoofable_display_values=true on {asset.id}",),
                techniques=("T0832",),
                iec62443=("IEC 62443-3-3 SR 3.1 (communication integrity)",),
                recommendation=(
                    "Cross-validate operator view against independent instrumentation "
                    "(process-anomaly monitoring); protect operator channels with integrity controls."
                ),
                detection_note=(
                    "Only independent process cross-validation reliably sees view decoupling; "
                    "network IDS does not."
                ),
            )
        )
    return findings


CONFIG_PROBES = [
    Probe(id="P-CONF-001", name="unauthenticated write channels", fn=check_unauthenticated_writes),
    Probe(id="P-CONF-002", name="pre-authentication sessions", fn=check_preauth_sessions),
    Probe(id="P-CONF-003", name="credential posture", fn=check_credentials),
    Probe(id="P-CONF-004", name="firmware lifecycle", fn=check_firmware_lifecycle),
    Probe(id="P-CONF-005", name="remote logic download", fn=check_logic_download),
    Probe(id="P-CONF-006", name="spoofable operator view", fn=check_spoofable_view),
]
