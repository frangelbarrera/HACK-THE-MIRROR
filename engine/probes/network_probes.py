"""Network/architecture probes: segmentation and detection coverage.

IT->OT paths are reported honestly: a path that transits the DMZ is a
different finding (P-NET-003, informational/low) than a direct path with no
DMZ broker (P-NET-001, high). The detection-coverage probe is sensor-aware:
it reports *which* sensor classes are missing per zone, not a single boolean.
"""

from __future__ import annotations

from engine.probes.base import Finding, Probe
from twin.models import DigitalTwin

SENSOR_LABELS = {
    "network_ids": "network IDS (L3/L4)",
    "protocol_logging": "OT protocol logging (function codes / telecontrol)",
    "program_change_audit": "program-change audit (logic download, tasking)",
    "process_anomaly": "independent process instrumentation",
    "sis_monitoring": "out-of-band SIS monitoring",
}


def _path_evidence(path: list[str], twin: DigitalTwin) -> str:
    zones = " -> ".join(twin.zones[twin.assets[aid].zone].kind for aid in path)
    assets = " -> ".join(path)
    return f"{assets} (zone traversal: {zones})"


def check_it_to_ot_paths(twin: DigitalTwin) -> list[Finding]:
    """Direct IT->OT reachability without any DMZ transit."""
    findings: list[Finding] = []
    direct: list[list[str]] = []
    for path in twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=8):
        kinds = [twin.zones[twin.assets[aid].zone].kind for aid in path]
        if "DMZ" not in kinds:
            direct.append(path)
    if direct:
        evidence = tuple(_path_evidence(p, twin) for p in direct)
        findings.append(
            Finding(
                id="P-NET-001",
                title="Direct IT-to-OT attack path (no DMZ transit)",
                severity="high",
                category="architecture",
                description=(
                    f"{len(direct)} allowed path(s) connect enterprise IT assets to process "
                    "controllers WITHOUT passing through a DMZ. Flat or weakly brokered "
                    "IT/OT connectivity enables lateral movement (T0886) and "
                    "cross-boundary command paths (T1692/T0835)."
                ),
                assets=tuple(sorted({aid for p in direct for aid in p})),
                evidence=evidence,
                techniques=("T0886", "T1692", "T0835"),
                iec62443=(
                    "IEC 62443-3-3 SR 5.1 (network segmentation)",
                    "IEC 62443-3-3 SR 5.2 (zone boundary protection)",
                ),
                recommendation=(
                    "Introduce/broker a DMZ with unidirectional or tightly allowlisted flows; "
                    "no direct IT-to-controller reachability."
                ),
                detection_note="Log all cross-zone sessions; alert on new IT-to-OT pairs.",
            )
        )
    return findings


def check_dmz_brokered_paths(twin: DigitalTwin) -> list[Finding]:
    """IT->OT paths that DO transit the DMZ: not a missing-DMZ finding."""
    findings: list[Finding] = []
    via_dmz: list[list[str]] = []
    for path in twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=8):
        kinds = [twin.zones[twin.assets[aid].zone].kind for aid in path]
        if "DMZ" in kinds:
            via_dmz.append(path)
    if not via_dmz:
        return findings
    evidence = tuple(_path_evidence(p, twin) for p in via_dmz)
    findings.append(
        Finding(
            id="P-NET-003",
            title="IT-to-OT connectivity brokered through the DMZ (verify allowlists)",
            severity="low",
            category="architecture",
            description=(
                f"{len(via_dmz)} allowed path(s) connect enterprise IT assets to process "
                "controllers through a DMZ broker. A DMZ-transited design is the correct "
                "pattern; the residual risk is the broker's rule set. Verify that only "
                "sanctioned flows (specific hosts, protocols, ports) are permitted and "
                "that the DMZ broker is not itself a pivot (no dual-homed shortcuts)."
            ),
            assets=tuple(sorted({aid for p in via_dmz for aid in p})),
            evidence=evidence,
            techniques=("T0886",),
            iec62443=(
                "IEC 62443-3-3 SR 5.2 (zone boundary protection)",
                "IEC 62443-3-3 SR 6.1 (audit log accessibility)",
            ),
            recommendation=(
                "Review DMZ broker allowlists against a documented flow matrix; log and "
                "baseline every brokered session; alert on new IT-to-OT pairs."
            ),
            detection_note="Brokered sessions must be logged at the DMZ boundary.",
        )
    )
    return findings


def check_safety_reachability(twin: DigitalTwin) -> list[Finding]:
    findings: list[Finding] = []
    paths = twin.paths(from_kinds=("IT", "DMZ", "OT"), to_kinds=("SAFETY",), max_paths=5)
    if not paths:
        return findings
    evidence = tuple(_path_evidence(p, twin) for p in paths)
    findings.append(
        Finding(
            id="P-NET-002",
            title="Safety Instrumented System is reachable across zones",
            severity="critical",
            category="architecture",
            description=(
                "SAFETY zone assets are reachable from other zones over allowed connections. "
                "This is the TRITON-class posture: the highest-consequence exposure in OT "
                "(Loss of Safety). It must be eliminated regardless of other controls."
            ),
            assets=tuple(sorted({aid for p in paths for aid in p})),
            evidence=evidence,
            techniques=("T0837", "T0880"),
            iec62443=(
                "IEC 62443-3-3 SR 5.1 (network segmentation)",
                "IEC 62443-3-3 SR 5.2 (zone boundary protection)",
            ),
            recommendation=(
                "Physically/logically isolate the SIS: no routed path from IT/DMZ/OT; "
                "engineering access only from a dedicated SIS engineering zone."
            ),
            detection_note="Any traffic toward safety controllers not from SIS engineering = incident.",
        )
    )
    return findings


def check_detection_coverage(twin: DigitalTwin) -> list[Finding]:
    """Sensor-aware coverage probe: which sensor classes are missing per zone."""
    findings: list[Finding] = []
    for zone in twin.zones.values():
        if zone.kind not in ("OT", "SAFETY"):
            continue
        enabled = zone.monitoring.enabled_sensors()
        if enabled:
            continue  # zone declares at least one sensor class
        findings.append(
            Finding(
                id=f"P-MON-001:{zone.id}",
                title=f"Zone {zone.id} ({zone.kind}) has no monitoring coverage",
                severity="medium",
                category="detection",
                description=(
                    f"Zone {zone.id} declares none of the sensor classes the engine models. "
                    "Simulated techniques in this zone will report detection gaps: e.g. a PLC "
                    "logic download is only visible to program-change audit or OT-aware "
                    "protocol logging, and a spoofed operator view is only visible to "
                    "independent process instrumentation."
                ),
                assets=tuple(a.id for a in twin.assets_in_zone(zone.id)),
                evidence=(
                    f"zone {zone.id} ({zone.kind}): monitoring = "
                    + ", ".join(f"{k}={getattr(zone.monitoring, k)}" for k in SENSOR_LABELS),
                ),
                techniques=(),
                iec62443=(
                    "IEC 62443-2-1 (security monitoring practices)",
                    "IEC 62443-3-3 SR 6.1 (audit log accessibility)",
                ),
                recommendation=(
                    "Deploy OT-aware sensors for this zone: at minimum protocol-aware logging "
                    "of write/telecontrol operations plus program-change audit on controllers."
                ),
                detection_note="This finding IS the purple-team gap summary for the zone.",
            )
        )
    return findings


NETWORK_PROBES = [
    Probe(id="P-NET-001", name="direct IT-to-OT attack paths", fn=check_it_to_ot_paths),
    Probe(id="P-NET-003", name="DMZ-brokered IT-to-OT paths", fn=check_dmz_brokered_paths),
    Probe(id="P-NET-002", name="safety zone reachability", fn=check_safety_reachability),
    Probe(id="P-MON-001", name="detection coverage", fn=check_detection_coverage),
]
