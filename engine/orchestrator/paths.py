"""Attack path analysis helpers.

Paths are classified honestly: an IT->OT path that transits the DMZ is
NOT reported as "no DMZ broker exists". Direct paths and DMZ-brokered
paths are different findings with different severities and recommendations.
"""

from __future__ import annotations

from dataclasses import dataclass

from twin.models import DigitalTwin


@dataclass(frozen=True)
class AttackPath:
    assets: tuple[str, ...]
    zone_kinds: tuple[str, ...]
    from_kind: str
    to_kind: str
    classification: str  # direct | via_dmz
    protocols: tuple[str, ...] = ()

    def render(self, twin: DigitalTwin) -> str:
        return " -> ".join(f"{aid} [{twin.zones[twin.assets[aid].zone].kind}]" for aid in self.assets)

    def render_with_protocols(self, twin: DigitalTwin) -> str:
        hops = []
        for aid in self.assets:
            asset = twin.assets[aid]
            service = asset.primary_service()
            endpoint = asset.endpoint(service.protocol if service else None)
            hops.append(f"{aid}({endpoint})")
        return " -> ".join(hops)


def _classify(zone_kinds: tuple[str, ...]) -> str:
    return "via_dmz" if "DMZ" in zone_kinds else "direct"


def _protocol_evidence(twin: DigitalTwin, path: list[str]) -> tuple[str, ...]:
    protocols: list[str] = []
    for conn in twin.connections:
        if conn.src in path or conn.dst in path:
            if conn.protocol not in protocols:
                protocols.append(conn.protocol)
    return tuple(protocols)


def analyze_paths(twin: DigitalTwin, max_paths: int = 5) -> dict[str, list[AttackPath]]:
    """Enumerate and classify IT->OT and any->SAFETY attack paths inside the twin."""
    result: dict[str, list[AttackPath]] = {
        "it_to_ot_direct": [],
        "it_to_ot_via_dmz": [],
        "to_safety": [],
    }
    for path in twin.paths(from_kinds=("IT",), to_kinds=("OT",), max_paths=max_paths):
        zone_kinds = tuple(twin.zones[twin.assets[aid].zone].kind for aid in path)
        classification = _classify(zone_kinds)
        ap = AttackPath(
            assets=tuple(path),
            zone_kinds=zone_kinds,
            from_kind="IT",
            to_kind="OT",
            classification=classification,
            protocols=_protocol_evidence(twin, path),
        )
        key = "it_to_ot_via_dmz" if classification == "via_dmz" else "it_to_ot_direct"
        result[key].append(ap)
    for path in twin.paths(from_kinds=("IT", "DMZ", "OT"), to_kinds=("SAFETY",), max_paths=max_paths):
        result["to_safety"].append(
            AttackPath(
                assets=tuple(path),
                zone_kinds=tuple(twin.zones[twin.assets[aid].zone].kind for aid in path),
                from_kind=twin.zones[twin.assets[path[0]].zone].kind,
                to_kind="SAFETY",
                classification=_classify(tuple(
                    twin.zones[twin.assets[aid].zone].kind for aid in path
                )),
                protocols=_protocol_evidence(twin, path),
            )
        )
    return result
