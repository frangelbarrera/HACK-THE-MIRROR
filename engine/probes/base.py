"""Probe infrastructure: Finding model and registry."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from twin.models import DigitalTwin

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    assets: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    iec62443: tuple[str, ...] = ()
    recommendation: str = ""
    detection_note: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


@dataclass(frozen=True)
class Probe:
    id: str
    name: str
    fn: Callable[[DigitalTwin], list[Finding]]

    def run(self, twin: DigitalTwin) -> list[Finding]:
        return self.fn(twin)


def run_all_probes(twin: DigitalTwin) -> list[Finding]:
    from engine.probes.config_probes import CONFIG_PROBES
    from engine.probes.network_probes import NETWORK_PROBES

    findings: list[Finding] = []
    for probe in [*CONFIG_PROBES, *NETWORK_PROBES]:
        for finding in probe.run(twin):
            if finding.id != probe.id:
                # Probe authors must emit their own registered id per finding;
                # findings may suffix with the asset for uniqueness.
                pass
            findings.append(finding)
    findings.sort(key=lambda f: (-f.severity_rank, f.id))
    return findings
