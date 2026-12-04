"""Knowledge base: schema, loading and validation.

All entries are YAML files under ``knowledge/``. The loader enforces the
schema described in ``knowledge/README.md`` and cross-validates technique
references so the KB cannot contain dangling identifiers.

Techniques declare typed ``state_effects`` (operations the simulation engine
applies to the twin's runtime state), mandatory ``detection_sensors`` (which
sensor classes would observe the technique) and a ``chain_role`` (entry,
movement or impact) used by the attack-chain builder - roles are data, not
hardcoded ID lists. Protocol entries (``knowledge/protocols/``) document each
protocol's authentication model declaratively, map model misconfigurations to
the techniques they enable, and (for Modbus today) map lab log events to
modeled behaviors for detection validation.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from engine.cve_matrix import normalize_product_row
from engine.cve_policy import (
    RECOGNIZED_REVIEW_STATUSES,
    REVIEW_STATUS_FINAL,
    row_evidence_blockers,
    row_evidence_substantive_blockers,
)
from engine.strict_yaml import load_yaml_text
from twin.models import SENSOR_CAPABILITIES
from twin.state import STATE_OPS

# Upper bound for a single knowledge-base YAML entry. Entries are curated
# reference documents (techniques, protocols, playbooks, vulnerabilities);
# anything larger is rejected before being read into memory.
_MAX_ENTRY_BYTES = 10 * 1024 * 1024

IMPACT_CATEGORIES = (
    "Loss of View",
    "Loss of Control",
    "Loss of Safety",
    "Loss of Productivity and Revenue",
    "Damage to Property and Environment",
)

SEVERITIES = ("info", "low", "medium", "high", "critical")

CHAIN_ROLES = ("entry", "movement", "impact")


class KBError(ValueError):
    """Raised for knowledge base schema or reference problems."""


def _require(mapping: dict, key: str, ctx: str) -> Any:
    if key not in mapping or mapping[key] in (None, ""):
        raise KBError(f"{ctx}: missing required field '{key}'")
    return mapping[key]


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


@dataclass(frozen=True)
class StateEffect:
    """A typed state operation a technique applies to matched assets."""

    op: str
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_list(cls, items: list, ctx: str) -> tuple[StateEffect, ...]:
        effects: list[StateEffect] = []
        for i, raw in enumerate(items or []):
            ectx = f"{ctx} state_effects[{i}]"
            if not isinstance(raw, dict) or "op" not in raw:
                raise KBError(f"{ectx}: must be a mapping with an 'op' key")
            op = str(raw["op"])
            if op not in STATE_OPS:
                raise KBError(
                    f"{ectx}: unknown state op '{op}' (allowed: {', '.join(STATE_OPS)})"
                )
            params = raw.get("params", {}) or {}
            if not isinstance(params, dict):
                raise KBError(f"{ectx}: params must be a mapping")
            effects.append(StateEffect(op=op, params=dict(params)))
        return tuple(effects)

    def to_dict(self) -> dict[str, Any]:
        return {"op": self.op, "params": dict(self.params)}


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    description: str
    preconditions: list[dict]
    state_effects: tuple[StateEffect, ...]
    detection_sensors: tuple[str, ...]
    simulated_effects: tuple[str, ...]
    impact_categories: tuple[str, ...]
    detection: tuple[str, ...]
    mitigations: tuple[str, ...]
    references: tuple[str, ...]
    chain_role: str = ""

    @classmethod
    def from_dict(cls, data: dict, source: str) -> Technique:
        ctx = f"technique {source}"
        tech_id = str(_require(data, "id", ctx))
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", tech_id):
            raise KBError(f"{ctx}: id '{tech_id}' must look like T0856 or T1692.001")
        # Required descriptive fields first, so a missing 'tactic' is not
        # masked by a later sensor validation error.
        name = str(_require(data, "name", ctx))
        tactic = str(_require(data, "tactic", ctx))
        description = str(_require(data, "description", ctx))
        impacts = tuple(str(x) for x in _as_list(data.get("impact_categories")))
        for imp in impacts:
            if imp not in IMPACT_CATEGORIES:
                raise KBError(
                    f"{ctx}: unknown impact category '{imp}' "
                    f"(allowed: {', '.join(IMPACT_CATEGORIES)})"
                )
        sensors = tuple(str(s) for s in _as_list(data.get("detection_sensors")))
        if not sensors:
            raise KBError(
                f"{ctx}: 'detection_sensors' is required and must list at least one sensor "
                f"of {', '.join(SENSOR_CAPABILITIES)}"
            )
        for sensor in sensors:
            if sensor not in SENSOR_CAPABILITIES:
                raise KBError(
                    f"{ctx}: unknown detection sensor '{sensor}' "
                    f"(allowed: {', '.join(SENSOR_CAPABILITIES)})"
                )
        effects = StateEffect.from_list(
            list(data.get("state_effects", []) or []), ctx
        )
        chain_role = str(data.get("chain_role", "") or "")
        if chain_role not in CHAIN_ROLES:
            raise KBError(
                f"{ctx}: 'chain_role' is required and must be one of "
                f"{', '.join(CHAIN_ROLES)} (got '{chain_role}')"
            )
        return cls(
            id=tech_id,
            name=name,
            tactic=tactic,
            description=description,
            preconditions=list(data.get("preconditions", []) or []),
            state_effects=effects,
            detection_sensors=sensors,
            simulated_effects=tuple(str(x) for x in _as_list(data.get("simulated_effects"))),
            impact_categories=impacts,
            detection=tuple(str(x) for x in _as_list(data.get("detection"))),
            mitigations=tuple(str(x) for x in _as_list(data.get("mitigations"))),
            references=tuple(str(x) for x in _as_list(data.get("references"))),
            chain_role=chain_role,
        )


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    severity: str
    trigger: list[dict]
    recommend: dict
    rationale: str

    @classmethod
    def from_dict(cls, data: dict, source: str) -> Playbook:
        ctx = f"playbook {source}"
        severity = str(data.get("severity", "medium")).lower()
        if severity not in SEVERITIES:
            raise KBError(f"{ctx}: unknown severity '{severity}'")
        recommend = data.get("recommend") or {}
        return cls(
            id=str(_require(data, "id", ctx)),
            name=str(_require(data, "name", ctx)),
            severity=severity,
            trigger=list(data.get("trigger", []) or []),
            recommend=dict(recommend),
            rationale=str(_require(data, "rationale", ctx)),
        )


@dataclass(frozen=True)
class Behavior:
    id: str
    description: str
    requires: list[dict]
    techniques: tuple[str, ...]
    impact: tuple[str, ...]


@dataclass(frozen=True)
class MalwareProfile:
    id: str
    name: str
    aliases: tuple[str, ...]
    first_seen_year: int
    target: str
    summary: str
    behaviors: tuple[Behavior, ...]
    detection_ideas: tuple[str, ...]
    references: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: dict, source: str) -> MalwareProfile:
        ctx = f"malware profile {source}"
        behaviors = []
        for i, raw in enumerate(data.get("behaviors", []) or []):
            bctx = f"{ctx} behavior[{i}]"
            behaviors.append(
                Behavior(
                    id=str(_require(raw, "id", bctx)),
                    description=str(_require(raw, "description", bctx)),
                    requires=list(raw.get("requires", []) or []),
                    techniques=tuple(str(x) for x in _as_list(raw.get("techniques"))),
                    impact=tuple(str(x) for x in _as_list(raw.get("impact"))),
                )
            )
        if not behaviors:
            raise KBError(f"{ctx}: profile must define at least one behavior")
        return cls(
            id=str(_require(data, "id", ctx)),
            name=str(_require(data, "name", ctx)),
            aliases=tuple(str(x) for x in _as_list(data.get("aliases"))),
            first_seen_year=int(data.get("first_seen_year", 0)),
            target=str(_require(data, "target", ctx)),
            summary=str(_require(data, "summary", ctx)),
            behaviors=tuple(behaviors),
            detection_ideas=tuple(str(x) for x in _as_list(data.get("detection_ideas"))),
            references=tuple(str(x) for x in _as_list(data.get("references"))),
        )


@dataclass(frozen=True)
class VulnEntry:
    id: str
    name: str
    severity: str
    kind: str
    applicability: list[dict]
    summary: str
    techniques: tuple[str, ...]
    mitigations: tuple[str, ...]
    references: tuple[str, ...]
    merge_with: str = ""

    @classmethod
    def from_dict(cls, data: dict, source: str) -> VulnEntry:
        ctx = f"vuln {source}"
        severity = str(_require(data, "severity", ctx)).lower()
        if severity not in SEVERITIES:
            raise KBError(f"{ctx}: unknown severity '{severity}'")
        return cls(
            id=str(_require(data, "id", ctx)),
            name=str(_require(data, "name", ctx)),
            severity=severity,
            kind=str(_require(data, "kind", ctx)),
            applicability=list(data.get("applicability", []) or []),
            summary=str(_require(data, "summary", ctx)),
            techniques=tuple(str(x) for x in _as_list(data.get("techniques"))),
            mitigations=tuple(str(x) for x in _as_list(data.get("mitigations"))),
            references=tuple(str(x) for x in _as_list(data.get("references"))),
            merge_with=str(data.get("merge_with", "") or ""),
        )


@dataclass(frozen=True)
class CveIntelligenceEntry:
    """Curated CVE advisory data, kept separate from posture VulnEntry records."""

    cve_id: str
    title: str
    summary: str
    data: dict[str, Any]
    source_path: str
    source_sha256: str

    @classmethod
    def from_dict(
        cls, data: dict, source: str, source_path: str, source_sha256: str
    ) -> CveIntelligenceEntry:
        ctx = f"CVE intelligence {source}"
        cve_id = str(_require(data, "cve_id", ctx))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            raise KBError(f"{ctx}: cve_id must use canonical CVE-YYYY-NNNN format")
        if Path(source).stem != cve_id:
            raise KBError(f"{ctx}: filename must match cve_id {cve_id}")
        if data.get("schema_version") != 1:
            raise KBError(f"{ctx}: unsupported schema_version (expected 1)")
        products = data.get("affected_products")
        if not isinstance(products, list) or not products:
            raise KBError(f"{ctx}: affected_products must be a non-empty list")
        if any(not isinstance(product, dict) for product in products):
            raise KBError(f"{ctx}: every affected_products entry must be a mapping")
        review = data.get("review")
        if not isinstance(review, dict) or review.get("confidence") not in {
            "high", "medium", "low"
        }:
            raise KBError(f"{ctx}: review.confidence must be high, medium or low")
        status = review.get("status")
        if status not in RECOGNIZED_REVIEW_STATUSES:
            raise KBError(
                f"{ctx}: review.status must be a recognized review state "
                f"({', '.join(sorted(RECOGNIZED_REVIEW_STATUSES))}); got {status!r}. "
                f"Automatic promotion additionally requires '{REVIEW_STATUS_FINAL}'"
            )
        automatic = data.get("automatic_applicability")
        if automatic is not None and type(automatic) is not bool:
            raise KBError(f"{ctx}: automatic_applicability must be a boolean when supplied")
        for index, product in enumerate(products):
            norm = normalize_product_row(product)
            if norm.rejected:
                raise KBError(
                    f"{ctx}: affected_products[{index}] rejected by canonical "
                    f"normalization: {'; '.join(norm.errors)}"
                )
        return cls(
            cve_id=cve_id,
            title=str(_require(data, "title", ctx)),
            summary=str(_require(data, "summary", ctx)),
            data=dict(data),
            source_path=source_path,
            source_sha256=source_sha256,
        )


@dataclass(frozen=True)
class PostureWarning:
    """A protocol misconfiguration that enables techniques (declarative)."""

    id: str
    condition: list[dict]
    enables: tuple[str, ...]
    note: str = ""


@dataclass(frozen=True)
class LabEventMap:
    """Maps a lab-observed event (e.g. a Modbus function code) to model behavior."""

    event: str
    function_codes: tuple[int, ...]
    behavior: str                     # a STATE_OPS member or descriptive behavior
    techniques: tuple[str, ...]


@dataclass(frozen=True)
class ProtocolEntry:
    id: str
    protocol: str
    name: str
    default_port: int | None
    authentication: str
    posture_warnings: tuple[PostureWarning, ...]
    lab_event_map: tuple[LabEventMap, ...]
    references: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: dict, source: str) -> ProtocolEntry:
        ctx = f"protocol {source}"
        entry_id = str(_require(data, "id", ctx))
        if not entry_id.startswith("PROTO-"):
            raise KBError(f"{ctx}: id '{entry_id}' must start with 'PROTO-'")
        port = data.get("default_port")
        warnings: list[PostureWarning] = []
        for i, raw in enumerate(data.get("posture_warnings", []) or []):
            wctx = f"{ctx} posture_warnings[{i}]"
            if not isinstance(raw, dict) or "id" not in raw or "condition" not in raw:
                raise KBError(f"{wctx}: must be a mapping with 'id' and 'condition'")
            enables = tuple(str(t) for t in _as_list(raw.get("enables")))
            if not enables:
                raise KBError(f"{wctx}: 'enables' must list at least one technique")
            warnings.append(
                PostureWarning(
                    id=str(raw["id"]),
                    condition=list(raw["condition"] or []),
                    enables=enables,
                    note=str(raw.get("note", "") or ""),
                )
            )
        lab_map: list[LabEventMap] = []
        for i, raw in enumerate(data.get("lab_event_map", []) or []):
            ectx = f"{ctx} lab_event_map[{i}]"
            if not isinstance(raw, dict) or "event" not in raw or "behavior" not in raw:
                raise KBError(f"{ectx}: must be a mapping with 'event' and 'behavior'")
            codes = tuple(int(c) for c in _as_list(raw.get("function_codes", [])))
            lab_map.append(
                LabEventMap(
                    event=str(raw["event"]),
                    function_codes=codes,
                    behavior=str(raw["behavior"]),
                    techniques=tuple(str(t) for t in _as_list(raw.get("techniques"))),
                )
            )
        return cls(
            id=entry_id,
            protocol=str(_require(data, "protocol", ctx)),
            name=str(_require(data, "name", ctx)),
            default_port=int(port) if port is not None else None,
            authentication=str(_require(data, "authentication", ctx)),
            posture_warnings=tuple(warnings),
            lab_event_map=tuple(lab_map),
            references=tuple(str(x) for x in _as_list(data.get("references"))),
        )



@dataclass(frozen=True)
class ProcessBehaviorRule:
    """A deterministic, declarative rule for a time-series process behavior."""

    id: str
    name: str
    description: str
    signal: str
    unit: str
    sample_count: int
    sample_interval_seconds: float
    metric: str
    operator: str
    threshold: float
    evidence_class: str
    basis: str
    basis_statement: str
    severity: str
    references: tuple[str, ...]
    # Optional evidence-gate declarations (#84 required_before_reconsideration).
    # A rule that declares ``requires_machine_identity: true`` etc. instructs
    # the evaluator to fail closed when the caller supplies no matching
    # evidence, instead of evaluating the numeric window against the threshold.
    # Gates are opt-in: rules that omit the block keep the historical
    # (rule, samples) two-argument contract.
    requires_machine_identity: bool = False
    requires_measurement_context: bool = False
    requires_comparable_conditions: bool = False
    requires_baseline_provenance: bool = False

    @classmethod
    def from_dict(cls, data: dict, source: str) -> ProcessBehaviorRule:
        ctx = f"process behavior rule {source}"
        rule_id = str(_require(data, "id", ctx))
        if not re.fullmatch(r"BEH-[A-Z0-9][A-Z0-9-]{2,63}", rule_id):
            raise KBError(
                f"{ctx}: id must start with BEH- and use uppercase letters, digits or hyphens"
            )

        name = str(_require(data, "name", ctx))
        description = str(_require(data, "description", ctx))
        signal = str(_require(data, "signal", ctx))
        unit = str(_require(data, "unit", ctx))

        window = data.get("window")
        if not isinstance(window, dict):
            raise KBError(f"{ctx}: window must be a mapping")
        sample_count = window.get("sample_count")
        if (
            isinstance(sample_count, bool)
            or not isinstance(sample_count, int)
            or not 2 <= sample_count <= 1000
        ):
            raise KBError(f"{ctx}: window.sample_count must be an integer from 2 to 1000")
        sample_interval = window.get("sample_interval_seconds")
        if isinstance(sample_interval, bool) or not isinstance(sample_interval, (int, float)):
            raise KBError(
                f"{ctx}: window.sample_interval_seconds must be a finite positive number"
            )
        try:
            sample_interval_value = float(sample_interval)
        except (OverflowError, ValueError):
            raise KBError(
                f"{ctx}: window.sample_interval_seconds must be a finite positive number"
            ) from None
        if not math.isfinite(sample_interval_value) or sample_interval_value <= 0:
            raise KBError(
                f"{ctx}: window.sample_interval_seconds must be a finite positive number"
            )

        condition = data.get("condition")
        if not isinstance(condition, dict):
            raise KBError(f"{ctx}: condition must be a mapping")
        metric = condition.get("metric")
        operator = condition.get("operator")
        threshold = condition.get("threshold")
        if metric != "peak_to_peak":
            raise KBError(f"{ctx}: condition.metric must be 'peak_to_peak'")
        if operator != "greater_than":
            raise KBError(f"{ctx}: condition.operator must be 'greater_than'")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise KBError(f"{ctx}: condition.threshold must be a finite positive number")
        try:
            threshold_value = float(threshold)
        except (OverflowError, ValueError):
            raise KBError(
                f"{ctx}: condition.threshold must be a finite positive number"
            ) from None
        if not math.isfinite(threshold_value) or threshold_value <= 0:
            raise KBError(f"{ctx}: condition.threshold must be a finite positive number")

        evidence = data.get("evidence")
        if not isinstance(evidence, dict):
            raise KBError(f"{ctx}: evidence must be a mapping")
        evidence_class = evidence.get("class")
        if evidence_class != "behavior_match":
            raise KBError(f"{ctx}: evidence.class must be 'behavior_match'")
        basis = evidence.get("basis")
        if basis not in {"modeled", "sourced"}:
            raise KBError(f"{ctx}: evidence.basis must be 'modeled' or 'sourced'")
        basis_statement = evidence.get("basis_statement")
        if not isinstance(basis_statement, str) or not basis_statement.strip():
            raise KBError(f"{ctx}: evidence.basis_statement is required")
        references = tuple(str(item) for item in _as_list(data.get("references")))
        if basis == "sourced" and not references:
            raise KBError(f"{ctx}: sourced behavior rules require at least one reference")
        if any(not reference.startswith("https://") for reference in references):
            raise KBError(f"{ctx}: references must use HTTPS")

        severity = str(data.get("severity", "medium")).lower()
        if severity not in SEVERITIES:
            raise KBError(f"{ctx}: unknown severity '{severity}'")

        evidence_gates = data.get("evidence_gates")
        if evidence_gates is not None and not isinstance(evidence_gates, dict):
            raise KBError(f"{ctx}: evidence_gates must be a mapping")
        gate_spec = evidence_gates or {}
        if gate_spec:
            unknown = set(gate_spec) - {
                "machine_identity",
                "measurement_context",
                "comparable_conditions",
                "baseline_provenance",
            }
            if unknown:
                raise KBError(
                    f"{ctx}: evidence_gates has unknown keys {sorted(unknown)}"
                )
        requires_machine_identity = bool(gate_spec.get("machine_identity", False))
        requires_measurement_context = bool(gate_spec.get("measurement_context", False))
        requires_comparable_conditions = bool(gate_spec.get("comparable_conditions", False))
        requires_baseline_provenance = bool(gate_spec.get("baseline_provenance", False))

        return cls(
            id=rule_id,
            name=name,
            description=description,
            signal=signal,
            unit=unit,
            sample_count=sample_count,
            sample_interval_seconds=sample_interval_value,
            metric=metric,
            operator=operator,
            threshold=threshold_value,
            evidence_class=evidence_class,
            basis=basis,
            basis_statement=basis_statement,
            severity=severity,
            references=references,
            requires_machine_identity=requires_machine_identity,
            requires_measurement_context=requires_measurement_context,
            requires_comparable_conditions=requires_comparable_conditions,
            requires_baseline_provenance=requires_baseline_provenance,
        )


@dataclass
class KnowledgeBase:
    techniques: dict[str, Technique] = field(default_factory=dict)
    playbooks: dict[str, Playbook] = field(default_factory=dict)
    malware_profiles: dict[str, MalwareProfile] = field(default_factory=dict)
    vulns: dict[str, VulnEntry] = field(default_factory=dict)
    protocols: dict[str, ProtocolEntry] = field(default_factory=dict)
    process_behavior_rules: dict[str, ProcessBehaviorRule] = field(default_factory=dict)
    cve_intelligence: dict[str, CveIntelligenceEntry] = field(default_factory=dict)
    sources: dict[str, list[str]] = field(default_factory=dict)
    # Rev2 (D-7): the source registry from intelligence/sources.yaml
    # (id -> source record). Required for the substantive row-evidence
    # contract shared by the loader and the promotion gate.
    source_registry: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_registry_path: str = ""
    source_registry_sha256: str = ""
    source_registry_reviewed_at: str = ""

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, directory: str | Path) -> KnowledgeBase:
        directory = Path(directory)
        if not directory.exists():
            raise KBError(f"knowledge directory not found: {directory}")
        kb = cls()
        subdirs = {
            "attack-techniques": (kb._load_technique, "techniques"),
            "playbooks": (kb._load_playbook, "playbooks"),
            "malware-pathology": (kb._load_malware, "malware_profiles"),
            "vulns": (kb._load_vuln, "vulns"),
            "protocols": (kb._load_protocol, "protocols"),
            "process-behaviors": (kb._load_process_behavior_rule, "process_behavior_rules"),
        }
        for sub, (loader, key) in subdirs.items():
            sub_dir = directory / sub
            files = sorted(sub_dir.glob("*.yaml")) + sorted(sub_dir.glob("*.yml"))
            for path in files:
                data = _read_yaml(path)
                loader(data, path.name)
                kb.sources.setdefault(key, []).append(path.name)
        intelligence_dir = directory / "intelligence" / "vulnerabilities"
        if intelligence_dir.is_dir():
            kb._load_source_registry(directory / "intelligence" / "sources.yaml")
            files = sorted(intelligence_dir.glob("CVE-*.yaml")) + sorted(
                intelligence_dir.glob("CVE-*.yml")
            )
            for path in files:
                raw = path.read_bytes()
                try:
                    data = load_yaml_text(raw.decode("utf-8"), source=path.name)
                except (UnicodeError, yaml.YAMLError, ValueError) as exc:
                    raise KBError(f"{path.name}: invalid YAML ({exc})") from exc
                if not isinstance(data, dict):
                    raise KBError(f"{path.name}: entry must be a YAML mapping")
                entry = CveIntelligenceEntry.from_dict(
                    data,
                    path.name,
                    path.relative_to(directory).as_posix(),
                    hashlib.sha256(raw).hexdigest(),
                )
                if entry.cve_id in kb.cve_intelligence:
                    raise KBError(f"duplicate CVE intelligence id {entry.cve_id}")
                kb.cve_intelligence[entry.cve_id] = entry
                kb.sources.setdefault("cve_intelligence", []).append(path.name)
        kb.cross_validate()
        return kb

    # -------------------------------------------------------------- loaders
    def _load_source_registry(self, path: Path) -> None:
        """Load intelligence/sources.yaml into the source registry (rev2).

        Fail-closed: a present-but-malformed registry is a KBError. A missing
        registry leaves it empty, which disables every automatic-promotion
        path (declared row refs cannot resolve). Records that opt into
        automatic applicability validate their row-level source_refs against
        this registry in ``cross_validate``.
        """
        if not path.is_file():
            return
        try:
            raw = path.read_bytes()
            data = load_yaml_text(raw.decode("utf-8"), source=path.name)
        except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
            raise KBError(f"{path.name}: invalid YAML ({exc})") from exc
        entries = data.get("sources") if isinstance(data, dict) else None
        if not isinstance(entries, list) or not entries:
            raise KBError(f"{path.name}: 'sources' must be a non-empty list")
        self.source_registry_path = "intelligence/sources.yaml"
        self.source_registry_sha256 = hashlib.sha256(raw).hexdigest()
        reviewed_at = data.get("reviewed_at") if isinstance(data, dict) else None
        self.source_registry_reviewed_at = (
            reviewed_at if isinstance(reviewed_at, str) else ""
        )
        for index, item in enumerate(entries):
            label = f"{path.name}: sources[{index}]"
            if not isinstance(item, dict):
                raise KBError(f"{label} must be a mapping")
            sid = item.get("id")
            if not isinstance(sid, str) or not sid.strip():
                raise KBError(f"{label} must declare a non-empty id")
            if sid in self.source_registry:
                raise KBError(f"{path.name}: duplicate source id {sid!r}")
            self.source_registry[sid] = item

    def _load_technique(self, data: dict, source: str) -> None:
        tech = Technique.from_dict(data, source)
        if tech.id in self.techniques:
            raise KBError(f"duplicate technique id {tech.id}")
        self.techniques[tech.id] = tech

    def _load_playbook(self, data: dict, source: str) -> None:
        pb = Playbook.from_dict(data, source)
        if pb.id in self.playbooks:
            raise KBError(f"duplicate playbook id {pb.id}")
        self.playbooks[pb.id] = pb

    def _load_malware(self, data: dict, source: str) -> None:
        profile = MalwareProfile.from_dict(data, source)
        if profile.id in self.malware_profiles:
            raise KBError(f"duplicate malware profile id {profile.id}")
        self.malware_profiles[profile.id] = profile

    def _load_vuln(self, data: dict, source: str) -> None:
        vuln = VulnEntry.from_dict(data, source)
        if vuln.id in self.vulns:
            raise KBError(f"duplicate vuln id {vuln.id}")
        self.vulns[vuln.id] = vuln

    def _load_protocol(self, data: dict, source: str) -> None:
        entry = ProtocolEntry.from_dict(data, source)
        if entry.id in self.protocols:
            raise KBError(f"duplicate protocol id {entry.id}")
        self.protocols[entry.id] = entry

    def _load_process_behavior_rule(self, data: dict, source: str) -> None:
        rule = ProcessBehaviorRule.from_dict(data, source)
        if rule.id in self.process_behavior_rules:
            raise KBError(f"duplicate process behavior rule id {rule.id}")
        self.process_behavior_rules[rule.id] = rule

    # --------------------------------------------------------- integrity
    def cross_validate(self) -> None:
        for pb in self.playbooks.values():
            for tech_id in _as_list(pb.recommend.get("techniques")):
                if tech_id not in self.techniques:
                    raise KBError(
                        f"playbook {pb.id} references unknown technique {tech_id}"
                    )
        for profile in self.malware_profiles.values():
            for behavior in profile.behaviors:
                for tech_id in behavior.techniques:
                    if tech_id not in self.techniques:
                        raise KBError(
                            f"malware profile {profile.id} behavior {behavior.id} "
                            f"references unknown technique {tech_id}"
                        )
        for vuln in self.vulns.values():
            for tech_id in vuln.techniques:
                if tech_id not in self.techniques:
                    raise KBError(
                        f"vuln {vuln.id} references unknown technique {tech_id}"
                    )
            if vuln.merge_with and not vuln.merge_with.startswith("P-"):
                raise KBError(
                    f"vuln {vuln.id}: merge_with must reference a probe id (P-...)"
                )
        for entry in self.cve_intelligence.values():
            links = entry.data.get("knowledge_links", {})
            if not isinstance(links, dict):
                raise KBError(f"CVE {entry.cve_id}: knowledge_links must be a mapping")
            posture_id = links.get("posture_record")
            if posture_id is not None and not isinstance(posture_id, str):
                raise KBError(
                    f"CVE {entry.cve_id}: knowledge_links.posture_record must be a string"
                )
            if posture_id and posture_id not in self.vulns:
                raise KBError(
                    f"CVE {entry.cve_id} references unknown posture record {posture_id}"
                )
            for tech_id in _as_list(links.get("attack_techniques")):
                if tech_id not in self.techniques:
                    raise KBError(
                        f"CVE {entry.cve_id} references unknown technique {tech_id}"
                    )
            # Rev2 (D-7): records that opt into automatic applicability must
            # carry substantive row-level evidence. The shared policy contract
            # runs here as well, so every knowledge-base load path validates
            # it and no promotion path can bypass the loader.
            products = entry.data.get("affected_products")
            if entry.data.get("automatic_applicability") is True and isinstance(
                products, list
            ):
                norms = [
                    normalize_product_row(product)
                    for product in products
                    if isinstance(product, dict)
                ]
                evidence_blockers = row_evidence_blockers(entry.data, norms)
                evidence_blockers += row_evidence_substantive_blockers(
                    entry.data, norms, self.source_registry
                )
                if evidence_blockers:
                    raise KBError(
                        f"CVE {entry.cve_id}: " + "; ".join(evidence_blockers)
                    )
        for proto in self.protocols.values():
            for warning in proto.posture_warnings:
                for tech_id in warning.enables:
                    if tech_id not in self.techniques:
                        raise KBError(
                            f"protocol {proto.id} warning {warning.id} enables unknown "
                            f"technique {tech_id}"
                        )
            for mapping in proto.lab_event_map:
                for tech_id in mapping.techniques:
                    if tech_id not in self.techniques:
                        raise KBError(
                            f"protocol {proto.id} lab_event_map[{mapping.event}] references "
                            f"unknown technique {tech_id}"
                        )

    def technique(self, tech_id: str) -> Technique | None:
        return self.techniques.get(tech_id)

    def protocol_for(self, protocol: str) -> ProtocolEntry | None:
        return self.protocols.get(f"PROTO-{protocol.upper()}")

    def stats(self) -> dict[str, int]:
        return {
            "techniques": len(self.techniques),
            "playbooks": len(self.playbooks),
            "malware_profiles": len(self.malware_profiles),
            "vulns": len(self.vulns),
            "protocols": len(self.protocols),
            "cve_intelligence": len(self.cve_intelligence),
        }


def _read_yaml(path: Path) -> dict:
    if path.stat().st_size > _MAX_ENTRY_BYTES:
        raise KBError(f"{path.name}: entry exceeds the {_MAX_ENTRY_BYTES}-byte limit")
    try:
        data = load_yaml_text(path.read_text(encoding="utf-8"), source=path.name)
    except (yaml.YAMLError, ValueError) as exc:
        raise KBError(f"{path.name}: invalid YAML ({exc})") from exc
    if not isinstance(data, dict):
        raise KBError(f"{path.name}: entry must be a YAML mapping")
    return data
