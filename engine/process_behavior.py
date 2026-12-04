"""Deterministic evaluation of declarative process-behavior rules.

The caller supplies a chronological sequence of already-normalized numeric
samples at the cadence declared by the rule. This module performs no device
I/O, collection, interpolation, resampling, control action or safety analysis.

A rule may declare optional ``evidence_gates`` (#84 reconsideration criteria):
when a gate is required, the caller must pass the corresponding keyword
evidence or the evaluator fails closed with ``status: "evidence_gate_failed"``
instead of evaluating the numeric window. Rules that declare no gates keep the
historical two-argument contract.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from numbers import Real
from typing import Any

from engine.kb import ProcessBehaviorRule

_MAX_PROCESS_SAMPLES = 10_000


def evaluate_process_behavior(
    rule: ProcessBehaviorRule,
    samples: Sequence[int | float],
    *,
    machine_identity: str | None = None,
    measurement_context: str | None = None,
    comparable_conditions: str | None = None,
    baseline_provenance: str | None = None,
) -> dict[str, Any]:
    """Evaluate the latest fixed-size sample window against one behavior rule.

    Samples must be chronological and already sampled at the interval
    declared by the rule. The evaluator cannot verify that cadence because
    timestamps are intentionally outside this vertical slice.
    Invalid numeric evidence is rejected; too few samples are inconclusive.

    Keyword evidence arguments implement the #84 evidence gates: when a rule
    declares ``requires_*: true`` for a gate and the caller omits the matching
    keyword, the result is ``evidence_gate_failed`` rather than a numeric
    match. This prevents a sourced rule from emitting ``behavior_match`` when
    the runtime cannot establish the evidence contract the source requires.
    """
    if not isinstance(rule, ProcessBehaviorRule):
        raise TypeError("rule must be a ProcessBehaviorRule")
    if isinstance(samples, (str, bytes)) or not isinstance(samples, Sequence):
        raise ValueError("samples must be a sequence of finite numbers")
    if len(samples) > _MAX_PROCESS_SAMPLES:
        raise ValueError(
            f"samples must contain no more than {_MAX_PROCESS_SAMPLES} values"
        )

    values: list[float] = []
    for index, sample in enumerate(samples):
        if isinstance(sample, bool) or not isinstance(sample, Real):
            raise ValueError(f"samples[{index}] must be a finite number")
        try:
            numeric = float(sample)
        except (OverflowError, ValueError):
            raise ValueError(f"samples[{index}] must be a finite number") from None
        if not math.isfinite(numeric):
            raise ValueError(f"samples[{index}] must be a finite number")
        values.append(numeric)

    common = {
        "rule_id": rule.id,
        "signal": rule.signal,
        "unit": rule.unit,
        "rule_basis": rule.basis,
        "basis_statement": rule.basis_statement,
        "sample_interval_seconds": rule.sample_interval_seconds,
        "samples_required": rule.sample_count,
        "threshold": rule.threshold,
        "threshold_operator": rule.operator,
        "threshold_metric": rule.metric,
        "references": list(rule.references),
    }

    # Evidence gates: a sourced rule that declares required evidence
    # fails closed when the caller cannot supply it. The gate is checked
    # before the numeric comparison so a missing-evidence result never
    # coincides with a behavior_match on the same window.
    missing_gates: list[str] = []
    if rule.requires_machine_identity and not machine_identity:
        missing_gates.append("machine_identity")
    if rule.requires_measurement_context and not measurement_context:
        missing_gates.append("measurement_context")
    if rule.requires_comparable_conditions and not comparable_conditions:
        missing_gates.append("comparable_conditions")
    if rule.requires_baseline_provenance and not baseline_provenance:
        missing_gates.append("baseline_provenance")
    if missing_gates:
        return {
            **common,
            "status": "evidence_gate_failed",
            "evidence_class": "unknown",
            "samples_received": len(values),
            "peak_to_peak": None,
            "severity": None,
            "missing_evidence": missing_gates,
            "rationale": (
                f"Rule {rule.id} declares evidence gates "
                f"{missing_gates} but the caller supplied no matching "
                "evidence. A behavior_match cannot be emitted without the "
                "evidence contract the source requires; this is not a "
                "negative finding or a clean bill of health."
            ),
        }

    if len(values) < rule.sample_count:
        return {
            **common,
            "status": "inconclusive",
            "evidence_class": "unknown",
            "samples_received": len(values),
            "peak_to_peak": None,
            "severity": None,
            "rationale": (
                f"Insufficient samples: {len(values)} received, "
                f"{rule.sample_count} required. Missing samples do not "
                "establish normal behavior or the absence of an anomaly."
            ),
        }

    window = values[-rule.sample_count:]
    peak_to_peak = max(window) - min(window)
    if not math.isfinite(peak_to_peak):
        raise ValueError("peak-to-peak result must be finite")
    matched = peak_to_peak > rule.threshold
    if matched:
        status = "behavior_match"
        evidence_class = rule.evidence_class
        severity = rule.severity
        rationale = (
            f"Peak-to-peak {rule.signal} amplitude was {peak_to_peak:g} "
            f"{rule.unit}, greater than the modeled threshold of "
            f"{rule.threshold:g} {rule.unit}. This is a behavior match, "
            "not a CVE finding or a safety determination."
        )
    else:
        status = "not_matched"
        evidence_class = None
        severity = None
        rationale = (
            f"Peak-to-peak {rule.signal} amplitude was {peak_to_peak:g} "
            f"{rule.unit}, which did not exceed the modeled threshold of "
            f"{rule.threshold:g} {rule.unit} in this window. This does not "
            "establish normality outside the supplied sample window."
        )

    return {
        **common,
        "status": status,
        "evidence_class": evidence_class,
        "samples_received": len(values),
        "samples_evaluated": len(window),
        "peak_to_peak": peak_to_peak,
        "severity": severity,
        "rationale": rationale,
    }
