"""Shared review/promotion policy for curated CVE intelligence (D-1 contract).

This module is the single source of truth for the review-state rules. It is
consumed by the three enforcement layers so they cannot diverge:

- ``engine.kb`` (loader): only recognized ``review.status`` values may enter
  the knowledge base at all.
- ``engine.cve_intelligence`` (promotion gate): the review-side blockers that
  keep a curated CVE assessment from becoming an ordinary finding.
- ``scripts.review_knowledge`` (independent reviewer): deterministic ERROR
  findings when a record opts into automatic applicability without the final
  review state and the required confidence.

Policy: ``review.confidence: high`` alone is NOT an approval. Automatic
promotion additionally requires an explicit ``automatic_applicability: true``
opt-in AND the final review state ``primary_sources_cross_checked``.
Intermediate states (partial product matrix, mapping caveat) and
``needs_review`` always block promotion by default.

Rev1 additions (single contract for the whole-lifecycle rules):

- ``open_lower_bound_blockers(norms)``: a ``version_range.fixed_version``
  that is the row's only structured bound cannot authorize promotion without
  an explicit ``version_start_*`` bound or a
  ``version_range.all_earlier_versions_affected: true`` attestation. The
  comparator caps the same rows at POTENTIALLY_AFFECTED, so comparator and
  gate cannot diverge.
- ``row_evidence_blockers(record, norms)`` / ``row_evidence_review_errors``:
  records that opt into automatic applicability must carry row-level
  ``source_refs`` (resolvable in ``sources.yaml``) on every row with
  structured version scope, so the record-level review state is necessary
  but never sufficient.

Rev2 additions (substantive row-level evidence, audit defect D-7):

- ``APPLICABILITY_EVIDENCE_SOURCE_TYPES``: the explicit allow-list of source
  types that may back a product/versions applicability claim. A source id
  that merely exists in ``sources.yaml`` is NOT sufficient: tool
  documentation, protocol specifications, standards, campaign/malware
  profiles and incident analyses cannot attest which product versions are
  affected.
- ``row_evidence_substantive_blockers(record, norms, source_registry)``:
  gate-layer blockers verifying, for every cited row reference, that (a) the
  id resolves against ``sources.yaml``, (b) its source type is authorized,
  and (c) the id is listed in the record's ``source_ids`` (row evidence must
  belong to the evaluated CVE advisory). The loader runs the same shared
  contract in ``KnowledgeBase.cross_validate`` for opt-in records, so no
  promotion path can bypass it.
- ``row_evidence_review_errors`` additionally emits the deterministic codes
  ``AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_TYPE`` and
  ``AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_SCOPE``.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from engine.cve_matrix import (
    ROW_SOURCE_REFS_KEY,
    NormalizedProductRow,
)

# Source types authorized to back product/versions applicability claims in
# affected_products rows. Everything else in sources.yaml (tool documentation,
# packet-analysis or monitoring documentation, vulnerability-management
# documentation, protocol specifications and guidance, standards, campaign or
# malware profiles, incident analyses) is evidence about techniques, tools or
# context - never about which product versions a CVE affects.
APPLICABILITY_EVIDENCE_SOURCE_TYPES = frozenset(
    {
        "official_machine_readable_vulnerability_records",
        "vulnerability_enrichment_api",
        "known_exploited_vulnerabilities_catalog",
        "industrial_control_system_advisories",
        "industrial_control_system_advisory_release_digest",
        "vendor_security_advisories",
        "vendor_security_advisory",
    }
)

REVIEW_STATUS_FINAL = "primary_sources_cross_checked"
REVIEW_STATUS_PARTIAL_MATRIX = "primary_source_cross_checked_partial_product_matrix"
REVIEW_STATUS_MAPPING_CAVEAT = "primary_source_cross_checked_with_mapping_caveat"
REVIEW_STATUS_NEEDS_REVIEW = "needs_review"

RECOGNIZED_REVIEW_STATUSES = frozenset(
    {
        REVIEW_STATUS_FINAL,
        REVIEW_STATUS_PARTIAL_MATRIX,
        REVIEW_STATUS_MAPPING_CAVEAT,
        REVIEW_STATUS_NEEDS_REVIEW,
    }
)

BLOCKING_REVIEW_STATUSES = frozenset(
    {
        REVIEW_STATUS_PARTIAL_MATRIX,
        REVIEW_STATUS_MAPPING_CAVEAT,
        REVIEW_STATUS_NEEDS_REVIEW,
    }
)

REQUIRED_CONFIDENCE = "high"


def _review_fields(record: Mapping[str, Any]) -> tuple[Any, Any]:
    review = record.get("review")
    if not isinstance(review, Mapping):
        return None, None
    return review.get("status"), review.get("confidence")


def review_status_blockers(record: Mapping[str, Any]) -> tuple[str, ...]:
    """Promotion blockers for the review-state dimension (gate layer)."""
    status, _confidence = _review_fields(record)
    if status is None:
        return (
            "review.status is missing; automatic promotion requires "
            f"'{REVIEW_STATUS_FINAL}'",
        )
    if status not in RECOGNIZED_REVIEW_STATUSES:
        return (
            f"review.status {str(status)!r} is not a recognized review state; "
            f"automatic promotion requires '{REVIEW_STATUS_FINAL}'",
        )
    if status != REVIEW_STATUS_FINAL:
        return (
            f"review.status {str(status)!r} does not authorize automatic promotion; "
            f"requires '{REVIEW_STATUS_FINAL}'",
        )
    return ()


def review_confidence_blockers(record: Mapping[str, Any]) -> tuple[str, ...]:
    """Promotion blockers for the confidence dimension (gate layer)."""
    _status, confidence = _review_fields(record)
    if confidence != REQUIRED_CONFIDENCE:
        return ("review confidence must be high",)
    return ()


def automatic_applicability_blockers(record: Mapping[str, Any]) -> tuple[str, ...]:
    """Full review-side promotion gate: opt-in + review.status + confidence.

    Shared contract used by ``engine.cve_intelligence._promotion_blockers`` so
    the gate cannot drift from the policy implemented here.
    """
    blockers: list[str] = []
    if record.get("automatic_applicability") is not True:
        blockers.append("record must explicitly set automatic_applicability: true")
    blockers.extend(review_status_blockers(record))
    blockers.extend(review_confidence_blockers(record))
    return tuple(blockers)


def open_lower_bound_blockers(
    norms: Iterable[NormalizedProductRow],
) -> tuple[str, ...]:
    """Promotion blockers for rows whose only structured bound is ``fixed_version``.

    Mirrors the comparator cap in ``engine.applicability``: such rows can
    never yield the formal AFFECTED verdict, so promotion is blocked with an
    explicit message unless the curator attests the open lower bound (or
    declares an explicit ``version_start_*`` bound).
    """
    blockers: list[str] = []
    for norm in norms:
        if norm.rejected:
            continue
        if norm.fixed_only_open_lower and not norm.earlier_versions_attested:
            blockers.append(
                "fixed_version is the only structured version bound; automatic "
                "promotion requires an explicit version_start_* bound or "
                "version_range.all_earlier_versions_affected: true"
            )
    return tuple(blockers)


def row_evidence_blockers(
    record: Mapping[str, Any],
    norms: Iterable[NormalizedProductRow],
) -> tuple[str, ...]:
    """Promotion blockers for missing row-level source evidence.

    Only decisive for records that opted into automatic applicability (the
    promotion path). Every selected row with structured version scope must
    cite row-level ``source_refs``; otherwise the record-level review state
    would silently cover rows that were never individually verified.
    """
    if record.get("automatic_applicability") is not True:
        return ()
    blockers: list[str] = []
    for norm in norms:
        if norm.rejected or not norm.has_structured_scope:
            continue
        if not norm.source_refs:
            blockers.append(
                "row-level source_refs is required on every affected_products "
                "row with structured version scope for automatic promotion"
            )
    return tuple(blockers)


def _record_source_ids(record: Mapping[str, Any]) -> set[str]:
    """The advisory-level source ids a record declares (string members only)."""
    source_ids = record.get("source_ids")
    if not isinstance(source_ids, list):
        return set()
    return {sid for sid in source_ids if isinstance(sid, str) and sid.strip()}


def row_evidence_substantive_blockers(
    record: Mapping[str, Any],
    norms: Iterable[NormalizedProductRow],
    source_registry: Mapping[str, Any] | None,
) -> tuple[str, ...]:
    """Gate blockers for row-level evidence substance (rev2, audit defect D-7).

    For every ``source_refs`` entry on a structured-scope row of an opt-in
    record, mere existence of the id is not enough: the reference must

    1. resolve against ``sources.yaml`` (``source_registry``),
    2. declare a source type in ``APPLICABILITY_EVIDENCE_SOURCE_TYPES``, and
    3. be listed in the record's ``source_ids`` (it must belong to the
       evaluated advisory, not just to the corpus).

    Shared by ``engine.cve_intelligence`` (gate) and ``engine.kb``
    (``cross_validate``), so no promotion path can bypass the contract.
    """
    if record.get("automatic_applicability") is not True:
        return ()
    registry: Mapping[str, Any] = (
        source_registry if isinstance(source_registry, Mapping) else {}
    )
    record_ids = _record_source_ids(record)
    blockers: list[str] = []
    for norm in norms:
        if norm.rejected or not norm.has_structured_scope:
            continue
        for ref in norm.source_refs:
            source = registry.get(ref)
            if source is None:
                blockers.append(
                    f"row-level source_refs entry {ref!r} does not resolve "
                    "against sources.yaml"
                )
                continue
            stype = (
                source.get("type")
                if isinstance(source, Mapping)
                else None
            )
            if stype not in APPLICABILITY_EVIDENCE_SOURCE_TYPES:
                blockers.append(
                    f"row-level source_refs entry {ref!r} declares source type "
                    f"{stype!r}, which is not authorized as product-applicability "
                    "evidence (authorized types: "
                    + ", ".join(sorted(APPLICABILITY_EVIDENCE_SOURCE_TYPES))
                    + ")"
                )
            if ref not in record_ids:
                blockers.append(
                    f"row-level source_refs entry {ref!r} is not listed in the "
                    "record source_ids"
                )
    return tuple(blockers)


def automatic_applicability_review_errors(
    record: Mapping[str, Any],
) -> tuple[tuple[str, str], ...]:
    """Independent-reviewer errors as ``(code, message)`` pairs.

    Returns an empty tuple for records that never opted into automatic
    applicability. A record that does opt in must carry the final review state
    and high confidence; anything else is a deterministic review error.
    """
    if record.get("automatic_applicability") is not True:
        return ()
    status, confidence = _review_fields(record)
    errors: list[tuple[str, str]] = []
    if confidence != REQUIRED_CONFIDENCE:
        errors.append(
            (
                "UNCERTAIN_AUTO_APPLICABILITY",
                "only high-confidence records may opt into automatic applicability.",
            )
        )
    if status is None:
        errors.append(
            (
                "AUTO_APPLICABILITY_REVIEW_STATE",
                f"automatic_applicability=true requires review.status "
                f"'{REVIEW_STATUS_FINAL}'; review.status is missing.",
            )
        )
    elif status not in RECOGNIZED_REVIEW_STATUSES:
        errors.append(
            (
                "AUTO_APPLICABILITY_REVIEW_STATE",
                f"automatic_applicability=true requires review.status "
                f"'{REVIEW_STATUS_FINAL}'; {str(status)!r} is not a recognized "
                f"review state.",
            )
        )
    elif status != REVIEW_STATUS_FINAL:
        errors.append(
            (
                "AUTO_APPLICABILITY_REVIEW_STATE",
                f"automatic_applicability=true requires review.status "
                f"'{REVIEW_STATUS_FINAL}'; {str(status)!r} is an intermediate "
                f"review state.",
            )
        )
    return tuple(errors)


def row_evidence_review_errors(
    record: Mapping[str, Any],
    norms: Iterable[tuple[int, NormalizedProductRow]],
    source_registry: Mapping[str, Any] | set[str] | None = None,
) -> tuple[tuple[str, str], ...]:
    """Independent-reviewer errors for row-level evidence (opt-in records only).

    Returns ``(code, message)`` pairs:

    - ``AUTO_APPLICABILITY_OPEN_LOWER_BOUND``: a row whose only structured
      bound is ``fixed_version`` without attestation - promotion can never
      happen and the curator should declare the explicit bound.
    - ``AUTO_APPLICABILITY_ROW_EVIDENCE``: a structured-scope row without
      ``source_refs``, or with ids absent from the source registry.
    - ``AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_TYPE``: an id that resolves but
      whose source type is not authorized as applicability evidence.
    - ``AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_SCOPE``: an id that resolves
      with an authorized type but is not listed in the record's
      ``source_ids`` (it documents another advisory).
    """
    if record.get("automatic_applicability") is not True:
        return ()
    errors: list[tuple[str, str]] = []
    record_ids = _record_source_ids(record)
    for index, norm in norms:
        label = f"affected_products[{index}]"
        if norm.rejected:
            continue  # already covered by PRODUCT_MATRIX errors
        if norm.fixed_only_open_lower and not norm.earlier_versions_attested:
            errors.append(
                (
                    "AUTO_APPLICABILITY_OPEN_LOWER_BOUND",
                    f"{label}: fixed_version is the only structured bound; declare "
                    f"version_start_* or version_range.all_earlier_versions_affected: "
                    f"true to assert that all earlier versions are affected.",
                )
            )
        if not norm.has_structured_scope:
            continue
        if not norm.source_refs:
            errors.append(
                (
                    "AUTO_APPLICABILITY_ROW_EVIDENCE",
                    f"{label}: row-level source_refs is required for records that "
                    f"opt into automatic applicability ({ROW_SOURCE_REFS_KEY}: "
                    f"list of source ids from sources.yaml).",
                )
            )
        elif source_registry is not None:
            known = set(source_registry)
            unknown = [ref for ref in norm.source_refs if ref not in known]
            if unknown:
                errors.append(
                    (
                        "AUTO_APPLICABILITY_ROW_EVIDENCE",
                        f"{label}: source_refs {unknown} are absent from sources.yaml.",
                    )
                )
            for ref in norm.source_refs:
                if ref in known and isinstance(source_registry, Mapping):
                    item = source_registry[ref]
                    stype = item.get("type") if isinstance(item, Mapping) else None
                    if stype not in APPLICABILITY_EVIDENCE_SOURCE_TYPES:
                        errors.append(
                            (
                                "AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_TYPE",
                                f"{label}: source_refs entry {ref!r} declares source "
                                f"type {stype!r}, which is not authorized as "
                                "product-applicability evidence (authorized types: "
                                + ", ".join(sorted(APPLICABILITY_EVIDENCE_SOURCE_TYPES))
                                + ").",
                            )
                        )
                    if ref not in record_ids:
                        errors.append(
                            (
                                "AUTO_APPLICABILITY_ROW_EVIDENCE_SOURCE_SCOPE",
                                f"{label}: source_refs entry {ref!r} is not listed in "
                                "the record source_ids; row evidence must belong to "
                                "the evaluated advisory.",
                            )
                        )
    return tuple(errors)
