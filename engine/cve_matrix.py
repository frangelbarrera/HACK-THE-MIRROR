"""Canonical representation of curated CVE ``affected_products`` rows (D-2/D-3).

``normalize_product_row`` produces the single normalized object that every
consumer MUST interpret identically:

- the applicability comparator (``engine.applicability``),
- the promotion gates (``engine.cve_intelligence``),
- the knowledge-base loader (``engine.kb``),
- the independent reviewer (``scripts.review_knowledge``).

Because there is exactly one normalization, a version boundary that the
comparator cannot interpret can never be accepted by the promotion gate and
vice versa (no comparator/promotion divergence).

Canonical form
--------------
All structured version fields live in the nested ``version_range`` mapping:

    version_field, version_scheme, all_versions_affected,
    version_start_including, version_start_excluding,
    version_end_including, version_end_excluding, fixed_version

Precedence and rejection rules (unambiguous)
--------------------------------------------
1. Top-level ``fixed_version`` is ALWAYS descriptive human text
   (``fixed_version_text``). Real advisories write values like
   ``"V8.0 Update 11 or later"``; such text is never converted into a version
   boundary. A structured fixed boundary must be declared as
   ``version_range.fixed_version``.
2. Top-level ``affected_versions`` is descriptive human text
   (``affected_versions_text``) and is never consumed by the comparator.
3. Top-level selector keys (``version_field``, ``version_scheme``) are legacy
   aliases: they are canonicalized into ``version_range`` when missing there;
   when declared in both places the nested ``version_range`` value takes
   precedence (recorded as a note, not an error: a selector only chooses which
   inventory field or scheme is compared).
4. Top-level structured bound keys (``version_start_including``,
   ``version_start_excluding``, ``version_end_including``,
   ``version_end_excluding``, ``all_versions_affected``) are legacy aliases:
   canonicalized into ``version_range`` when missing there. The same key
   declared in BOTH locations with DIFFERENT values is ambiguous and the row
   is REJECTED.
5. ``all_versions_affected: true`` combined with ANY version boundary in ANY
   location is a contradiction: the row is REJECTED. It can never yield
   AFFECTED and never allow promotion.
6. Unrecognized keys are REJECTED everywhere: a declared-but-unconsumed
   version matrix must never silently disappear from the evaluation. This
   covers unknown top-level row keys AND unknown keys nested inside
   ``version_range`` (rev2, D-6): a nested key the comparator ignores must
   never coexist with valid bounds and authorize promotion.
7. ``version_range`` must be a mapping; ``all_versions_affected`` and
   ``all_earlier_versions_affected`` must be booleans.
8. Row-level ``source_refs`` (per-row primary-source evidence) is optional;
   when declared it must be a non-empty list of non-empty strings.

``fixed_version`` semantics (rev1: attestation required for promotion)
----------------------------------------------------------------------
A fixed version states where the defect stops existing; it is NOT by itself a
vendor assertion that every earlier release is affected (the defect may have
been introduced later, and other maintenance branches may carry their own
separate fix versions - the OSV schema requires an explicit ``introduced``
event and recommends per-branch ``fixed`` events for exactly this reason).

Therefore, when ``version_range.fixed_version`` is the ONLY structured
boundary of a row:

- the comparator still treats versions strictly below the fixed version as
  affected candidates (``installed >= fixed_version`` -> FIXED), but caps the
  verdict at ``POTENTIALLY_AFFECTED`` (never formal ``AFFECTED``);
- the promotion gate blocks promotion with an explicit blocker.

The open lower bound becomes formal ``AFFECTED`` ONLY when the curator
attests it explicitly by declaring ``version_range.all_earlier_versions_affected:
true`` on that row (allowed ONLY when ``fixed_version`` is the row's only
structured bound) or by declaring an explicit ``version_start_*`` bound.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

BOUND_KEYS = (
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
)
FIXED_BOUND_KEY = "fixed_version"
SELECTOR_KEYS = ("version_field", "version_scheme")
ALL_VERSIONS_KEY = "all_versions_affected"
ALL_EARLIER_KEY = "all_earlier_versions_affected"
ROW_SOURCE_REFS_KEY = "source_refs"

VERSION_RANGE_KEYS = (
    *SELECTOR_KEYS,
    ALL_VERSIONS_KEY,
    *BOUND_KEYS,
    FIXED_BOUND_KEY,
    ALL_EARLIER_KEY,
)

SUPPORTED_VERSION_SCHEMES = ("numeric", "siemens-dotted-hyphen", "siemens-update")
VERSION_FIELD_VALUES = ("software_version", "firmware")

# Human-readable text fields. They are evidence for reviewers, never consumed
# as structured version data by the comparator or the promotion gates.
DESCRIPTIVE_TEXT_KEYS = (
    "affected_versions",
    "fixed_version",
    "corrected_versions",
    "remediation_note",
)

IDENTITY_KEYS = (
    "vendor",
    "product",
    "product_prefix",
    "model",
    "models",
    "catalog_numbers",
    "catalog_number_patterns",
    "hardware_revision",
)

KNOWN_ROW_KEYS = frozenset(
    (
        *IDENTITY_KEYS,
        *DESCRIPTIVE_TEXT_KEYS,
        *SELECTOR_KEYS,
        *BOUND_KEYS,
        ALL_VERSIONS_KEY,
        "version_range",
        ROW_SOURCE_REFS_KEY,
    )
)


@dataclass(frozen=True)
class NormalizedProductRow:
    """The one canonical interpretation of an ``affected_products`` row."""

    identity: Mapping[str, Any]
    version_range: Mapping[str, Any]
    descriptive: Mapping[str, Any]
    fixed_version_text: str | None
    affected_versions_text: str | None
    source_refs: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    @property
    def rejected(self) -> bool:
        return bool(self.errors)

    @property
    def has_structured_scope(self) -> bool:
        """True when the canonical range declares a machine-readable scope."""
        scope = self.version_range
        return scope.get(ALL_VERSIONS_KEY) is True or any(
            scope.get(key) is not None for key in (*BOUND_KEYS, FIXED_BOUND_KEY)
        )

    @property
    def fixed_only_open_lower(self) -> bool:
        """True when ``version_range.fixed_version`` is the ONLY bound.

        No start bound, no end bound and no ``all_versions_affected``: the
        affected lower bound is implicit and open. Attested rows (see
        ``earlier_versions_attested``) keep the formal semantics; unattested
        rows are capped at POTENTIALLY_AFFECTED by the comparator and blocked
        from promotion.
        """
        scope = self.version_range
        if scope.get(FIXED_BOUND_KEY) is None:
            return False
        if scope.get(ALL_VERSIONS_KEY) is True:
            return False
        return not any(scope.get(key) is not None for key in BOUND_KEYS)

    @property
    def earlier_versions_attested(self) -> bool:
        """True when the curator attested that all earlier versions are affected."""
        return self.version_range.get(ALL_EARLIER_KEY) is True


def normalize_product_row(row: Any) -> NormalizedProductRow:
    """Normalize one affected_products row into the canonical form.

    The function never raises: structural problems are returned as ``errors``
    so every consumer can fail closed on exactly the same grounds.
    """
    if not isinstance(row, Mapping):
        return NormalizedProductRow(
            identity={},
            version_range={},
            descriptive={},
            fixed_version_text=None,
            affected_versions_text=None,
            notes=(),
            errors=("affected_products row is not a mapping",),
        )

    errors: list[str] = []
    notes: list[str] = []

    for key in sorted(str(k) for k in row if k not in KNOWN_ROW_KEYS):
        errors.append(
            f"unrecognized affected_products key {key!r} is declared but never consumed"
        )

    raw_range = row.get("version_range")
    if raw_range is None:
        raw_range = {}
    if not isinstance(raw_range, Mapping):
        errors.append("version_range must be a mapping")
        raw_range = {}
    canonical: dict[str, Any] = dict(raw_range)

    # Rev2 (D-6): unknown keys nested inside ``version_range`` are rejected
    # with the same fail-closed contract as unknown top-level row keys. A
    # nested declaration the comparator would silently ignore must never
    # coexist with valid bounds: one normalization diagnostic, consumed by
    # loader, comparator, gate and reviewer alike.
    for key in sorted(str(k) for k in canonical if k not in VERSION_RANGE_KEYS):
        errors.append(
            f"unrecognized version_range key {key!r} is declared but never consumed"
        )

    # Selectors: nested version_range takes precedence (documented rule 3).
    for key in SELECTOR_KEYS:
        top = row.get(key)
        if top is None:
            continue
        nested = canonical.get(key)
        if nested is None:
            canonical[key] = top
        elif nested != top:
            notes.append(
                f"top-level {key}={top!r} is overridden by version_range {nested!r}"
            )

    # Structured affected-set fields: a conflicting duplicate declaration is
    # ambiguous and rejects the row (documented rule 4).
    for key in (*BOUND_KEYS, ALL_VERSIONS_KEY):
        top = row.get(key)
        if top is None:
            continue
        nested = canonical.get(key)
        if nested is None:
            canonical[key] = top
        elif nested != top:
            errors.append(
                f"ambiguous version bound {key!r}: top-level {top!r} conflicts "
                f"with version_range {nested!r}"
            )

    if ALL_VERSIONS_KEY in canonical and type(canonical[ALL_VERSIONS_KEY]) is not bool:
        errors.append("all_versions_affected must be a boolean")
    if ALL_EARLIER_KEY in canonical and type(canonical[ALL_EARLIER_KEY]) is not bool:
        errors.append("all_earlier_versions_affected must be a boolean")

    # Contradiction across any location (documented rule 5).
    if canonical.get(ALL_VERSIONS_KEY) is True and any(
        canonical.get(key) is not None for key in (*BOUND_KEYS, FIXED_BOUND_KEY)
    ):
        errors.append(
            "all_versions_affected=true conflicts with explicit version boundaries"
        )

    # Rev1 fixed_version rule: the open lower bound may only be attested on a
    # row whose ONLY structured bound is version_range.fixed_version.
    if canonical.get(ALL_EARLIER_KEY) is True:
        fixed_only = (
            canonical.get(FIXED_BOUND_KEY) is not None
            and canonical.get(ALL_VERSIONS_KEY) is not True
            and not any(canonical.get(key) is not None for key in BOUND_KEYS)
        )
        if not fixed_only:
            errors.append(
                "all_earlier_versions_affected=true requires version_range."
                "fixed_version as the only structured bound of the row"
            )

    # Rev1 per-row evidence: source_refs must be a non-empty list of strings.
    raw_refs = row.get(ROW_SOURCE_REFS_KEY)
    if raw_refs is not None:
        refs_ok = isinstance(raw_refs, list) and bool(raw_refs) and all(
            isinstance(item, str) and item.strip() for item in raw_refs
        )
        if not refs_ok:
            errors.append(
                "source_refs must be a non-empty list of non-empty source ids"
            )

    identity: dict[str, Any] = {}
    for key in IDENTITY_KEYS:
        value = row.get(key)
        if value is None:
            continue
        if key == "product_prefix" and not (
            isinstance(value, str) and value.strip()
        ):
            continue
        identity[key] = value

    descriptive = {
        key: row[key] for key in DESCRIPTIVE_TEXT_KEYS if row.get(key) is not None
    }
    if "fixed_version" in descriptive and FIXED_BOUND_KEY in canonical:
        notes.append(
            "top-level fixed_version is descriptive text; the structured "
            "boundary is version_range.fixed_version"
        )

    fixed_text = row.get(FIXED_BOUND_KEY)
    affected_text = row.get("affected_versions")
    if (
        canonical.get(FIXED_BOUND_KEY) is not None
        and canonical.get(ALL_VERSIONS_KEY) is not True
        and not any(canonical.get(key) is not None for key in BOUND_KEYS)
    ):
        if canonical.get(ALL_EARLIER_KEY) is True:
            notes.append(
                "fixed_version is the only structured bound; the curator "
                "attested all_earlier_versions_affected=true"
            )
        else:
            notes.append(
                "fixed_version is the only structured bound; versions strictly "
                "below it are capped at POTENTIALLY_AFFECTED until an explicit "
                "version_start_* bound or version_range.all_earlier_versions_affected: "
                "true attests the open lower bound"
            )
    raw_refs = row.get(ROW_SOURCE_REFS_KEY)
    source_refs = (
        tuple(str(item) for item in raw_refs)
        if isinstance(raw_refs, list)
        and raw_refs
        and all(isinstance(item, str) and item.strip() for item in raw_refs)
        else ()
    )
    return NormalizedProductRow(
        identity=identity,
        version_range=canonical,
        descriptive=descriptive,
        fixed_version_text=str(fixed_text) if fixed_text is not None else None,
        affected_versions_text=(
            str(affected_text) if affected_text is not None else None
        ),
        source_refs=source_refs,
        notes=tuple(notes),
        errors=tuple(errors),
    )
