"""Identity resolution and safe deduplication (ADR section 7).

The rules implemented here are deliberately conservative:

- A shared identifier is at most a *candidate* match, never proof of
  sameness. Nothing in this module merges, rewrites or drops assets.
- Strong instance identifiers (serial numbers, exact cloud resource ids)
  produce ``merge_candidate`` findings that require operator confirmation.
- Weak or contextual overlaps (MAC, hostname, IP) produce informational
  findings only: MACs can be spoofed or cloned with VMs, hostnames repeat
  across networks, and IP addresses get reassigned.
- Class-level identifiers (CPE, purl, SWID tag ids, catalog numbers) name
  classes of products, not operator instances, so they never even propose a
  merge; they are reported as ``same_product_class`` context at most.

Resolution statuses distinguish exact / candidate / partial / ambiguous /
conflicting / unknown identity, mirroring the issue's taxonomy and the
repository's identity policy (vendor + product discriminator + version
before anything may be called exact).
"""
from __future__ import annotations

from typing import Any

from engine.assets.core import (
    CanonicalAsset,
    UniversalAssetCollection,
    usable_text,
)

#: Identity resolution states for a single asset.
IDENTITY_RESOLUTION_STATUSES = (
    "exact", "candidate", "partial", "ambiguous", "conflicting", "unknown",
)

#: Instance-level identifiers that can (cautiously) suggest two records are
#: the same physical or logical instance.
_STRONG_IDENTIFIER_TYPES = frozenset({"serial", "cloud_resource_id"})
#: Exactness values that still assert instance-level sameness of value.
#: ``unknown`` (not stated) counts: a bare serial declaration is still an
#: instance identifier. ``family``, ``pattern`` and ``descriptive``
#: explicitly decline instance exactness and stay informational.
_INSTANCE_EXACT_EXACTNESS = frozenset({"exact", "unknown"})
#: Identifiers that name classes of products, never instances.
_CLASS_IDENTIFIER_TYPES = frozenset({"cpe23", "purl", "swid", "catalog_number", "sku"})

#: Namespace policy for strong identifiers (conservative by design).
#: A serial number is only unique within its issuer/vendor scope and a
#: cloud resource id only within its provider/tenant scope, so a strong
#: identifier may propose a merge candidate ONLY when its namespace is
#: explicitly declared: ``serial@vendorA`` never collides with
#: ``serial@vendorB``, and a bare serial stays informational (the issuer
#: scope is unknown, so sameness cannot be asserted). Namespace
#: completeness is deliberately separate from ``exactness``: an
#: exactness="unknown" (unstated) identifier WITH a namespace still
#: asserts instance-level value identity and may propose a candidate;
#: exactness only describes how precisely the value identifies the
#: instance, not which scope it belongs to.
_STRONG_NAMESPACE_REQUIRED = frozenset({"serial", "cloud_resource_id"})


def classify_identity(asset: CanonicalAsset) -> tuple[str, str]:
    """Classify one asset's identity resolution state.

    Mirrors the curated identity policy in ``knowledge/intelligence/
    products.yaml`` (required for vulnerability match: vendor, product
    family, exact model or catalog number, firmware or software version).
    """
    for field_name in ("vendor", "product", "model", "catalog_number",
                       "software_version", "firmware", "hostname",
                       "hardware_revision"):
        if asset.identity[field_name].status == "conflicting":
            return "conflicting", f"identity field {field_name!r} has conflicting values"

    # Ambiguous: two different instance-exact strong identifiers of the same
    # type (e.g. two different serials) — the record itself disagrees with
    # itself. Non-exact strong identifiers (descriptive, family, pattern)
    # are too weak to establish self-contradiction and are ignored here.
    strong_values: dict[str, list[str]] = {}
    for identifier in asset.identifiers:
        if (
            identifier.type in _STRONG_IDENTIFIER_TYPES
            and identifier.exactness in _INSTANCE_EXACT_EXACTNESS
        ):
            strong_values.setdefault(identifier.type, []).append(identifier.value)
    for identifier_type, values in sorted(strong_values.items()):
        if len(set(values)) > 1:
            return (
                "ambiguous",
                f"multiple different {identifier_type} identifiers declared",
            )

    vendor = usable_text(asset.identity["vendor"].value)
    product = usable_text(asset.identity["product"].value)
    model = usable_text(asset.identity["model"].value)
    catalog = usable_text(asset.identity["catalog_number"].value)
    version = usable_text(asset.identity["software_version"].value) or usable_text(
        asset.identity["firmware"].value
    )
    discriminator = model or catalog or product
    if vendor and discriminator and version:
        return "exact", "vendor plus product discriminator plus version declared"
    if vendor and discriminator:
        return "candidate", "vendor and product discriminator declared, version unknown"
    if vendor or discriminator:
        return "partial", "only vendor or only a product discriminator declared"
    return "unknown", "no usable identity fields declared"


def _identity_resolution_entry(asset: CanonicalAsset) -> dict[str, Any]:
    status, reason = classify_identity(asset)
    return {"asset_id": asset.asset_id, "uid": asset.uid, "status": status, "reason": reason}


def _dedup_finding(
    findings: list[dict[str, Any]],
    finding_type: str,
    action: str,
    identifier_type: str,
    value: str,
    asset_uids: list[str],
    severity: str,
) -> None:
    findings.append({
        "finding": finding_type,
        "action": action,
        "severity": severity,
        "identifier": {"type": identifier_type, "value": value},
        "asset_uids": sorted(asset_uids),
    })


def _dedup_indexes(collection: UniversalAssetCollection) -> tuple[
    dict[tuple[str, str, str], list[str]],
    dict[tuple[str, str, str], list[str]],
    dict[tuple[str, str], list[str]],
    dict[tuple[str, str], list[str]],
    dict[str, list[str]],
    dict[str, list[str]],
]:
    """Index shared identifier/hostname/ip values across a collection.

    Strong instance identifiers are keyed with their namespace (a vendorA
    serial "123" is not a vendorB serial "123") and only instance-exact ones
    may propose a merge candidate.
    """
    strong: dict[tuple[str, str, str], list[str]] = {}
    non_exact_strong: dict[tuple[str, str, str], list[str]] = {}
    weak: dict[tuple[str, str], list[str]] = {}
    klass: dict[tuple[str, str], list[str]] = {}
    hostnames: dict[str, list[str]] = {}
    ips: dict[str, list[str]] = {}
    for asset in collection.assets:
        for identifier in asset.identifiers:
            if identifier.type in _STRONG_IDENTIFIER_TYPES:
                _index_strong_identifier(identifier, asset.uid, strong, non_exact_strong)
                continue
            _index_shared_identifier(identifier, asset.uid, weak, klass)
        hostname = usable_text(asset.identity["hostname"].value)
        if hostname:
            hostnames.setdefault(hostname.casefold(), []).append(asset.uid)
        for interface in asset.interfaces:
            if interface.ip:
                ips.setdefault(interface.ip, []).append(asset.uid)
    return strong, non_exact_strong, weak, klass, hostnames, ips


def _index_strong_identifier(
    identifier: Any,
    asset_uid: str,
    strong: dict[tuple[str, str, str], list[str]],
    non_exact_strong: dict[tuple[str, str, str], list[str]],
) -> None:
    key: tuple[str, str, str] = (
        identifier.type, identifier.namespace or "", identifier.value
    )
    # Placeholder namespaces ("unknown", "n/a", blank) carry no issuer
    # scope: the placeholder rule that governs field values applies here
    # too, so they cannot unlock merge candidates either (reviewer
    # finding — a namespace must be a usable identifier scope).
    namespace_usable = usable_text(identifier.namespace) is not None
    if (
        identifier.exactness in _INSTANCE_EXACT_EXACTNESS
        and namespace_usable
    ):
        strong.setdefault(key, []).append(asset_uid)
    else:
        non_exact_strong.setdefault(key, []).append(asset_uid)


def _index_shared_identifier(
    identifier: Any,
    asset_uid: str,
    weak: dict[tuple[str, str], list[str]],
    klass: dict[tuple[str, str], list[str]],
) -> None:
    key: tuple[str, str] = (identifier.type, identifier.value)
    if identifier.type in _CLASS_IDENTIFIER_TYPES:
        if identifier.exactness == "exact":
            klass.setdefault(key, []).append(asset_uid)
    elif identifier.type == "mac":
        weak.setdefault(key, []).append(asset_uid)


def _emit_dedup_findings(
    findings: list[dict[str, Any]],
    index: dict[Any, list[str]],
    finding_type: str,
    action: str,
    severity: str,
) -> None:
    """Emit one finding per shared value with more than one asset attached.

    Keys are heterogeneous by design: strong identifiers carry a namespace
    (3-tuple ``(type, namespace, value)``) while MAC/class identifiers,
    hostnames and ips carry a plain 2-tuple or string key. The serialized
    ``identifier.type``/``identifier.value`` fields are always strings.
    """
    for key, uids in index.items():
        if len(uids) <= 1:
            continue
        if isinstance(key, tuple) and len(key) == 3:
            identifier_type, namespace, value = key
            clean_namespace = namespace.strip()
            suffix = f"@{clean_namespace}" if clean_namespace else ""
            _dedup_finding(findings, finding_type, action,
                           f"{identifier_type}{suffix}", value, uids, severity)
        elif isinstance(key, tuple) and len(key) == 2:
            identifier_type, value = key
            _dedup_finding(findings, finding_type, action,
                           identifier_type, value, uids, severity)
        else:
            _dedup_finding(findings, finding_type, action, key, key, uids, severity)


def dedup_findings(collection: UniversalAssetCollection) -> list[dict[str, Any]]:
    """Compute deterministic, non-destructive deduplication findings.

    Every finding describes an overlap between records. No finding ever
    merges, renames or rewrites anything; ``action`` states what an operator
    (or a future, explicitly approved resolver) would have to confirm.
    """
    findings: list[dict[str, Any]] = []
    strong, non_exact_strong, weak, klass, hostnames, ips = _dedup_indexes(collection)
    _emit_dedup_findings(findings, strong, "merge_candidate_strong_identifier",
                         "never_merged_requires_operator_confirmation", "high")
    _emit_dedup_findings(findings, non_exact_strong, "shared_strong_identifier_not_exact",
                         "non_exact_identifiers_never_propose_merges", "info")
    _emit_dedup_findings(findings, weak, "merge_candidate_weak_identifier",
                         "informational_mac_addresses_can_be_spoofed_or_cloned", "low")
    _emit_dedup_findings(findings, klass, "same_product_class_not_same_instance",
                         "class_level_identifiers_never_propose_merges", "info")
    _emit_dedup_findings(findings, hostnames, "shared_hostname_not_identity",
                         "hostnames_repeat_across_networks_and_are_never_identity", "info")
    _emit_dedup_findings(findings, ips, "shared_ip_not_identity",
                         "ip_addresses_are_reassigned_and_nat_reused_never_identity", "info")
    findings.sort(key=lambda finding: (
        finding["finding"], finding["identifier"]["type"],
        finding["identifier"]["value"], tuple(finding["asset_uids"]),
    ))
    return findings


def resolution_report(collection: UniversalAssetCollection) -> dict[str, Any]:
    """Full identity resolution report for a collection."""
    return {
        "asset_count": len(collection.assets),
        "source_label": collection.source_label,
        "resolutions": [
            _identity_resolution_entry(asset) for asset in collection.assets
        ],
        "dedup_findings": dedup_findings(collection),
        "merged": [],
        "merge_policy": "no automatic merges; candidates require operator confirmation",
    }


__all__ = [
    "IDENTITY_RESOLUTION_STATUSES",
    "classify_identity",
    "dedup_findings",
    "resolution_report",
]
