#!/usr/bin/env python3
"""Validate the cloud-edge-ot sector catalogue + evidence ledger against their JSON schemas.

Gate C (2026-11-26 remediation) additionally enforces the per-CVE product-mapping
rule on `knowledge/intelligence/cloud-edge-ot-sector.yaml`: a CVE must never
inherit the product scope of an advisory that contains several CVEs. Any
advisory record listing more than one `cve_ids` entry must carry an explicit
`affected_scope_per_cve` mapping covering exactly those CVEs; a single blended
`affected_scope` alone is an error, because it invites exactly the
SSA-377139/SSA-832641 attribution confusion this repository had to correct.

Gate C hardening (second round, 2026-11-27): the first-round check was
satisfied by the mere EXISTENCE of a per-CVE mapping dictionary, so a scope
copied verbatim from one CVE to its sibling (or a product family mixed into
the wrong CVE) passed silently. Multi-CVE advisories must now also declare:

- `cve_scope_products`: per-CVE, non-empty list of product families, whose
  keys cover exactly the advisory's CVEs;
- `cve_scope_basis`: the machine-verified row-tagging model of the advisory —
  `one_cve_per_row` (product families MUST be pairwise disjoint across CVEs;
  identical or overlapping sets are reported as copied/mixed scopes) or
  `shared_rows_all_cves` (every row is tagged with every CVE, so identical
  product sets are REQUIRED and legitimate — the SSA-377139 Device Kit case,
  where the kit is affected by BOTH CVEs) — plus a `verified_claim`
  reference to an evidence-ledger claim in a verified state.
"""
import hashlib
import json
import os
import stat
import sys
import unicodedata
from pathlib import Path, PurePosixPath
from typing import TypeGuard
from urllib.parse import urlsplit

import yaml

from scripts.extract_siemens_scope_rows import classify_family, parse_advisory_rows

try:
    import jsonschema
except ImportError:
    print("jsonschema not installed; cannot validate", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parents[1]
SEC = ROOT / "research/cti/cross-sector/cloud-edge-ot"
SCH = ROOT / "research/cti/schemas"
KNOWLEDGE_SECTOR = ROOT / "knowledge/intelligence/cloud-edge-ot-sector.yaml"
SCOPE_SOURCE_MANIFEST = ROOT / "quality/siemens-gate-c-source-manifest.json"
MAX_SCOPE_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SCOPE_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_SCOPE_LEDGER_BYTES = 16 * 1024 * 1024
PRODUCTCERT_HOST = "cert-portal.siemens.com"
EXPECTED_SCOPE_SOURCES: dict[str, tuple[str, str, str, int, int]] = {
    # (canonical URL, pinned snapshot path, SHA-256, byte count, affected rows).
    # These digests are an explicit review anchor: the manifest cannot replace
    # both its rows and snapshot bytes while self-asserting a new checksum.
    "SIEMENS-SSA-377139": (
        "https://cert-portal.siemens.com/productcert/html/ssa-377139.html",
        "research/cti/cross-sector/cloud-edge-ot/source_snapshots/ssa-377139.html",
        "645596feb8766f8aa947eec82993dcce13e3b241ce05126ec2be9a08f40be6a1",
        115255,
        48,
    ),
    "SIEMENS-SSA-832641": (
        "https://cert-portal.siemens.com/productcert/html/ssa-832641.html",
        "research/cti/cross-sector/cloud-edge-ot/source_snapshots/ssa-832641.html",
        "4fac4d07ddce73acac9e1c185073699a0101c8e654427c956905a771312ab065",
        174419,
        66,
    ),
}

# Declared row-tagging models (see module docstring).
SCOPE_MODELS = ("one_cve_per_row", "shared_rows_all_cves")
# Ledger states strong enough to back a per-CVE scope declaration.
SCOPE_CLAIM_STATES = (
    "SOURCE_VERIFIED", "TECHNICALLY_VERIFIED", "MEASURED", "CORROBORATED",
)


def _repo_relative_parts(path: Path) -> tuple[str, ...]:
    """Validate that a file path is a normalized regular file beneath ROOT."""
    try:
        relative = path.relative_to(ROOT)
    except ValueError as exc:
        raise ValueError("repository file path is outside ROOT") from exc
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError("repository file path is not normalized")
    return parts


def _open_repo_file_parent(parts: tuple[str, ...]) -> tuple[int, str]:
    """Open a file's parent chain from ROOT using directory descriptors."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("safe repository file reads require O_NOFOLLOW and O_DIRECTORY")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(ROOT, flags)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor, parts[-1]
    except BaseException:
        os.close(descriptor)
        raise


def _repo_file_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Capture descriptor identity and timestamps for swap detection."""
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _read_repo_regular_file(path: Path, *, max_bytes: int) -> bytes:
    """Read a bounded regular file beneath ROOT without following path links."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    parts = _repo_relative_parts(path)
    parent_fd, filename = _open_repo_file_parent(parts)
    file_fd = None
    try:
        parent_before = os.fstat(parent_fd)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        file_fd = os.open(filename, flags, dir_fd=parent_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("repository file must be a regular single-link file")
        if before.st_size > max_bytes:
            raise ValueError(f"repository file exceeds the {max_bytes}-byte limit")
        with os.fdopen(file_fd, "rb") as stream:
            file_fd = None
            payload = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        named = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
        if (
            _repo_file_identity(before) != _repo_file_identity(after)
            or _repo_file_identity(after) != _repo_file_identity(named)
        ):
            raise ValueError("repository file changed while it was read")
        if len(payload) > max_bytes:
            raise ValueError(f"repository file exceeds the {max_bytes}-byte limit")
        current_parent_fd, _ = _open_repo_file_parent(parts)
        try:
            parent_after = os.fstat(current_parent_fd)
            if (parent_before.st_dev, parent_before.st_ino) != (
                parent_after.st_dev, parent_after.st_ino
            ):
                raise ValueError("repository file parent directory changed while reading")
        finally:
            os.close(current_parent_fd)
        return payload
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(parent_fd)


def _reject_duplicate_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    """Reject duplicate JSON object keys instead of silently keeping the last."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_nonfinite_json_constant(value: str):
    """Reject JSON NaN and Infinity constants in source evidence files."""
    raise ValueError(f"non-finite JSON constant {value!r} is not permitted")


def _load_ledger_claims() -> dict[str, str]:
    """Return {claim_id: state} for every claim in the sector evidence ledger."""
    claims: dict[str, str] = {}
    payload = _read_repo_regular_file(
        SEC / "evidence_ledger.jsonl", max_bytes=MAX_SCOPE_LEDGER_BYTES
    )
    for line in payload.decode("utf-8").splitlines():
        if line.strip():
            claim = json.loads(
                line,
                object_pairs_hook=_reject_duplicate_json_pairs,
                parse_constant=_reject_nonfinite_json_constant,
            )
            claims[str(claim.get("claim_id"))] = str(claim.get("state"))
    return claims


def check_required_scope_source_advisories(sector_document: dict) -> list[str]:
    """Require each reviewed Siemens source-backed advisory exactly once."""
    advisories = sector_document.get("sector_advisories")
    if not isinstance(advisories, list):
        return ["[C] sector_advisories must remain a list containing the reviewed Siemens source rows"]
    errors: list[str] = []
    for expected_id in EXPECTED_SCOPE_SOURCES:
        count = sum(
            1 for advisory in advisories
            if isinstance(advisory, dict) and advisory.get("id") == expected_id
        )
        if count == 0:
            errors.append(
                f"[C] required source-backed Siemens advisory {expected_id} is missing"
            )
        elif count > 1:
            errors.append(
                f"[C] required source-backed Siemens advisory {expected_id} appears {count} times"
            )
    return errors


def check_cve_product_inheritance(
    sector_document: dict, ledger_claims: dict[str, str] | None = None
) -> list[str]:
    """Return errors for advisories whose CVEs could inherit, copy or mix a
    product scope across CVEs.

    ``ledger_claims`` maps claim_id -> state; when provided, every declared
    scope basis must reference a claim in a verified state. When omitted
    (unit tests without a ledger), the claim-existence check is skipped.
    """
    errors: list[str] = []
    for advisory in sector_document.get("sector_advisories", []):
        advisory_id = advisory.get("id", "?")
        cve_ids = advisory.get("cve_ids") or []
        if len(cve_ids) <= 1:
            continue
        per_cve = advisory.get("affected_scope_per_cve")
        if not isinstance(per_cve, dict):
            errors.append(
                f"[C] {advisory_id}: lists {len(cve_ids)} CVEs but has no "
                "affected_scope_per_cve mapping; a CVE must not inherit the "
                "product scope of a multi-CVE advisory")
            continue
        missing = [cve for cve in cve_ids if cve not in per_cve]
        if missing:
            errors.append(
                f"[C] {advisory_id}: affected_scope_per_cve is missing entries "
                f"for: {missing}")
        extra = [cve for cve in per_cve if cve not in cve_ids]
        if extra:
            errors.append(
                f"[C] {advisory_id}: affected_scope_per_cve lists CVEs that the "
                f"advisory does not reference: {extra}")

        errors.extend(_check_scope_basis(advisory, cve_ids, per_cve, ledger_claims))
    return errors


def _verify_scope_basis_claim(
    advisory_id: str, basis: dict, ledger_claims: dict[str, str] | None
) -> list[str]:
    """Validate the verified_claim reference of a declared scope basis."""
    errors: list[str] = []
    claim = basis.get("verified_claim")
    if not isinstance(claim, str) or not claim:
        errors.append(
            f"[C] {advisory_id}: cve_scope_basis.verified_claim must name the "
            "evidence-ledger claim that machine-verifies the row tagging")
    elif ledger_claims is not None:
        state = ledger_claims.get(claim)
        if state is None:
            errors.append(
                f"[C] {advisory_id}: cve_scope_basis references ledger claim "
                f"{claim} which does not exist")
        elif state not in SCOPE_CLAIM_STATES:
            errors.append(
                f"[C] {advisory_id}: cve_scope_basis references ledger claim "
                f"{claim} in state {state!r}; a scope declaration requires "
                f"a claim in one of {list(SCOPE_CLAIM_STATES)}")
    return errors


def _normalise_scope_text(text: object) -> str:
    """Normalise free-text scope for copy detection (adversarial A-5/B-3).

    NFC-composed, whitespace-collapsed and case-folded, so a verbatim copy
    disguised with different internal spacing, capitalisation or Unicode
    normalisation still compares equal.
    """
    collapsed = " ".join(str(text).split())
    return unicodedata.normalize("NFC", collapsed).casefold()


def _normalise_family(family: object) -> str:
    """Normalise a product-family label for disjointness/copy comparison."""
    return _normalise_scope_text(family)


def _check_one_cve_per_row_scopes(
    advisory_id: str, product_sets: dict, per_cve: dict, cve_ids: list
) -> list[str]:
    """Every row carries exactly one CVE: scopes must be pairwise disjoint."""
    errors: list[str] = []
    normalised: dict = {}
    original: dict = {}
    for cve, families in product_sets.items():
        normalised[cve] = {_normalise_family(family) for family in families}
        # Report the ORIGINAL label of each normalised family so the error
        # text shows exactly what the knowledge file contains.
        original[cve] = {
            _normalise_family(family): family for family in families
        }
    cves = sorted(normalised)
    for i, left in enumerate(cves):
        for right in cves[i + 1:]:
            shared = normalised[left] & normalised[right]
            shared_labels = sorted(str(original[left][norm]) for norm in shared)
            if shared and normalised[left] == normalised[right]:
                errors.append(
                    f"[C] {advisory_id}: product scope COPIED between "
                    f"{left} and {right}: identical product families {shared_labels} "
                    "under a one-cve-per-row advisory")
            elif shared:
                errors.append(
                    f"[C] {advisory_id}: product scope MIXED between "
                    f"{left} and {right}: families {shared_labels} claimed by "
                    "both CVEs under a one-cve-per-row advisory")
    # A verbatim text copy of one CVE's scope into its sibling is a copy
    # even when the family lists were edited differently; normalised text
    # comparison defeats whitespace/case/Unicode disguises (adversarial B-3).
    for i, left in enumerate(cve_ids):
        for right in cve_ids[i + 1:]:
            if _normalise_scope_text(per_cve.get(left)) == _normalise_scope_text(per_cve.get(right)):
                errors.append(
                    f"[C] {advisory_id}: affected_scope_per_cve text for {left} "
                    f"is identical to {right}'s under a one-cve-per-row "
                    "advisory; a scope was likely copied between CVEs")
    return errors


def _check_shared_rows_scopes(advisory_id: str, product_sets: dict) -> list[str]:
    """Blanket tagging: identical product sets per CVE are REQUIRED."""
    errors: list[str] = []
    sets = list(product_sets.values())
    if any(s != sets[0] for s in sets[1:]):
        errors.append(
            f"[C] {advisory_id}: cve_scope_basis declares shared_rows_all_cves "
            "but the product families differ between CVEs; selective tagging "
            "contradicts the declared blanket model")
    return errors


def _load_scope_manifest(
    advisory_id: str, manifest_path: Path
) -> tuple[dict | None, list[str]]:
    """Load and structurally validate the source-row manifest."""
    errors: list[str] = []
    try:
        payload = _read_repo_regular_file(
            manifest_path, max_bytes=MAX_SCOPE_MANIFEST_BYTES
        )
    except FileNotFoundError:
        errors.append(
            f"[C] {advisory_id}: cve_scope_basis.source_backed is true but the "
            f"source-row manifest is missing ({manifest_path}); generate it with "
            "scripts/extract_siemens_scope_rows.py")
        return None, errors
    except (OSError, ValueError) as exc:
        errors.append(f"[C] {advisory_id}: source-row manifest failed safe-read checks: {exc}")
        return None, errors
    try:
        manifest = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_pairs,
            parse_constant=_reject_nonfinite_json_constant,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        errors.append(f"[C] {advisory_id}: source-row manifest is unreadable: {exc}")
        return None, errors
    if not isinstance(manifest, dict):
        errors.append(f"[C] {advisory_id}: source-row manifest root must be an object")
        return None, errors
    if (
        isinstance(manifest.get("schema_version"), bool)
        or manifest.get("schema_version") != 1
    ):
        errors.append(
            f"[C] {advisory_id}: source-row manifest schema_version must be 1, "
            f"got {manifest.get('schema_version')!r}")
        return None, errors
    return manifest, errors


def _scope_snapshot_parts(snapshot: str) -> tuple[str, ...]:
    """Reject non-normalized paths and return a research-rooted component tuple."""
    path = PurePosixPath(snapshot)
    if not snapshot or not path.parts:
        raise ValueError("snapshot path must be a non-empty research/ child")
    if "\\" in snapshot or path.is_absolute():
        raise ValueError("snapshot path must be repository-relative POSIX syntax")
    if path.parts[0] != "research":
        raise ValueError("snapshot path must start beneath research/")
    if any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("snapshot path must not contain traversal components")
    return path.parts


def _open_scope_snapshot_parent(snapshot: str) -> tuple[int, str]:
    """Open a repository-relative snapshot parent chain without following links."""
    parts = _scope_snapshot_parts(snapshot)
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("safe snapshot verification requires O_NOFOLLOW and O_DIRECTORY")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(ROOT, flags)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor, parts[-1]
    except BaseException:
        os.close(descriptor)
        raise


def _read_scope_snapshot(snapshot: str) -> bytes:
    """Read a small regular snapshot anchored beneath ROOT with swap detection."""
    parent_fd, filename = _open_scope_snapshot_parent(snapshot)
    file_fd = None
    try:
        parent_before = os.fstat(parent_fd)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        file_fd = os.open(filename, flags, dir_fd=parent_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("snapshot is not a regular single-link file")
        if before.st_size > MAX_SCOPE_SNAPSHOT_BYTES:
            raise ValueError("snapshot exceeds the configured byte limit")
        with os.fdopen(file_fd, "rb") as stream:
            file_fd = None
            payload = stream.read(MAX_SCOPE_SNAPSHOT_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
        before_identity = (
            before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
            before.st_size, before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
            after.st_size, after.st_mtime_ns, after.st_ctime_ns,
        )
        named_identity = (
            named.st_dev, named.st_ino, named.st_mode, named.st_nlink,
            named.st_size, named.st_mtime_ns, named.st_ctime_ns,
        )
        if (
            not stat.S_ISREG(named.st_mode)
            or before_identity != after_identity
            or after_identity != named_identity
        ):
            raise ValueError("snapshot changed while it was read")
        if len(payload) > MAX_SCOPE_SNAPSHOT_BYTES:
            raise ValueError("snapshot exceeds the configured byte limit")
        current_parent_fd, _ = _open_scope_snapshot_parent(snapshot)
        try:
            parent_after = os.fstat(current_parent_fd)
            if (parent_before.st_dev, parent_before.st_ino) != (
                parent_after.st_dev, parent_after.st_ino
            ):
                raise ValueError("snapshot parent directory changed while reading")
        finally:
            os.close(current_parent_fd)
        return payload
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(parent_fd)


def _is_pinned_scope_source_url(url: object) -> bool:
    """Return whether a manifest URL identifies only the official HTTPS origin."""
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname == PRODUCTCERT_HOST
        and parsed.username is None
        and parsed.password is None
        and parsed.port in (None, 443)
    )


def _is_sha256_digest(value: object) -> bool:
    """Accept only a lowercase 64-character SHA-256 digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _is_positive_size(value: object) -> bool:
    """Accept a positive integer byte count, explicitly excluding bool."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_scope_source_fields(
    advisory_id: str, source_id: str, source: dict, expected: tuple[str, str, str, int, int]
) -> tuple[str | None, str | None, int | None, list[str]]:
    """Validate the source URL, SHA-256, byte count and exact snapshot path."""
    errors: list[str] = []
    url = source.get("url")
    if not _is_pinned_scope_source_url(url):
        errors.append(f"[C] {advisory_id}: source {source_id} has a non-pinned URL")
    if url != expected[0]:
        errors.append(
            f"[C] {advisory_id}: source {source_id} URL differs from the reviewed canonical URL"
        )

    digest = source.get("sha256")
    if not _is_sha256_digest(digest):
        errors.append(f"[C] {advisory_id}: source {source_id} has an invalid SHA-256")
        digest = None
    elif digest != expected[2]:
        errors.append(
            f"[C] {advisory_id}: source {source_id} sha256 differs from the reviewed pin"
        )
        digest = None

    expected_bytes = source.get("bytes")
    if not _is_positive_size(expected_bytes):
        errors.append(f"[C] {advisory_id}: source {source_id} has an invalid byte count")
        expected_bytes = None
    elif expected_bytes != expected[3]:
        errors.append(
            f"[C] {advisory_id}: source {source_id} byte count differs from the reviewed pin"
        )
        expected_bytes = None

    snapshot = source.get("snapshot")
    if not isinstance(snapshot, str):
        errors.append(f"[C] {advisory_id}: source {source_id} has no snapshot path")
        snapshot = None
    elif snapshot != expected[1]:
        errors.append(
            f"[C] {advisory_id}: source {source_id} snapshot path differs from the reviewed path"
        )
        snapshot = None
    return snapshot, digest, expected_bytes, errors


def _verify_scope_source_snapshot(
    advisory_id: str,
    snapshot: str,
    digest: str,
    expected_bytes: int,
) -> list[str]:
    """Read one canonical snapshot safely and compare its size and digest."""
    try:
        payload = _read_scope_snapshot(snapshot)
    except (OSError, ValueError) as exc:
        return [
            f"[C] {advisory_id}: snapshot {snapshot!r} failed safe-read checks: {exc}"
        ]
    errors: list[str] = []
    if len(payload) != expected_bytes:
        errors.append(
            f"[C] {advisory_id}: snapshot {snapshot} has {len(payload)} bytes, "
            f"manifest records {expected_bytes}"
        )
    if hashlib.sha256(payload).hexdigest() != digest:
        errors.append(
            f"[C] {advisory_id}: manifest snapshot {snapshot} does not match "
            "the recorded sha256; the advisory source changed since extraction"
        )
    return errors


def _verify_one_scope_source(advisory_id: str, source: dict) -> tuple[str | None, list[str]]:
    """Validate and verify one manifest source entry."""
    source_id = source.get("advisory_id")
    if not isinstance(source_id, str) or not source_id:
        return None, [
            f"[C] {advisory_id}: manifest source advisory_id is missing or invalid"
        ]
    expected = EXPECTED_SCOPE_SOURCES.get(source_id)
    if expected is None:
        return source_id, [
            f"[C] {advisory_id}: unexpected manifest source {source_id!r}"
        ]
    snapshot, digest, expected_bytes, errors = _validate_scope_source_fields(
        advisory_id, source_id, source, expected
    )
    if snapshot is not None and digest is not None and expected_bytes is not None:
        errors.extend(
            _verify_scope_source_snapshot(
                advisory_id, snapshot, digest, expected_bytes
            )
        )
    return source_id, errors


def _verify_manifest_snapshots(advisory_id: str, manifest: dict) -> list[str]:
    """Verify the exact source set and every bounded, hash-pinned snapshot."""
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        return [f"[C] {advisory_id}: manifest sources must be a non-empty list"]
    errors: list[str] = []
    seen_advisories: set[str] = set()
    for source in sources:
        if not isinstance(source, dict):
            errors.append(f"[C] {advisory_id}: manifest source entry must be an object")
            continue
        source_id, source_errors = _verify_one_scope_source(advisory_id, source)
        errors.extend(source_errors)
        if source_id is None:
            continue
        if source_id in seen_advisories:
            errors.append(
                f"[C] {advisory_id}: manifest source advisory_id {source_id!r} is duplicated"
            )
            continue
        seen_advisories.add(source_id)
    missing_sources = set(EXPECTED_SCOPE_SOURCES) - seen_advisories
    if missing_sources:
        errors.append(
            f"[C] {advisory_id}: required ProductCERT source entries missing: "
            f"{sorted(missing_sources)}"
        )
    return errors


def _valid_manifest_cve_tags(value: object) -> TypeGuard[list[str]]:
    """Require a non-empty list of unique CVE identifier strings."""
    if not isinstance(value, list) or not value:
        return False
    if any(not isinstance(cve, str) for cve in value):
        return False
    return len(set(value)) == len(value)


def _derive_one_manifest_row(
    advisory_id: str, row: dict, cve_ids: list[str]
) -> tuple[tuple[list, str] | None, list[str]]:
    """Validate and classify one source row against reviewed family rules."""
    errors: list[str] = []
    cves = row.get("cves")
    row_index = row.get("row_index")
    if not _valid_manifest_cve_tags(cves):
        return None, [
            f"[C] {advisory_id}: manifest row {row_index} has "
            "invalid or duplicate CVE tags"
        ]
    try:
        family = classify_family(str(row.get("product", "")))
    except ValueError as exc:
        return None, [
            f"[C] {advisory_id}: manifest row is unclassifiable: {exc}"
        ]
    if family != row.get("family"):
        errors.append(
            f"[C] {advisory_id}: manifest row {row_index} records "
            f"family {row.get('family')!r} but the reviewed rules derive "
            f"{family!r}; re-run the extractor"
        )
    unexpected = set(cves) - set(cve_ids)
    if unexpected:
        errors.append(
            f"[C] {advisory_id}: manifest row {row_index} tags "
            f"CVE(s) {sorted(unexpected)} the advisory does not declare"
        )
    return (list(cves), family), errors


def _manifest_source_row_diff(source_row: dict, declared_row: object) -> str | None:
    """Return the first field that differs from the parsed vendor source row."""
    if not isinstance(declared_row, dict):
        return "row entry is not an object"
    for field in ("row_index", "product", "remediation", "cves"):
        if declared_row.get(field) != source_row.get(field):
            return f"field {field!r} differs from the source HTML"
    return None


def _manifest_row_count_matches(entry: dict, expected_count: int) -> bool:
    """Require the manifest's row count to be the pinned source count."""
    count = entry.get("row_count")
    return (
        isinstance(count, int)
        and not isinstance(count, bool)
        and count == expected_count
    )


def _verify_manifest_rows_against_snapshot(
    advisory_id: str, entry: dict
) -> list[str]:
    """Re-parse the pinned Siemens HTML and compare every manifest row verbatim."""
    expected = EXPECTED_SCOPE_SOURCES.get(advisory_id)
    if expected is None:
        return [f"[C] {advisory_id}: no reviewed source-row pin exists"]
    try:
        payload = _read_scope_snapshot(expected[1])
    except (OSError, ValueError) as exc:
        return [f"[C] {advisory_id}: cannot re-read pinned HTML for row comparison: {exc}"]
    source_rows = parse_advisory_rows(payload.decode("utf-8", errors="replace"))
    declared_rows = entry.get("rows")
    if not isinstance(declared_rows, list):
        return [f"[C] {advisory_id}: manifest rows are not a list"]
    if not _manifest_row_count_matches(entry, expected[4]):
        return [
            f"[C] {advisory_id}: manifest row_count differs from the reviewed source pin "
            f"({expected[4]})"
        ]
    if len(source_rows) != expected[4] or len(declared_rows) != expected[4]:
        return [
            f"[C] {advisory_id}: source/manifest row count differs from the reviewed "
            f"pin ({expected[4]})"
        ]
    errors: list[str] = []
    for index, (source_row, declared_row) in enumerate(
        zip(source_rows, declared_rows, strict=True)
    ):
        difference = _manifest_source_row_diff(source_row, declared_row)
        if difference is not None:
            errors.append(
                f"[C] {advisory_id}: manifest row {index} does not match the pinned "
                f"source HTML: {difference}"
            )
    return errors


def _derive_manifest_rows(
    advisory_id: str, entry: dict, cve_ids: list
) -> tuple[list[tuple[list, str]], list[str]]:
    """Re-classify every manifest row through the reviewed family rules."""
    errors: list[str] = []
    derived_rows: list[tuple[list, str]] = []
    for row in entry.get("rows", []):
        if not isinstance(row, dict):
            errors.append(f"[C] {advisory_id}: manifest source row must be an object")
            continue
        derived, row_errors = _derive_one_manifest_row(advisory_id, row, cve_ids)
        errors.extend(row_errors)
        if derived is not None:
            derived_rows.append(derived)
    return derived_rows, errors


def _derive_scope_model(
    advisory_id: str, basis: dict, cve_ids: list, derived_rows: list[tuple[list, str]]
) -> tuple[str | None, list[str]]:
    """Recompute the row-tagging model from the SOURCE rows themselves."""
    errors: list[str] = []
    tag_sets = {tuple(sorted(cves)) for cves, _ in derived_rows}
    if not tag_sets:
        return None, errors
    if len(tag_sets) == 1 and set(tag_sets.pop()) == set(cve_ids):
        derived_model = "shared_rows_all_cves"
    elif all(len(cves) == 1 for cves, _ in derived_rows):
        derived_model = "one_cve_per_row"
    else:
        errors.append(
            f"[C] {advisory_id}: source rows follow neither declared row-tagging "
            "model; the advisory tagging changed since the basis was declared")
        return None, errors
    if derived_model != basis.get("model"):
        errors.append(
            f"[C] {advisory_id}: YAML declares model {basis.get('model')!r} but "
            f"the source rows derive {derived_model!r}")
    return derived_model, errors


def _compare_family_sets(
    advisory_id: str,
    cve_ids: list[str],
    product_sets: dict,
    per_cve_families: dict[str, set[str]],
) -> list[str]:
    """Fail when the YAML family sets and the row-derived sets diverge."""
    errors: list[str] = []
    for cve in cve_ids:
        declared = product_sets.get(cve, set())
        derived = per_cve_families.get(cve, set())
        missing = sorted(derived - set(declared))
        extra = sorted(set(declared) - derived)
        if missing:
            errors.append(
                f"[C] {advisory_id}: source rows place {cve} on product families "
                f"{missing} that the YAML scope declaration omits")
        if extra:
            errors.append(
                f"[C] {advisory_id}: YAML claims {cve} affects {extra}, but NO "
                "source row in the manifest carries that CVE for these "
                "families; the scope was likely copied from a sibling CVE")
    return errors


def _compare_manifest_basis(
    advisory_id: str,
    basis: dict,
    cve_ids: list[str],
    product_sets: dict,
    derived_rows: list[tuple[list, str]],
    derived_model: str | None,
) -> list[str]:
    """Compare the row-derived counts and family sets with the YAML basis."""
    errors: list[str] = []
    per_cve_rows: dict[str, int] = {cve: 0 for cve in cve_ids}
    per_cve_families: dict[str, set[str]] = {cve: set() for cve in cve_ids}
    for cves, family in derived_rows:
        for cve in cves:
            per_cve_rows[cve] = per_cve_rows.get(cve, 0) + 1
            per_cve_families.setdefault(cve, set()).add(family)

    if derived_model == "shared_rows_all_cves":
        declared_count = basis.get("shared_row_count")
        if declared_count != len(derived_rows):
            errors.append(
                f"[C] {advisory_id}: YAML declares shared_row_count="
                f"{declared_count!r} but the source manifest has "
                f"{len(derived_rows)} rows")
    elif derived_model == "one_cve_per_row":
        declared_counts = basis.get("rows_per_cve") or {}
        for cve in cve_ids:
            if declared_counts.get(cve) != per_cve_rows[cve]:
                errors.append(
                    f"[C] {advisory_id}: YAML declares rows_per_cve[{cve}]="
                    f"{declared_counts.get(cve)!r} but the source manifest has "
                    f"{per_cve_rows[cve]} rows tagged with only that CVE")
        if basis.get("rows_total") != len(derived_rows):
            errors.append(
                f"[C] {advisory_id}: YAML declares rows_total="
                f"{basis.get('rows_total')!r} but the source manifest has "
                f"{len(derived_rows)} rows")
    errors.extend(_compare_family_sets(
        advisory_id, cve_ids, product_sets, per_cve_families))
    return errors


def _check_source_backed_manifest(
    advisory_id: str,
    cve_ids: list,
    basis: dict,
    product_sets: dict,
    manifest_path: Path = SCOPE_SOURCE_MANIFEST,
) -> list[str]:
    """Re-derive the per-CVE mapping from the checked-in source-row manifest.

    Handoff blocker 4 (2026-11-26): until now the declared basis was only
    internally consistent. When ``cve_scope_basis.source_backed`` is true,
    the gate recomputes the mapping from the manifest rows produced by
    ``scripts/extract_siemens_scope_rows.py`` from the official advisory
    pages and fails on ANY divergence — a YAML edit without a matching row
    change (or vice versa), a tampered row, a broken snapshot hash or a
    family rule regression no longer passes. Each verification stage lives
    in its own helper (adversarial C-3: keep per-function branch cost low).
    """
    manifest, errors = _load_scope_manifest(advisory_id, Path(manifest_path))
    if manifest is None:
        return errors
    errors.extend(_verify_manifest_snapshots(advisory_id, manifest))

    advisories = manifest.get("advisories")
    if not isinstance(advisories, dict):
        errors.append(f"[C] {advisory_id}: manifest advisories must be an object")
        return errors
    entry = advisories.get(advisory_id)
    if not isinstance(entry, dict):
        errors.append(
            f"[C] {advisory_id}: source-row manifest has no entry for this "
            "advisory; re-run scripts/extract_siemens_scope_rows.py")
        return errors
    if not isinstance(entry.get("rows"), list) or not entry["rows"]:
        errors.append(f"[C] {advisory_id}: manifest entry carries no source rows")
        return errors
    rows = entry["rows"]
    row_count = entry.get("row_count")
    if isinstance(row_count, bool) or not isinstance(row_count, int) or row_count != len(rows):
        errors.append(
            f"[C] {advisory_id}: manifest row_count does not match the number of source rows"
        )
    if entry.get("cves") != list(cve_ids):
        errors.append(
            f"[C] {advisory_id}: manifest CVE list does not match the knowledge declaration"
        )
    errors.extend(_verify_manifest_rows_against_snapshot(advisory_id, entry))
    row_indexes = [row.get("row_index") for row in rows if isinstance(row, dict)]
    if len(row_indexes) != len(rows) or any(
        isinstance(index, bool) or not isinstance(index, int) or index < 0
        for index in row_indexes
    ) or len(set(row_indexes)) != len(row_indexes):
        errors.append(f"[C] {advisory_id}: manifest row indexes must be unique non-negative integers")

    derived_rows, derive_errors = _derive_manifest_rows(advisory_id, entry, cve_ids)
    errors.extend(derive_errors)
    if not derived_rows:
        return errors
    derived_model, model_errors = _derive_scope_model(
        advisory_id, basis, cve_ids, derived_rows)
    errors.extend(model_errors)
    errors.extend(_compare_manifest_basis(
        advisory_id, basis, cve_ids, product_sets, derived_rows, derived_model))
    return errors


def _check_scope_basis(
    advisory: dict,
    cve_ids: list,
    per_cve: dict,
    ledger_claims: dict[str, str] | None,
) -> list[str]:
    """Reject copied/mixed product scopes between the CVEs of one advisory."""
    errors: list[str] = []
    advisory_id = str(advisory.get("id", "?"))

    basis = advisory.get("cve_scope_basis")
    if not isinstance(basis, dict) or basis.get("model") not in SCOPE_MODELS:
        errors.append(
            f"[C] {advisory_id}: cve_scope_basis must declare a row-tagging model "
            f"in {list(SCOPE_MODELS)}; without it, copied or mixed scopes between "
            "CVEs cannot be distinguished from legitimate shared scope")
        return errors
    model = basis["model"]
    errors.extend(_verify_scope_basis_claim(advisory_id, basis, ledger_claims))

    products = advisory.get("cve_scope_products")
    if (
        not isinstance(products, dict)
        or set(products) != set(cve_ids)
        or not all(
            isinstance(items, list) and items
            and all(isinstance(family, str) and family.strip() for family in items)
            for items in products.values()
        )
    ):
        errors.append(
            f"[C] {advisory_id}: cve_scope_products must map every advisory CVE "
            "to a non-empty list of non-blank product-family strings; a per-CVE "
            "text scope alone cannot prove a product was not copied from a "
            "sibling CVE")
        return errors

    if advisory_id in EXPECTED_SCOPE_SOURCES and basis.get("source_backed") is not True:
        errors.append(
            f"[C] {advisory_id}: source_backed must be the boolean true for this "
            "reviewed Siemens advisory; disabling source-backed verification is forbidden"
        )
        return errors
    if "source_backed" in basis and not isinstance(basis["source_backed"], bool):
        errors.append(
            f"[C] {advisory_id}: cve_scope_basis.source_backed must be a YAML boolean"
        )
        return errors

    product_sets = {cve: set(products[cve]) for cve in cve_ids}
    if model == "one_cve_per_row":
        errors.extend(
            _check_one_cve_per_row_scopes(advisory_id, product_sets, per_cve, cve_ids))
    elif model == "shared_rows_all_cves":
        errors.extend(_check_shared_rows_scopes(advisory_id, product_sets))
    if basis.get("source_backed"):
        errors.extend(
            _check_source_backed_manifest(advisory_id, cve_ids, basis, product_sets))
    return errors


def run_validation() -> tuple[list[str], list[str], list[str]]:
    """Run every check; return (infos, warnings, errors)."""
    errors: list[str] = []
    warnings: list[str] = []
    infos: list[str] = []

    cat_schema = json.loads((SCH / "dataset-catalogue.schema.json").read_text())
    ev_schema = json.loads((SCH / "evidence-claim.schema.json").read_text())

    cat = yaml.safe_load((SEC / "catalogue.yaml").read_text())
    ledger_lines = [(i, json.loads(line)) for i, line in enumerate((SEC / "evidence_ledger.jsonl").read_text().splitlines()) if line.strip()]

    infos.append(f"catalogue: {len(cat.get('sources', []))} sources")
    infos.append(f"ledger: {len(ledger_lines)} claims")

    for e in cat.get("sources", []):
        try:
            jsonschema.validate(instance=e, schema=cat_schema)
            infos.append(f"[D] catalogue OK: {e.get('id')}")
        except jsonschema.ValidationError as exc:
            errors.append(f"[D] catalogue FAIL {e.get('id')}: {exc.message} (path {list(exc.path)})")

    for i, claim in ledger_lines:
        try:
            jsonschema.validate(instance=claim, schema=ev_schema)
            infos.append(f"[D] ledger OK: {claim.get('claim_id')}")
        except jsonschema.ValidationError as exc:
            errors.append(f"[D] ledger FAIL line {i+1} {claim.get('claim_id')}: {exc.message} (path {list(exc.path)})")

    ledger_ids = {c.get("claim_id") for _, c in ledger_lines}
    for e in cat.get("sources", []):
        for ref in e.get("evidence_refs", []):
            if ref not in ledger_ids:
                errors.append(f"[X] catalogue[{e.get('id')}].evidence_refs references {ref} not present in ledger")

    cat_refs = set()
    for e in cat.get("sources", []):
        cat_refs.update(e.get("evidence_refs", []))
    for _, c in ledger_lines:
        cid = c.get("claim_id")
        if cid not in cat_refs:
            warnings.append(f"[X] ledger claim {cid} not referenced by any catalogue entry")

    VERIFY = {"DISCOVERED","SOURCE_VERIFIED","TECHNICALLY_VERIFIED","MEASURED","CORROBORATED","ACCEPTED_FOR_INGESTION","REVIEW_REQUIRED","QUARANTINED","REJECTED"}
    SRC_KIND = {"primary","secondary_aggregator","national_mirror","national_db"}
    LICENSE = {"CONFIRMED","ATTRIBUTION_REQUIRED","PER_RECORD","REVIEW_REQUIRED","METADATA_ONLY","PROHIBITED"}
    for e in cat.get("sources", []):
        sid = e.get("id","?")
        if not str(e.get("canonical_url","")).startswith("https://"):
            errors.append(f"[A] {sid}: canonical_url missing/not HTTPS")
        if not e.get("publisher"):
            errors.append(f"[A] {sid}: publisher missing")
        prov = e.get("provenance") or {}
        if prov.get("source_kind") not in SRC_KIND:
            errors.append(f"[A] {sid}: provenance.source_kind invalid: {prov.get('source_kind')!r}")
        if e.get("verification_state") not in VERIFY:
            errors.append(f"[A] {sid}: verification_state invalid: {e.get('verification_state')!r}")
        lic = e.get("licensing") or {}
        if lic.get("state") not in LICENSE:
            errors.append(f"[G] {sid}: licensing.state invalid: {lic.get('state')!r}")

    VK = {"measured","publisher_reported","calculated","estimate","UNKNOWN"}
    for e in cat.get("sources", []):
        sid = e.get("id","?")
        vol = e.get("volume") or {}
        if vol.get("value_kind") not in VK:
            errors.append(f"[B] {sid}: volume.value_kind invalid: {vol.get('value_kind')!r}")
        if not vol.get("method"):
            errors.append(f"[B] {sid}: volume.method missing")

    EV_VK = {"measured","publisher_reported","calculated","estimate","UNKNOWN"}
    for _, c in ledger_lines:
        vk = c.get("value_kind")
        if vk is not None and vk not in EV_VK:
            errors.append(f"[B] ledger {c.get('claim_id')}: value_kind invalid: {vk!r}")

    for _, c in ledger_lines:
        if c.get("state") not in VERIFY:
            errors.append(f"[A] ledger {c.get('claim_id')}: state invalid: {c.get('state')!r}")

    sector_document = yaml.safe_load(KNOWLEDGE_SECTOR.read_text(encoding="utf-8"))
    errors.extend(check_required_scope_source_advisories(sector_document))
    errors.extend(
        check_cve_product_inheritance(sector_document, _load_ledger_claims())
    )
    advisory_count = len(sector_document.get("sector_advisories", []))
    infos.append(f"knowledge sector_advisories checked for per-CVE product mapping: {advisory_count}")

    return infos, warnings, errors


def main() -> int:
    infos, warnings, errors = run_validation()
    print("\n--- INFOS ---")
    for info in infos:
        print(info)
    print("\n--- WARNINGS ---")
    for warning in warnings:
        print(warning)
    print("\n--- ERRORS ---")
    for error in errors:
        print(error)

    print(f"\nsummary: {len(infos)} infos, {len(warnings)} warnings, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
