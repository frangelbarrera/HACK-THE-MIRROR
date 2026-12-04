#!/usr/bin/env python3
"""Deterministic source-row extractor for the Siemens Gate C scope basis.

The per-CVE product mapping declared in
``knowledge/intelligence/cloud-edge-ot-sector.yaml`` is a declared basis.
This tool derives that basis from the
official Siemens ProductCERT advisory pages themselves:

- it parses every affected-product row of both advisories (plain regex over
  the published HTML table, no heuristics),
- classifies each row into a product family through the reviewed, ordered
  ``FAMILY_RULES`` table below (every row must match EXACTLY one rule; an
  unmatched row is a hard error so a future advisory revision cannot slip a
  new product past the gate),
- records provenance for every source: URL, SHA-256, byte size, retrieval
  date and the checked-in snapshot path, so the hash is verifiable offline,

and writes ``quality/siemens-gate-c-source-manifest.json``. The manifest is
the checked-in source-of-truth for ``scripts/validate_cloud_edge_ot.py``
Gate C, which re-derives the per-CVE mapping from these rows and compares it
against the knowledge declarations. Editing the YAML without changing the
rows (or vice versa) fails the gate.

Usage::

    python -m scripts.extract_siemens_scope_rows            # fetch + extract
    python -m scripts.extract_siemens_scope_rows --offline  # reuse snapshots

No exploit code, payloads or credentials: the advisories are defensive,
publicly published vendor documents.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SEC = ROOT / "research/cti/cross-sector/cloud-edge-ot"
SNAPSHOTS = SEC / "source_snapshots"
MANIFEST = ROOT / "quality/siemens-gate-c-source-manifest.json"
MAX_ADVISORY_BYTES = 2 * 1024 * 1024
PRODUCTCERT_HOST = "cert-portal.siemens.com"

ADVISORIES: tuple[dict[str, Any], ...] = (
    {
        "advisory_id": "SIEMENS-SSA-377139",
        "url": "https://cert-portal.siemens.com/productcert/html/ssa-377139.html",
        "snapshot": SNAPSHOTS / "ssa-377139.html",
        "cves": ("CVE-2026-44414", "CVE-2026-44415"),
    },
    {
        "advisory_id": "SIEMENS-SSA-832641",
        "url": "https://cert-portal.siemens.com/productcert/html/ssa-832641.html",
        "snapshot": SNAPSHOTS / "ssa-832641.html",
        "cves": ("CVE-2026-44414", "CVE-2026-44415"),
    },
)

# Reviewed classification table: all rules are evaluated and exactly one
# must match. Patterns are anchored at the start of the product cell so a
# rename in the advisory becomes a hard error, not a silent misclassification.
FAMILY_RULES: tuple[tuple[str, str], ...] = (
    # SSA-377139 — Industrial Edge Device Kit (both architectures, one family)
    (r"^Industrial Edge Device Kit - arm64\b", "Industrial Edge Device Kit"),
    (r"^Industrial Edge Device Kit - x86-64\b", "Industrial Edge Device Kit"),
    # SSA-832641 — Industrial Edge platform/device stack (CVE-2026-44414)
    (r"^Industrial Edge Cloud Device \(IECD\)", "IECD"),
    (r"^Industrial Edge Own Device \(IEOD\)", "IEOD"),
    (r"^Industrial Edge Virtual Device \(IEVD\)", "IEVD"),
    (r"^SCALANCE LPE9413\b", "SCALANCE LPE9413"),
    (r"^SCALANCE LPE9433\b", "SCALANCE LPE9433"),
    (r"^SIMATIC IoT2050 Advanced IED\b", "SIMATIC IoT2050 Advanced"),
    (r"^SIMATIC IoT2050 SM IED\b", "SIMATIC IED SM"),
    (r"^SIMATIC IPC127E\b", "SIMATIC IPC127E"),
    (r"^SIMATIC IPC227E\b", "SIMATIC IPC227E"),
    (r"^SIMATIC IPC227G\b", "SIMATIC IPC227G"),
    (r"^SIMATIC IPC427E\b", "SIMATIC IPC427E"),
    (r"^SIMATIC IPC847E\b", "SIMATIC IPC847E"),
    (r"^SIMATIC IPC BX-21A\b", "SIMATIC IPC BX-21A"),
    (r"^SIMATIC IPC BX-39A\b", "SIMATIC IPC BX-39A"),
    (r"^SIMATIC IPC BX-59A\b", "SIMATIC IPC BX-59A"),
    # SSA-832641 — SIMATIC HMI Unified Comfort panels (CVE-2026-44415)
    # Some rows spell the model with a trailing comma ("MTP700, Unified");
    # the optional comma is part of the reviewed rule, not a loose match.
    (r"^SIMATIC HMI MTP\d+,? Comfort Pro\b", "SIMATIC HMI Unified Comfort Pro"),
    (r"^SIMATIC HMI MTP\d+,? Unified Comfort\b", "SIMATIC HMI Unified Comfort Panels"),
    # SSA-832641 — SIPLUS variants of the same panel family
    (r"^SIPLUS HMI MTP\d+,? Unified Comfort\b", "SIPLUS HMI Unified Comfort Panels"),
)

_ROW_SPLIT = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S)
_CELL = re.compile(r"<t[dh][^>]*>(.*?)</t[dh]>", re.S)
_CVE_TOKEN = re.compile(r"CVE-\d{4}-\d{4,7}")
_TAG = re.compile(r"<[^>]+>")
_ENTITY = re.compile(r"&(?:[a-z]+|#\d+);")


def _decode_cell(cell: str) -> str:
    text = _TAG.sub(" ", cell)
    text = text.replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">")
    text = text.replace("&amp;", "&").replace("&quot;", '"')
    return " ".join(_ENTITY.sub(" ", text).split())


def parse_advisory_rows(html: str) -> list[dict]:
    """Return the affected-product rows verbatim (product cell + remediation)."""
    rows: list[dict] = []
    for index, row_html in enumerate(_ROW_SPLIT.findall(html)):
        cells = _CELL.findall(row_html)
        if len(cells) < 2:
            continue
        product = _decode_cell(cells[0])
        if "affected by" not in product:
            continue  # metadata/CVSS/CWE rows are not product rows
        rows.append({
            "row_index": index,
            "product": product,
            "remediation": _decode_cell(cells[1]),
            "cves": sorted(set(_CVE_TOKEN.findall(product))),
        })
    return rows


def classify_family(product_label: str) -> str:
    """Map one raw row label to exactly one reviewed product family."""
    matches = [
        family for pattern, family in FAMILY_RULES
        if re.search(pattern, product_label)
    ]
    if not matches:
        raise ValueError(
            f"no FAMILY_RULES entry matches the advisory row: {product_label!r}; "
            "extend scripts/extract_siemens_scope_rows.py FAMILY_RULES and re-run"
        )
    if len(matches) != 1:
        raise ValueError(
            f"multiple FAMILY_RULES entries match the advisory row "
            f"{product_label!r}: {matches!r}; make the rules unambiguous"
        )
    return matches[0]


def _is_pinned_advisory_url(url: str) -> bool:
    """Accept only HTTPS URLs on the exact ProductCERT origin."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname == PRODUCTCERT_HOST
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
    )


class _PinnedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that leave the pinned HTTPS ProductCERT origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_pinned_advisory_url(target):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                "redirect target rejected: outside the pinned ProductCERT origin",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, target)


def _read_bounded_response(response, *, max_bytes: int = MAX_ADVISORY_BYTES) -> bytes:
    """Read a complete response, stopping after max_bytes plus one sentinel byte."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        chunk = response.read(min(64 * 1024, max_bytes + 1 - total))
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            raise ValueError("ProductCERT response body must be bytes")
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise ValueError(
            f"ProductCERT advisory exceeds the {max_bytes}-byte download limit"
        )
    return b"".join(chunks)


def _snapshot_parts(snapshot: Path) -> tuple[str, ...]:
    """Return a safe repository-relative snapshot path."""
    try:
        relative = snapshot.relative_to(ROOT)
    except ValueError as exc:
        raise ValueError("snapshot path is outside the repository") from exc
    parts = relative.parts
    if not parts or parts[0] != "research":
        raise ValueError("snapshot path must remain inside the research tree")
    if "\\" in relative.as_posix():
        raise ValueError("snapshot path must use POSIX path components")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("snapshot path must not contain traversal components")
    return parts


def _open_snapshot_parent(parts: tuple[str, ...]) -> tuple[int, str]:
    """Open a snapshot parent chain using directory descriptors and O_NOFOLLOW."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("safe snapshot access requires O_NOFOLLOW and O_DIRECTORY")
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


def _read_snapshot(snapshot: Path) -> bytes:
    """Read a bounded, regular, non-symlink snapshot beneath ROOT."""
    parts = _snapshot_parts(snapshot)
    parent_fd, filename = _open_snapshot_parent(parts)
    file_fd = None
    try:
        parent_before = os.fstat(parent_fd)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        file_fd = os.open(filename, flags, dir_fd=parent_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("snapshot must be a regular file without hard links")
        if before.st_size > MAX_ADVISORY_BYTES:
            raise ValueError("checked-in ProductCERT snapshot exceeds the size limit")
        with os.fdopen(file_fd, "rb") as stream:
            file_fd = None
            payload = stream.read(MAX_ADVISORY_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
        before_identity = _snapshot_stat_identity(before)
        after_identity = _snapshot_stat_identity(after)
        named_identity = _snapshot_stat_identity(named)
        if not stat.S_ISREG(named.st_mode) or not (
            before_identity == after_identity == named_identity
        ):
            raise ValueError("snapshot changed while being read")
        if len(payload) > MAX_ADVISORY_BYTES:
            raise ValueError("checked-in ProductCERT snapshot exceeds the size limit")
        current_parent_fd, _ = _open_snapshot_parent(parts)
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


def _create_snapshot_stage(parent_fd: int, filename: str) -> tuple[int, str]:
    """Create a unique, owner-only staging file relative to a pinned directory."""
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
    )
    for _attempt in range(8):
        candidate = f".{filename}.{secrets.token_hex(12)}.tmp"
        try:
            descriptor = os.open(candidate, flags, 0o600, dir_fd=parent_fd)
            return descriptor, candidate
        except FileExistsError:
            continue
    raise OSError("could not allocate an exclusive snapshot staging file")


def _snapshot_stat_identity(info) -> tuple[int, int, int, int, int, int, int]:
    """Capture the inode and metadata fields used for concurrent-write detection."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _snapshot_published_identity(info) -> tuple[int, int, int, int, int, int]:
    """Capture metadata that remains stable across an atomic directory rename."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
    )


def _verify_snapshot_stage(
    parent_fd: int, temporary_name: str, before, after
) -> tuple[int, int, int, int, int, int, int]:
    """Require the staged inode to remain regular, single-link and unchanged."""
    named = os.stat(
        temporary_name, dir_fd=parent_fd, follow_symlinks=False
    )
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("snapshot staging file must be regular and single-link")
    if not stat.S_ISREG(after.st_mode) or after.st_nlink != 1:
        raise ValueError("snapshot staging inode changed while writing")
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise ValueError("snapshot staging inode changed while writing")
    after_identity = _snapshot_stat_identity(after)
    if (
        not stat.S_ISREG(named.st_mode)
        or _snapshot_stat_identity(named) != after_identity
    ):
        raise ValueError("snapshot staging file changed after writing")
    return after_identity


def _verify_snapshot_destination(parent_fd: int, filename: str) -> None:
    """Reject symlink, special-file and hard-link destinations without opening them."""
    try:
        destination = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(destination.st_mode):
        raise OSError(errno.ELOOP, "snapshot destination is a symbolic link", filename)
    if not stat.S_ISREG(destination.st_mode) or destination.st_nlink != 1:
        raise ValueError(
            "snapshot destination must be a regular file without hard links"
        )


def _verify_snapshot_parent(parts: tuple[str, ...], original) -> None:
    """Detect a renamed or substituted parent chain."""
    current_fd, _ = _open_snapshot_parent(parts)
    try:
        current = os.fstat(current_fd)
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("snapshot parent directory changed while writing")
    finally:
        os.close(current_fd)


def _verify_published_snapshot(
    parent_fd: int, filename: str, staged_identity: tuple[int, int, int, int, int, int, int]
) -> None:
    """Verify the atomically published snapshot matches the staged inode state."""
    published = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
    expected_after_rename = staged_identity[:-1]
    if (
        not stat.S_ISREG(published.st_mode)
        or _snapshot_published_identity(published) != expected_after_rename
    ):
        raise ValueError("published snapshot identity changed")


def _write_snapshot(snapshot: Path, payload: bytes) -> None:
    """Atomically publish a bounded snapshot beneath a no-follow directory fd."""
    if len(payload) > MAX_ADVISORY_BYTES:
        raise ValueError("refusing to store an oversized ProductCERT snapshot")
    parts = _snapshot_parts(snapshot)
    parent_fd, filename = _open_snapshot_parent(parts)
    file_fd = None
    temporary_name = None
    try:
        parent_before = os.fstat(parent_fd)
        file_fd, temporary_name = _create_snapshot_stage(parent_fd, filename)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("snapshot staging file must be regular and single-link")
        with os.fdopen(file_fd, "wb") as stream:
            file_fd = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            after = os.fstat(stream.fileno())
        staged_identity = _verify_snapshot_stage(
            parent_fd, temporary_name, before, after
        )
        _verify_snapshot_destination(parent_fd, filename)
        _verify_snapshot_parent(parts, parent_before)
        os.replace(
            temporary_name, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd
        )
        temporary_name = None
        os.fsync(parent_fd)
        _verify_published_snapshot(parent_fd, filename, staged_identity)
        _verify_snapshot_parent(parts, parent_before)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)


def _sha256_of(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _obtain_html(advisory: dict, offline: bool) -> bytes:
    snapshot: Path = advisory["snapshot"]
    if offline:
        return _read_snapshot(snapshot)
    url = advisory["url"]
    if not _is_pinned_advisory_url(url):
        raise SystemExit(
            f"refusing to fetch a non-pinned source: {url!r}; only HTTPS "
            f"on {PRODUCTCERT_HOST} is permitted")
    request = urllib.request.Request(  # noqa: S310  # ProductCERT origin is pinned; redirects are revalidated.
        url, headers={"User-Agent": "repo-hardening-extractor/1.0"})
    opener = urllib.request.build_opener(_PinnedRedirectHandler())
    try:
        with opener.open(request, timeout=30) as response:
            if not _is_pinned_advisory_url(response.geturl()):
                raise ValueError("final ProductCERT response URL is outside the pinned origin")
            payload = _read_bounded_response(response)
    except (OSError, urllib.error.URLError, ValueError) as exc:
        raise SystemExit(f"failed to obtain bounded ProductCERT advisory: {exc}") from exc
    if not payload:
        raise SystemExit(f"ProductCERT returned an empty advisory for {advisory['advisory_id']}")
    _write_snapshot(snapshot, payload)
    return payload


def build_manifest(offline: bool = False) -> dict:
    sources: list[dict] = []
    advisories: dict[str, dict] = {}
    for advisory in ADVISORIES:
        payload = _obtain_html(advisory, offline)
        html = payload.decode("utf-8", errors="replace")
        rows = parse_advisory_rows(html)
        if not rows:
            raise SystemExit(f"{advisory['advisory_id']}: zero product rows parsed")
        classified = []
        for row in rows:
            family = classify_family(row["product"])
            unknown = set(row["cves"]) - set(advisory["cves"])
            if unknown:
                raise SystemExit(
                    f"{advisory['advisory_id']}: row tags unexpected CVE(s) "
                    f"{sorted(unknown)}: {row['product']!r}")
            classified.append({**row, "family": family})
        advisories[advisory["advisory_id"]] = {
            "row_count": len(classified),
            "cves": list(advisory["cves"]),
            "rows": classified,
        }
        sources.append({
            "advisory_id": advisory["advisory_id"],
            "url": advisory["url"],
            "sha256": _sha256_of(payload),
            "bytes": len(payload),
            "snapshot": str(advisory["snapshot"].relative_to(ROOT)),
            "retrieved_at": datetime.now(timezone.utc).date().isoformat(),
        })
    return {
        "schema_version": 1,
        "extractor": "scripts/extract_siemens_scope_rows.py",
        "generated_at": datetime.now(timezone.utc).date().isoformat(),
        "sources": sources,
        "advisories": advisories,
    }


def main() -> int:
    offline = "--offline" in sys.argv
    manifest = build_manifest(offline)
    for source in manifest["sources"]:
        print(
            f"{source['advisory_id']}: {manifest['advisories'][source['advisory_id']]['row_count']} "
            f"rows, sha256={source['sha256'][:16]}… ({source['bytes']} bytes)")
    MANIFEST.write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"manifest written: {MANIFEST.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
