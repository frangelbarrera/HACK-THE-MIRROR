"""Intelligence-corpus read-only query adapter.

A thin, deterministic, offline, paginated, provenance-preserving reader over the
normalized Centaurus JSONL packs (``intelligence-corpus/normalized/<pack>/*.jsonl``). It is
the LLM-ready query surface for the consolidated andromeda / andromeda-evolution
intelligence: it returns concise, sanitized, schema-validated slices (not whole
dumps), gates on ``review_state`` + ``runtime_activation: false``, and tags every
response ``evidence_class: "intelligence_corpus_pack_not_observed_environment"``
so an LLM consumer cannot mistake a pack record for a live observation.

Safety properties:
- Read-only: no KnowledgeBase mutation, no SafetyGate, no script execution, no
  applicability inference, no outbound calls.
- Reuses ``engine.llm_output.sanitize_display_text`` for prose bounding.
- Mirrors the duplicate-key / NaN JSON rejection discipline used by the MCP server.
- The adapter is a library module; the normalizer scripts stay archival and are
  never imported here.
"""
from __future__ import annotations

import errno
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from engine.execution.securefs import file_identity

# The packs this adapter can query. name -> (jsonl_filename, id_field, schema_filename).
_CENTAURUS_CATALOGS: dict[str, tuple[str, str, str]] = {
    "sources":       ("sources.jsonl",       "source_id",       "source.schema.json"),
    "datasets":      ("datasets.jsonl",      "dataset_id",      "dataset.schema.json"),
    "snapshots":     ("snapshots.jsonl",     "snapshot_id",     "snapshot.schema.json"),
    "claims":        ("claims.jsonl",        "claim_id",        "claim.schema.json"),
    "relationships": ("relationships.jsonl", "relationship_id", "relationship.schema.json"),
}

# Records with these review states are returned by default; everything else
# (review_required / DISCOVERED / UNKNOWN) requires an explicit opt-in. Mirrors
# the normalization promotion policy: no record becomes query-accepted automatically.
_ACCEPTED_REVIEW_STATES: frozenset[str] = frozenset(
    {"SOURCE_VERIFIED", "MEASURED", "HUMAN_CONFIRMED", "source_verified", "measured"}
)

_MAX_KNOWLEDGE_RESULTS = 50
_MAX_KNOWLEDGE_QUERY_BYTES = 200
_MAX_KNOWLEDGE_RECORD_BYTES = 32 * 1024
_MAX_PACK_FILE_BYTES = 4 * 1024 * 1024
_MAX_OUTPUT_BYTES = 128 * 1024
_MAX_LABEL_CHARS = 120
_MAX_OBJECT_CHARS = 200
_MAX_EVIDENCE_REFS = 3

_EVIDENCE_CLASS = "intelligence_corpus_pack_not_observed_environment"

# Per-catalog projection: the fields an LLM needs (flat, bounded). Nested
# qualifiers.source_native, JSON-encoded notes blobs and license prose are
# dropped by default to bound context + avoid prompt-injection surfaces.
_PROJECTIONS: dict[str, tuple[str, ...]] = {
    "sources":       ("source_id", "name", "source_type", "authority", "publisher", "homepage", "review_state"),
    "datasets":      ("dataset_id", "source_id", "name", "native_format", "status", "review_state"),
    "snapshots":     ("snapshot_id", "dataset_id", "source_id", "acquired_at", "verification_state", "license_disposition"),
    "claims":        ("claim_id", "predicate", "semantic_type", "review_state", "subject", "object", "evidence_refs", "domain_scopes", "source_id", "dataset_id", "snapshot_id"),
    "relationships": ("relationship_id", "subject", "predicate", "object", "supporting_claim_ids", "source_snapshot_ids", "review_state"),
}


class CentaurusReadError(ValueError):
    """Raised on confinement violation, schema failure, tampered JSONL, or cap breach."""


def _open_pack_directory_fd(workspace_root: Path, pack_root: Path) -> int:
    """Open the pack directory by walking from workspace_root without symlinks."""
    workspace = Path(workspace_root).resolve(strict=True)
    candidate = Path(os.path.abspath(os.fspath(pack_root)))
    try:
        relative = candidate.relative_to(workspace)
    except ValueError as exc:
        raise CentaurusReadError("pack_root must be inside workspace_root") from exc
    if not relative.parts:
        raise CentaurusReadError("pack_root must be a child of workspace_root")
    if not hasattr(os, "O_DIRECTORY") or os.open not in os.supports_dir_fd:
        raise CentaurusReadError(
            "safe descriptor-relative pack reads are unavailable on this platform")

    flags = (os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    descriptor = os.open(workspace, flags)
    try:
        for component in relative.parts:
            child = os.open(component, flags, dir_fd=descriptor)
            metadata = os.fstat(child)
            if not stat.S_ISDIR(metadata.st_mode):
                os.close(child)
                raise CentaurusReadError("pack path contains a non-directory component")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_pack_bytes(
    path: Path, *, max_bytes: int, workspace_root: Path, pack_root: Path
) -> bytes | None:
    """Read a bounded regular file relative to a no-follow workspace directory fd."""
    root = Path(os.path.abspath(os.fspath(pack_root)))
    candidate = Path(os.path.abspath(os.fspath(path)))
    if candidate.parent != root or candidate.name in ("", ".", ".."):
        raise CentaurusReadError("pack file path is not a direct child of pack_root")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise CentaurusReadError("max_bytes must be a non-negative integer")

    root_fd = None
    file_fd = None
    try:
        root_fd = _open_pack_directory_fd(workspace_root, root)
        file_flags = (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                      | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            file_fd = os.open(candidate.name, file_flags, dir_fd=root_fd)
        except FileNotFoundError:
            return None
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("pack file is not a regular file")
        if before.st_nlink != 1:
            raise ValueError("pack file has hard-link aliases")

        stream = os.fdopen(file_fd, "rb")
        file_fd = None
        with stream:
            payload = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())

        current_file = os.stat(candidate.name, dir_fd=root_fd, follow_symlinks=False)
        if (not stat.S_ISREG(current_file.st_mode)
                or file_identity(before) != file_identity(after)
                or file_identity(after) != file_identity(current_file)):
            raise ValueError("pack file changed while it was read")

        # Re-open the named directory chain after the read. This detects a
        # parent-directory rename/symlink swap while the original fd remained open.
        try:
            current_root_fd = _open_pack_directory_fd(workspace_root, root)
        except OSError as exc:
            raise ValueError("pack directory changed while its file was read") from exc
        try:
            original_root = os.fstat(root_fd)
            current_root = os.fstat(current_root_fd)
            if (original_root.st_dev, original_root.st_ino) != (
                current_root.st_dev, current_root.st_ino
            ):
                raise ValueError("pack directory changed while its file was read")
        finally:
            os.close(current_root_fd)

        if len(payload) > max_bytes:
            raise ValueError(f"pack file exceeds {max_bytes} bytes")
        return payload
    except CentaurusReadError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise CentaurusReadError(
                f"pack path must not contain symlinks or non-directory components: "
                f"{candidate.name}") from exc
        raise CentaurusReadError(
            f"cannot safely read pack file {candidate.name}: {type(exc).__name__}") from exc
    except ValueError as exc:
        raise CentaurusReadError(
            f"cannot safely read pack file {candidate.name}: {exc}") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if root_fd is not None:
            os.close(root_fd)


def _reject_duplicate_json_pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise CentaurusReadError(f"duplicate JSON key in pack record: {k!r}")
        seen.add(k)
    return dict(pairs)


def _reject_json_constant(_value):
    raise CentaurusReadError("NaN/Infinity constants are not permitted in pack records")


def _parse_jsonl_line(line: str) -> dict[str, Any]:
    return json.loads(line, object_pairs_hook=_reject_duplicate_json_pairs,
                      parse_constant=_reject_json_constant)


def _sanitize_text(text: Any, max_length: int) -> str:
    """Strip ANSI/HTML/control chars + cap length (reuse the engine helper if present)."""
    try:
        from engine.llm_output import sanitize_display_text
        return sanitize_display_text(str(text), max_length=max_length)
    except Exception:
        s = str(text) if text is not None else ""
        s = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", s)
        s = re.sub(r"<[^>]+>", "", s)
        s = "".join(ch for ch in s if ch == "\n" or ord(ch) >= 0x20 and ord(ch) != 0x7f or 0xa0 <= ord(ch))
        return s[:max_length]


def _review_state_of(record: dict[str, Any]) -> str:
    for key in ("review_state", "status", "verification_state"):
        v = record.get(key)
        if isinstance(v, str):
            return v
    # Nested paths used by source.schema.json (review.status) and license dispositions.
    rev = record.get("review")
    if isinstance(rev, dict) and isinstance(rev.get("status"), str):
        return rev["status"]
    lic = record.get("license")
    if isinstance(lic, dict) and isinstance(lic.get("disposition"), str):
        return lic["disposition"]
    return "UNKNOWN"


def _label_of(catalog: str, record: dict[str, Any]) -> str:
    for key in ("name", "title", "predicate", "dataset_id", "source_id", "claim_id"):
        v = record.get(key)
        if isinstance(v, str) and v:
            return _sanitize_text(v, _MAX_LABEL_CHARS)
    return _sanitize_text(record.get(_CENTAURUS_CATALOGS[catalog][1], ""), _MAX_LABEL_CHARS)


def _is_accepted(record: dict[str, Any]) -> bool:
    return _review_state_of(record) in _ACCEPTED_REVIEW_STATES


def _project(catalog: str, record: dict[str, Any], source_file_line: int,
             pack_name: str, source_snapshot_commit: str) -> dict[str, Any]:
    fields = _PROJECTIONS.get(catalog, ())
    out: dict[str, Any] = {}
    for f in fields:
        v = record.get(f)
        if f == "object" and isinstance(v, str):
            out[f] = _sanitize_text(v, _MAX_OBJECT_CHARS)
        elif f == "evidence_refs" and isinstance(v, list):
            # Keep only the first few https:// URLs (no userinfo, no non-https).
            refs = [r for r in v if isinstance(r, str) and r.startswith("https://")
                    and "@" not in r.split("//", 1)[1].split("/", 1)[0]]
            out[f] = refs[:_MAX_EVIDENCE_REFS]
            out["evidence_refs_truncated"] = len(v) > len(out[f])
        elif f in ("notes", "qualifiers", "license"):
            # Dropped by default (injection / token-bloat surface).
            continue
        elif isinstance(v, str):
            out[f] = _sanitize_text(v, _MAX_OBJECT_CHARS)
        elif isinstance(v, (list, dict)):
            out[f] = v
        else:
            out[f] = v
    out["review_state"] = _review_state_of(record)
    out["qualifiers_present"] = "qualifiers" in record
    out["provenance"] = {
        "pack": pack_name,
        "source_snapshot_commit": source_snapshot_commit,
        "source_file_line": source_file_line,
    }
    return out


@dataclass(frozen=True)
class _PackMeta:
    name: str
    source_snapshot_commit: str
    runtime_activation: bool
    pack_root: Path


class CentaurusReader:
    """Read-only query adapter over one intelligence-corpus normalized pack directory."""

    def __init__(self, meta: _PackMeta, workspace_root: Path) -> None:
        self._meta = meta
        self._workspace_root = workspace_root.resolve(strict=True)

    @classmethod
    def open(cls, pack_root: Path | str, *, workspace_root: Path,
             schemas_dir: Path | None = None) -> "CentaurusReader":
        ws = workspace_root.resolve(strict=True)
        # Keep the lexical path so descriptor-relative traversal can reject
        # symlink components instead of silently resolving them away.
        root = Path(os.path.abspath(os.fspath(pack_root)))
        try:
            root.relative_to(ws)
        except ValueError as exc:
            raise CentaurusReadError(
                f"pack_root must be inside workspace_root: {root}") from exc
        report_path = root / "normalization-report.json"
        raw_report = _read_pack_bytes(
            report_path, max_bytes=1024 * 1024,
            workspace_root=ws, pack_root=root)
        if raw_report is None:
            raise CentaurusReadError(f"missing normalization-report.json in {root}")
        try:
            report = _parse_jsonl_line(raw_report.decode("utf-8"))
        except CentaurusReadError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise CentaurusReadError("normalization-report.json is not valid UTF-8 JSON") from exc
        if not isinstance(report, dict):
            raise CentaurusReadError("normalization-report.json must contain a JSON object")
        if report.get("runtime_activation") is not False:
            raise CentaurusReadError(
                "refusing to open a pack whose runtime_activation is not false")
        meta = _PackMeta(
            name=root.name,
            source_snapshot_commit=str(report.get("source_snapshot_commit") or report.get("source_files", [{}])[0].get("commit") or "UNKNOWN"),
            runtime_activation=False,
            pack_root=root,
        )
        return cls(meta, ws)

    def catalogs(self) -> tuple[str, ...]:
        present: list[str] = []
        for catalog, (filename, _, _) in _CENTAURUS_CATALOGS.items():
            payload = _read_pack_bytes(
                self._meta.pack_root / filename, max_bytes=_MAX_PACK_FILE_BYTES,
                workspace_root=self._workspace_root, pack_root=self._meta.pack_root)
            if payload is not None:
                present.append(catalog)
        return tuple(present)

    def stats(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for catalog, (filename, _, _) in _CENTAURUS_CATALOGS.items():
            payload = _read_pack_bytes(
                self._meta.pack_root / filename, max_bytes=_MAX_PACK_FILE_BYTES,
                workspace_root=self._workspace_root, pack_root=self._meta.pack_root)
            if payload is None:
                out[catalog] = 0
            else:
                try:
                    out[catalog] = len(payload.decode("utf-8").splitlines())
                except UnicodeDecodeError as exc:
                    raise CentaurusReadError(
                        f"pack file {filename} is not valid UTF-8") from exc
        out["runtime_activation"] = 0  # false -> 0 for int-only stats
        return out

    def _iter_records(self, catalog: str) -> Iterator[tuple[int, dict[str, Any]]]:
        if catalog not in _CENTAURUS_CATALOGS:
            raise CentaurusReadError(f"unknown catalog: {catalog!r}")
        fn = _CENTAURUS_CATALOGS[catalog][0]
        path = self._meta.pack_root / fn
        payload = _read_pack_bytes(
            path, max_bytes=_MAX_PACK_FILE_BYTES,
            workspace_root=self._workspace_root, pack_root=self._meta.pack_root)
        if payload is None:
            return
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CentaurusReadError(f"pack file {fn} is not valid UTF-8") from exc
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            if len(line.encode("utf-8")) > _MAX_KNOWLEDGE_RECORD_BYTES:
                raise CentaurusReadError(
                    f"pack record exceeds {_MAX_KNOWLEDGE_RECORD_BYTES} bytes at {fn}:{lineno}")
            try:
                yield lineno, _parse_jsonl_line(line)
            except CentaurusReadError:
                raise
            except json.JSONDecodeError as exc:
                raise CentaurusReadError(f"malformed JSONL at {fn}:{lineno}: {exc}") from exc

    def list_records(self, catalog: str, *, query: str = "", limit: int = 25,
                     offset: int = 0, include_review_required: bool = False) -> dict[str, Any]:
        if catalog not in _CENTAURUS_CATALOGS:
            raise CentaurusReadError(f"unknown catalog: {catalog!r}")
        if not (1 <= limit <= _MAX_KNOWLEDGE_RESULTS):
            raise CentaurusReadError(f"limit must be in 1..{_MAX_KNOWLEDGE_RESULTS}")
        if offset < 0:
            raise CentaurusReadError("offset must be >= 0")
        if len(query.encode("utf-8")) > _MAX_KNOWLEDGE_QUERY_BYTES:
            raise CentaurusReadError("query too long")
        q = query.casefold()
        id_field = _CENTAURUS_CATALOGS[catalog][1]
        matches: list[dict[str, Any]] = []
        total = 0
        for lineno, rec in self._iter_records(catalog):
            total += 1
            if not include_review_required and not _is_accepted(rec):
                continue
            label = _label_of(catalog, rec)
            rid = str(rec.get(id_field, ""))
            if q and q not in (rid + " " + label).casefold():
                continue
            matches.append({"id": rid, "label": label,
                            "review_state": _review_state_of(rec),
                            "source_file_line": lineno})
        matches.sort(key=lambda r: r["id"])
        page = matches[offset:offset + limit]
        return {
            "catalog": catalog, "query": query, "count": len(page),
            "matched_count": len(matches), "total_count": total,
            "truncated": offset + limit < len(matches), "offset": offset,
            "pack": {"name": self._meta.name,
                     "source_snapshot_commit": self._meta.source_snapshot_commit,
                     "runtime_activation": False},
            "records": page,
            "evidence_class": _EVIDENCE_CLASS,
        }

    def get_record(self, catalog: str, record_id: str, *,
                   include_review_required: bool = False) -> dict[str, Any]:
        if catalog not in _CENTAURUS_CATALOGS:
            raise CentaurusReadError(f"unknown catalog: {catalog!r}")
        if not record_id or len(record_id) > 128:
            raise CentaurusReadError("record_id must be 1..128 chars")
        id_field = _CENTAURUS_CATALOGS[catalog][1]
        for lineno, rec in self._iter_records(catalog):
            if str(rec.get(id_field, "")) == record_id:
                if not include_review_required and not _is_accepted(rec):
                    raise CentaurusReadError(
                        f"record {record_id!r} is not in an accepted review state "
                        f"(state={_review_state_of(rec)}); pass include_review_required=True")
                proj = _project(catalog, rec, lineno, self._meta.name,
                                self._meta.source_snapshot_commit)
                payload = json.dumps(proj, ensure_ascii=False)
                if len(payload.encode("utf-8")) > _MAX_OUTPUT_BYTES:
                    raise CentaurusReadError("projected record exceeds output cap")
                proj["evidence_class"] = _EVIDENCE_CLASS
                return proj
        raise CentaurusReadError(f"record {record_id!r} not found in catalog {catalog!r}")

    def relationships_for(self, entity_id: str) -> dict[str, Any]:
        if not entity_id or len(entity_id) > 128:
            raise CentaurusReadError("entity_id must be 1..128 chars")
        rels: list[dict[str, Any]] = []
        unresolved: list[str] = []
        claim_ids: set[str] = set()
        for _, rec in self._iter_records("claims"):
            cid = rec.get("claim_id")
            if isinstance(cid, str):
                claim_ids.add(cid)
        for _lineno, rec in self._iter_records("relationships"):
            subj = rec.get("subject", {})
            obj = rec.get("object", {})
            if (isinstance(subj, dict) and subj.get("entity_id") == entity_id) or \
               (isinstance(obj, dict) and obj.get("entity_id") == entity_id):
                supporting = rec.get("supporting_claim_ids", []) or []
                missing = [c for c in supporting if c not in claim_ids]
                if missing:
                    unresolved.extend(missing)
                rels.append({
                    "relationship_id": rec.get("relationship_id"),
                    "predicate": rec.get("predicate"),
                    "subject": rec.get("subject"),
                    "object": rec.get("object"),
                    "supporting_claim_ids": supporting,
                    "unresolved_supporting": missing,
                    "review_state": _review_state_of(rec),
                })
        return {
            "entity_id": entity_id,
            "count": len(rels),
            "relationships": rels,
            "unresolved_supporting_claim_ids": sorted(set(unresolved)),
            "pack": {"name": self._meta.name,
                     "source_snapshot_commit": self._meta.source_snapshot_commit,
                     "runtime_activation": False},
            "evidence_class": _EVIDENCE_CLASS,
        }
