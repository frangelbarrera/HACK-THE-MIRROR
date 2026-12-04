"""Suspicious-file inspection without execution.

``inspect_file`` identifies one operator-named file: it computes SHA-256,
SHA-1 and MD5 over the exact bytes read (descriptor-based, no-follow, size
capped), reads the declared type (extension, guessed MIME type and a small
signature sniff of the first bytes) and, ONLY when the operator allowed it
and the scope permits network reads, asks a registered hash-reputation
source about the digest.

The file is never executed, never rendered, never downloaded from anywhere,
and its content is never echoed back — only identity metadata. The
reputation answer is deliberately conservative:

- no hash-reputation source registered in ``knowledge/intelligence/
  sources.yaml`` → the lookup is NOT IMPLEMENTED and the result is
  ``unknown``;
- a registered source whose host is outside the scope → ``unknown``;
- a registered source that does not respond within the scope budget →
  ``unknown``.

An unknown reputation is never reported as "clean"; identification is not a
verdict.
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import stat
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.redaction import redact_text
from integrations.live_read import LiveReadError, NoRedirectHandler, _resolve_read_path
from integrations.operator_scope import ScopeContract, ensure_active_check, ensure_mode

_MAX_INSPECT_BYTES = 20 * 1024 * 1024
_HASH_CHUNK = 1024 * 1024
_SIGNATURES = (
    (b"MZ", "pe-executable"),
    (b"\x7fELF", "elf-executable"),
    (b"\x1f\x8b", "gzip-archive"),
    (b"PK\x03\x04", "zip-archive"),
    (b"PK\x05\x06", "zip-archive"),
    (b"%PDF", "pdf-document"),
    (b"\x89PNG", "png-image"),
    (b"GIF8", "gif-image"),
    (b"\xd0\xcf\x11\xe0", "ole-compound-document"),
    (b"7z\xbc\xaf\x27\x1c", "7z-archive"),
    (b"Rar!", "rar-archive"),
    (b"ustar", "tar-archive"),
    (b"#!/", "script-shebang"),
)


def inspect_file(
    scope: ScopeContract,
    workspace_root: Path,
    path_value: str,
    allow_reputation_lookup: bool = False,
    source_registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Identify one operator-named file; never execute or download it."""
    ensure_mode(scope, "offline", "inspect_file")
    target = _resolve_read_path(scope, workspace_root, path_value)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError:
        raise LiveReadError(
            "LIVE_PATH_UNREADABLE",
            "the file cannot be opened safely (symlinks are not followed)",
        ) from None
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)
    head = b""
    total = 0
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise LiveReadError("LIVE_PATH_INVALID", "the path is not a regular file")
        if info.st_size > _MAX_INSPECT_BYTES:
            raise LiveReadError(
                "LIVE_FILE_TOO_LARGE",
                f"the file exceeds the {_MAX_INSPECT_BYTES}-byte inspection limit",
            )
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            while True:
                chunk = stream.read(_HASH_CHUNK)
                if not chunk:
                    break
                if not head:
                    head = chunk[:16]
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
                total += len(chunk)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    declared = {
        "suffix": target.suffix.lower()[:32],
        "guessed_mime": (mimetypes.guess_type(target.name)[0] or "unknown"),
        "sniffed_type": _sniff(head),
        "looks_like_utf8_text": b"\x00" not in head and bool(head.strip()),
    }
    reputation = _reputation_lookup(
        scope,
        sha256.hexdigest(),
        allow_reputation_lookup=allow_reputation_lookup,
        source_registry=source_registry or {},
    )
    return {
        "status": "ok",
        "kind": "file-inspect",
        "path": str(path_value)[:256],
        "size_bytes": total,
        "hashes": {
            "sha256": sha256.hexdigest(),
            "sha1": sha1.hexdigest(),
            "md5": md5.hexdigest(),
        },
        "declared_type": declared,
        "reputation": reputation,
        "started_at": reputation.pop("started_at", None),
        "note": (
            "identification only: the file was never executed, rendered, "
            "archived-out or downloaded; hashes describe the exact bytes read "
            "and an unknown reputation is not a clean result"
        ),
    }


def _sniff(head: bytes) -> str:
    for signature, label in _SIGNATURES:
        if head.startswith(signature):
            return label
    return "unrecognized-signature"


def _reputation_lookup(
    scope: ScopeContract,
    sha256_hex: str,
    *,
    allow_reputation_lookup: bool,
    source_registry: dict[str, Any],
) -> dict[str, Any]:
    started = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    if not allow_reputation_lookup:
        return {
            "status": "not_requested",
            "looked_up": False,
            "reason": "the operator did not allow a reputation lookup for this call",
            "started_at": started,
        }
    # The lookup is a network READ: it obeys the same mode ladder and
    # OT/medical/vehicle active-check contract as every other live path.
    ensure_mode(scope, "read-only", "inspect_file(reputation)")
    source_entry = None
    circl_entry = source_registry.get("CIRCL-HASHLOOKUP")
    if isinstance(circl_entry, dict):
        source_entry = circl_entry
    for entry in source_registry.values():
        if source_entry is not None:
            break
        if not isinstance(entry, dict):
            continue
        source_type = str(entry.get("type", "")).casefold()
        if "hash" in source_type or "reputation" in source_type:
            source_entry = entry
            break
    if source_entry is None:
        return {
            "status": "unknown",
            "looked_up": False,
            "reason": (
                "no hash-reputation source is registered in knowledge/"
                "intelligence/sources.yaml; external hash reputation lookup "
                "is NOT IMPLEMENTED in this change and no sample was uploaded "
                "anywhere"
            ),
            "started_at": started,
        }
    url = str(source_entry.get("url", "")).rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        return {
            "status": "unknown",
            "looked_up": False,
            "reason": "the registered reputation source must use http or https; no connection was made",
            "started_at": started,
        }
    host = (parsed.hostname or "").strip().casefold().rstrip(".")
    if not host or not scope.host_in_scope(host):
        return {
            "status": "unknown",
            "looked_up": False,
            "reason": (
                "the registered reputation source host is not inside the "
                "scope targets; no connection was made"
            ),
            "started_at": started,
        }
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return {
            "status": "unknown",
            "looked_up": False,
            "reason": "the registered reputation source URL carries an invalid port",
            "started_at": started,
        }
    if not scope.port_allowed(port):
        return {
            "status": "unknown",
            "looked_up": False,
            "reason": "the reputation source port is not in the scope allowed_ports",
            "started_at": started,
        }
    ensure_active_check(scope, host, "inspect_file(reputation)")
    try:
        request = urllib.request.Request(  # noqa: S310 - scheme is restricted to http/https and redirects are disabled
            f"{url}/{sha256_hex}",
            method="GET",
            headers={"User-Agent": "hack-the-mirror-read-only-operator-mcp", "Accept": "application/json"},
        )
        # Redirects are refused (never auto-followed), so a 30x cannot move
        # the digest lookup to an out-of-scope host.
        opener = urllib.request.build_opener(NoRedirectHandler)
        with opener.open(request, timeout=min(scope.max_seconds, 300)) as response:  # noqa: S310 - scheme is restricted to http/https and redirects are disabled
            status_code = int(response.status)
            body = response.read(64 * 1024)
        if status_code != 200:
            return {
                "status": "unknown",
                "looked_up": True,
                "source": str(source_entry.get("id", "unregistered"))[:128],
                "reason": f"the reputation source returned HTTP {status_code}; unknown is not clean",
                "started_at": started,
            }
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {
                "status": "unknown",
                "looked_up": True,
                "source": str(source_entry.get("id", "unregistered"))[:128],
                "reason": "the reputation API response was not valid JSON; unknown is not clean",
                "started_at": started,
            }
        return {
            "status": "known",
            "looked_up": True,
            "source": str(source_entry.get("id", "unregistered"))[:128],
            "metadata": redact_text(json.dumps(document, ensure_ascii=False, sort_keys=True))[:2048],
            "note": "the file itself was never uploaded; only the digest was sent",
            "started_at": started,
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "status": "not found",
                "looked_up": True,
                "source": str(source_entry.get("id", "unregistered"))[:128],
                "reason": "the digest was not found; not found is not clean",
                "started_at": started,
            }
        return {
            "status": "unknown",
            "looked_up": True,
            "source": str(source_entry.get("id", "unregistered"))[:128],
            "reason": f"the reputation source returned HTTP {exc.code}; unknown is not clean",
            "started_at": started,
        }
    except (urllib.error.URLError, OSError, TimeoutError):
        return {
            "status": "unknown",
            "looked_up": True,
            "reason": "the reputation source did not respond within the scope budget; unknown is not clean",
            "started_at": started,
        }
