#!/usr/bin/env python3
"""Deterministic secret scanner with a built-in positive control.

Handoff blocker 5 (2026-11-26): the first-round detect-secrets synthetic
control was inconclusive and the Gitleaks/TruffleHog runs are still pending,
so the repository needed a scanner whose behaviour is itself verified on
every run instead of trusted. This tool:

- scans regular git-tracked text files up to 2,000,000 bytes with a fixed set
  of high-signal token formats (no entropy heuristics — see LIMITATIONS);
  symlinks, hard-linked files, binary files and oversized files are skipped;
- NEVER prints matched content: findings are reported as
  ``path:line:rule`` only, so running the scanner cannot leak a secret into
  logs;
- ``--self-test`` seeds every pattern with a synthetic (invalid, inert)
  credential and REQUIRES 100% detection plus zero false positives on a
  clean control file — a pattern that stops matching fails the self-test
  instead of silently scanning empty-handed;
- ``--history`` additionally scans ``git log -p --all`` output with the same
  patterns (bounded by the repository history; run it explicitly, it is not
  part of the default gate).

Exit codes: 0 clean / self-test passed; 1 findings (or self-test detection
gap); 2 configuration error.

ALLOWLIST POLICY: findings inside reviewed synthetic fixtures are recorded in
``quality/secrets-scan-allowlist.txt`` as ``path|rule|count`` lines, each
preceded by a ``#`` justification comment. The comparison is EXACT: a new
finding in an allowlisted file fails the gate, and an entry whose count no
longer matches is a stale-entry error (fail closed) so the allowlist cannot
silently absorb drift.

LIMITATIONS (stated honestly, per the handoff): this is a first-party,
format-based scanner. It is NOT equivalent to Gitleaks or TruffleHog — it
has no entropy model, no stop-word filtering, no .git/objects walk and a
deliberately small pattern set. Its purpose is a deterministic, verifiable
floor plus regression protection for the patterns it does cover; the
third-party tools remain the required deeper pass (record their exact
command/version/results when they run).

Usage::

    python -m scripts.scan_secrets                 # scan the tracked tree
    python -m scripts.scan_secrets --self-test     # verify the scanner itself
    python -m scripts.scan_secrets --history       # + git history patch text
"""
from __future__ import annotations

import argparse
import errno
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_PATH = ROOT / "quality/secrets-scan-allowlist.txt"
MAX_TRACKED_FILE_BYTES = 2_000_000


def _resolve_git() -> str:
    """Resolve the git binary once; fail closed when unavailable (S607)."""
    resolved = shutil.which("git")
    if resolved is None:
        raise SystemExit("scan_secrets: git is required but was not found on PATH")
    return resolved


_GIT = _resolve_git()

# Every rule: (rule name, compiled pattern). Patterns match exact token
# FORMATS only. Synthetic examples in --self-test are inert: they are
# well-formed but use reserved example IDs (RFC 5737 / example domains),
# never real credentials.
RULES: tuple[tuple[str, str], ...] = (
    ("aws-access-key-id", r"AKIA[0-9A-Z]{16}"),
    ("github-pat", r"github_pat_[A-Za-z0-9_]{22,}"),
    ("github-token-classic", r"gh[pousr]_[A-Za-z0-9]{36,255}"),
    ("gitlab-token", r"glpat-[A-Za-z0-9\-_]{20,}"),
    ("slack-token", r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    ("google-api-key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("stripe-live-key", r"(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
    ("twilio-key", r"SK[0-9a-fA-F]{32}"),
    ("private-key-block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("generic-bearer", r"(?i)bearer[ \t]+[A-Za-z0-9_\-\.=+/]{20,}"),
    ("password-assignment", r"(?i)(?:password|passwd|secret|api[_-]?key)[ \t]*[:=][ \t]*['\"][^'\"]{8,}['\"]"),
)
_COMPILED = tuple((name, __import__("re").compile(pattern)) for name, pattern in RULES)

# Files whose content legitimately embeds token FORMATS: the scanner's own
# self-test data and this scanner (its docstrings show formats). Reviewed
# allowlist — every entry must be justified here, and the self-test must
# still prove every pattern fires.
ALLOWED_FILES = frozenset({
    "scripts/scan_secrets.py",
})

# Self-test fixtures: synthetic, inert, format-correct. One entry per rule.
SELF_TEST_SECRETS: dict[str, str] = {
    "aws-access-key-id": "AKIAIOSFODNN7EXAMPLE",  # AWS documented example ID
    "github-pat": "github_pat_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3",
    "github-token-classic": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "gitlab-token": "glpat-" + "A1b2C3d4E5f6G7h8I9j0",
    "slack-token": "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
    "google-api-key": "AIza" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S",
    "stripe-live-key": "sk_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
    "twilio-key": "SK" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
    "private-key-block": "-----BEGIN RSA PRIVATE KEY-----",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c",
    "generic-bearer": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
    "password-assignment": 'password = "synthetic-inert-example-value"',
}


def _tracked_path_parts(path: Path) -> tuple[str, ...]:
    """Require one normalized tracked path beneath the repository root."""
    try:
        relative = path.relative_to(ROOT)
    except ValueError as exc:
        raise ValueError("tracked path is outside the repository root") from exc
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError("tracked path is not normalized")
    return parts


def _open_tracked_parent(path: Path) -> tuple[int, str]:
    """Open a tracked file's parent chain without following directory symlinks."""
    parts = _tracked_path_parts(path)
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise SystemExit("scan_secrets: safe scanning requires O_NOFOLLOW and O_DIRECTORY")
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


def _tracked_file_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Capture file identity and timestamps to detect replacement during scanning."""
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _iter_tracked_files() -> list[Path]:
    """List repository-relative paths reported by Git; reads validate each path."""
    result = subprocess.run(  # noqa: S603 - fixed argv, resolved git binary, no shell
        [_GIT, "ls-files", "-z"], cwd=ROOT, capture_output=True, check=False
    )
    if result.returncode != 0:
        raise SystemExit(2)
    paths: list[Path] = []
    for raw_path in result.stdout.split(bytes((0,))):
        if not raw_path:
            continue
        relative = Path(os.fsdecode(raw_path))
        if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
            raise SystemExit("scan_secrets: git returned a non-relative tracked path")
        paths.append(ROOT / relative)
    return paths


def _is_tracked_path_absence(exc: OSError) -> bool:
    """Identify a missing or link-interposed tracked path."""
    return exc.errno in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR)


def _read_tracked_descriptor(
    parent_fd: int, filename: str, path: Path
) -> bytes | None:
    """Read and validate one final component relative to a pinned parent fd."""
    descriptor = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(filename, flags, dir_fd=parent_fd)
        except OSError as exc:
            if _is_tracked_path_absence(exc):
                return None
            raise
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            return None
        if before.st_size > MAX_TRACKED_FILE_BYTES:
            return None
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            payload = stream.read(MAX_TRACKED_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
        if (
            _tracked_file_identity(before) != _tracked_file_identity(after)
            or _tracked_file_identity(after) != _tracked_file_identity(named)
        ):
            raise SystemExit(f"scan_secrets: tracked file changed while scanning: {path}")
        return payload if len(payload) <= MAX_TRACKED_FILE_BYTES else None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _verify_tracked_parent(path: Path, original) -> None:
    """Reject parent-chain replacement while a tracked file was being read."""
    current_fd, _ = _open_tracked_parent(path)
    try:
        current = os.fstat(current_fd)
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
            raise SystemExit(
                f"scan_secrets: tracked file parent changed while scanning: {path}"
            )
    finally:
        os.close(current_fd)


def _read_tracked_bytes(path: Path) -> bytes | None:
    """Read a bounded regular tracked file through no-follow directory descriptors."""
    try:
        parent_fd, filename = _open_tracked_parent(path)
    except OSError as exc:
        if _is_tracked_path_absence(exc):
            return None
        raise SystemExit(f"scan_secrets: cannot safely traverse {path}: {exc}") from exc
    try:
        parent_before = os.fstat(parent_fd)
        payload = _read_tracked_descriptor(parent_fd, filename, path)
        if payload is not None:
            _verify_tracked_parent(path, parent_before)
        return payload
    except OSError as exc:
        if _is_tracked_path_absence(exc):
            return None
        raise SystemExit(f"scan_secrets: cannot safely open {path}: {exc}") from exc
    finally:
        os.close(parent_fd)


def _read_tracked_text(path: Path) -> str | None:
    """Decode a tracked text file; binary/non-UTF-8 files are outside this scanner."""
    payload = _read_tracked_bytes(path)
    if payload is None:
        return None
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _scan_text(text: str) -> list[tuple[str, int]]:
    """Return (rule, line_number) findings; never the matched content."""
    findings: list[tuple[str, int]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in _COMPILED:
            if pattern.search(line):
                findings.append((rule, line_number))
    return findings


def _read_allowlist(path: Path) -> tuple[dict, list[str]]:
    """Parse a regular, non-symlink allowlist; missing means no exclusions."""
    entries: dict = {}
    errors: list[str] = []
    try:
        info = path.lstat()
    except FileNotFoundError:
        return entries, errors
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return entries, [f"{path.name}: allowlist must be a regular single-link file"]
    payload = _read_tracked_bytes(path)
    if payload is None:
        return entries, [f"{path.name}: allowlist could not be read safely"]
    try:
        allowlist_text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return entries, [f"{path.name}: allowlist must be UTF-8 text"]
    for line_number, raw in enumerate(
        allowlist_text.splitlines(), start=1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) != 3:
            errors.append(f"{path.name}:{line_number}: expected path|rule|count")
            continue
        allow_path, rule, count = parts
        try:
            entries[(allow_path, rule)] = int(count)
        except ValueError:
            errors.append(f"{path.name}:{line_number}: non-integer count {count!r}")
    return entries, errors


def apply_allowlist(
    findings: list[tuple[str, str, int]], allowlist_path: Path = ALLOWLIST_PATH
) -> tuple[list[tuple[str, str, int]], list[str]]:
    """Subtract exact-count allowlist entries; fail closed on drift.

    Returns (unallowlisted findings, errors). An entry matching FEWER
    findings than recorded is a stale entry — the fixture it described
    changed, so the justification must be re-reviewed.
    """
    entries, errors = _read_allowlist(allowlist_path)
    observed: dict = {}
    for scan_path, rule, _line in findings:
        observed[(scan_path, rule)] = observed.get((scan_path, rule), 0) + 1
    seen: dict = {}
    remaining: list[tuple[str, str, int]] = []
    for finding in findings:
        key = (finding[0], finding[1])
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > entries.get(key, 0):
            # Only the EXCESS over the recorded count stays a finding.
            remaining.append(finding)
    for key, expected in entries.items():
        actual = observed.get(key, 0)
        if actual < expected:
            # Fewer matches than recorded means the fixture changed; the
            # justification must be re-reviewed (fail closed). More matches
            # than recorded already fail via the remaining findings above.
            errors.append(
                f"stale allowlist entry {key[0]}|{key[1]}: recorded {expected}, "
                f"now {actual}; re-review the justification and update the count"
            )
    return remaining, errors


def scan_tree() -> list[tuple[str, str, int]]:
    findings: list[tuple[str, str, int]] = []
    for path in _iter_tracked_files():
        relative = str(path.relative_to(ROOT))
        if relative in ALLOWED_FILES:
            continue
        text = _read_tracked_text(path)
        if text is None:
            continue  # binary, symlink, oversized or non-UTF-8 file
            continue
        for rule, line_number in _scan_text(text):
            findings.append((relative, rule, line_number))
    return findings


def scan_history() -> list[tuple[str, str, int]]:
    result = subprocess.run(  # noqa: S603 - fixed argv, resolved git binary, no shell
        [_GIT, "log", "-p", "--all", "--no-color"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise SystemExit(2)
    findings = []
    for rule, line_number in _scan_text(result.stdout):
        # History output is one giant patch text; report without line numbers.
        findings.append(("git-history", rule, line_number))
    return findings


def self_test() -> int:
    """Every rule MUST fire on its synthetic fixture and nowhere else."""
    failures = 0
    for rule, secret in sorted(SELF_TEST_SECRETS.items()):
        # Keep synthetic secret material in memory: it is neither written to
        # disk nor included in a diagnostic if a pattern unexpectedly fails.
        fixture_text = f"benign line one\nvalue: {secret}\nbenign line three\n"
        detected = {rule_name for rule_name, _line in _scan_text(fixture_text)}
        if rule not in detected:
            failures += 1

    # False-positive control: a clean sample must produce zero findings.
    clean = (
        "no credentials here\n"
        "AKIA example is truncated: AKIA1234 (too short to be a key id)\n"
        "url: https://example.com/path\n"
    )
    if _scan_text(clean):
        failures += 1
    if failures:
        print(
            "scan_secrets: SELF-TEST FAILURE: one or more synthetic controls failed",
            file=sys.stderr,
        )
        return 1
    print(
        f"scan_secrets: self-test PASS — {len(SELF_TEST_SECRETS)} patterns fired, "
        "clean control clean"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="verify the scanner detects every seeded synthetic control")
    parser.add_argument("--history", action="store_true", help="also scan git history patch text")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    findings = scan_tree()
    if args.history:
        findings.extend(scan_history())
    remaining, allowlist_errors = apply_allowlist(findings, ALLOWLIST_PATH)
    if allowlist_errors:
        for error in allowlist_errors:
            print(f"scan_secrets: error: {error}", file=sys.stderr)
        return 2
    if remaining:
        print(
            f"scan_secrets: FAIL — {len(remaining)} finding(s); content is NOT printed",
            file=sys.stderr,
        )
        for path, rule, line_number in remaining:
            print(f"  {path}:{line_number}: {rule}", file=sys.stderr)
        return 1
    scope = "tree + git history" if args.history else "tracked tree"
    print(f"scan_secrets: PASS — 0 findings in {scope}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
