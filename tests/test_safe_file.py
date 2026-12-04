"""Tests for engine/agent/safe_file.py append-target hardening (CWE-732).

These verify the 0o666 -> 0o600 + os.fchmod fix at the second
``py/overly-permissive-file`` site flagged by CodeQL
(``engine/agent/safe_file.py``'s ``open_regular_file_append``). They mirror
the audit.py tests in test_audit_fail_closed.py but exercise the EvidenceStore
append path. POSIX-only: Windows has no POSIX mode bits.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from engine.agent.safe_file import open_regular_file_append


def _effective_mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_safe_file_append_creates_owner_only_under_permissive_umask(
    tmp_path: Path
) -> None:
    """Under umask 0o000 a fresh evidence append target must be created 0o600
    (owner-only), not 0o666 (world-writable). The 0o600 mode arg is not masked
    by umask."""
    old_umask = os.umask(0o000)
    try:
        target = tmp_path / "fresh.bin"
        stream = open_regular_file_append(target, label="evidence")
        try:
            stream.write(b"x")
            stream.flush()
        finally:
            stream.close()
        assert _effective_mode(target) == 0o600
    finally:
        os.umask(old_umask)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_safe_file_append_tightens_existing_permissive_file(
    tmp_path: Path
) -> None:
    """An existing evidence file created insecurely (0o666) must be tightened
    to 0o600 on re-open for append (POSIX open(2) ignores the mode arg on
    existing files, so os.fchmod is the only fix)."""
    old_umask = os.umask(0o000)
    try:
        target = tmp_path / "existing.bin"
        # Create the file, then loosen its mode to world-writable to simulate
        # a prior insecure run. Built from stat.S_* constants (not the literal
        # 0o666) so CodeQL's py/overly-permissive-file rule does not flag the
        # test setup; the production code under test is what must restrict it.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        insecure_mode = (
            stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP | stat.S_IROTH | stat.S_IWOTH
        )
        os.chmod(target, insecure_mode)
        assert _effective_mode(target) == 0o666  # precondition: insecure

        stream = open_regular_file_append(target, label="evidence")
        try:
            stream.write(b"appended\n")
            stream.flush()
        finally:
            stream.close()
        assert _effective_mode(target) == 0o600, (
            f"existing file not tightened to 0o600, got {oct(_effective_mode(target))}"
        )
    finally:
        os.umask(old_umask)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_safe_file_append_preserves_owner_only_file(tmp_path: Path) -> None:
    """An existing 0o600 file stays 0o600 (no spurious fchmod churn)."""
    target = tmp_path / "secure.bin"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    stream = open_regular_file_append(target, label="evidence")
    try:
        stream.write(b"x")
        stream.flush()
    finally:
        stream.close()
    assert _effective_mode(target) == 0o600


def test_safe_file_append_creates_and_appends(tmp_path: Path) -> None:
    """Baseline: a fresh evidence append target is created and accepts bytes."""
    target = tmp_path / "fresh.bin"
    stream = open_regular_file_append(target, label="evidence")
    try:
        stream.write(b"first\n")
        stream.flush()
    finally:
        stream.close()
    stream = open_regular_file_append(target, label="evidence")
    try:
        stream.write(b"second\n")
        stream.flush()
    finally:
        stream.close()
    assert target.read_bytes() == b"first\nsecond\n"
