"""Tests for scripts/scan_secrets.py — the positive-controlled secret scanner.

Handoff blocker 5 (2026-11-26): a scanner is only trustworthy if its own
behaviour is verified. These tests prove, offline:

- the self-test passes: every pattern fires on its synthetic fixture and the
  clean control produces zero findings;
- the REAL tracked tree scans clean after the reviewed allowlist (the
  control-in-production);
- the allowlist is exact-count: a new finding fails, a stale entry fails
  closed;
- findings are reported WITHOUT content: neither the finding tuples nor the
  scanner's output ever carries the matched secret.
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

from scripts import scan_secrets

FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def test_self_test_passes_all_patterns():
    assert scan_secrets.self_test() == 0


def test_real_tree_is_clean_after_allowlist():
    findings = scan_secrets.scan_tree()
    remaining, errors = scan_secrets.apply_allowlist(findings)
    assert errors == [], errors
    assert remaining == [], remaining


def test_allowlist_rejects_new_finding_over_the_recorded_count(tmp_path: Path, monkeypatch):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("fixture.py|password-assignment|1\n", encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    findings = [
        ("fixture.py", "password-assignment", 10),
        ("fixture.py", "password-assignment", 42),  # a SECOND, unallowlisted one
    ]
    remaining, errors = scan_secrets.apply_allowlist(findings, allowlist)
    assert errors == []
    assert remaining == [("fixture.py", "password-assignment", 42)]


def test_allowlist_fails_closed_on_stale_entry(tmp_path: Path, monkeypatch):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("fixture.py|password-assignment|3\n", encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    findings = [("fixture.py", "password-assignment", 10)]  # one fewer than recorded
    remaining, errors = scan_secrets.apply_allowlist(findings, allowlist)
    assert remaining == []
    assert any("stale allowlist entry" in e for e in errors)


def test_allowlist_rejects_malformed_entries(tmp_path: Path, monkeypatch):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("not-a-valid-entry\n", encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    _remaining, errors = scan_secrets.apply_allowlist([], allowlist)
    assert any("expected path|rule|count" in e for e in errors)


def test_findings_never_carry_the_matched_content(tmp_path: Path, monkeypatch):
    secret = scan_secrets.SELF_TEST_SECRETS["aws-access-key-id"]
    text = f"before\napi_key = {secret!r}\nafter\n"
    for rule, line_number in scan_secrets._scan_text(text):
        assert isinstance(rule, str) and isinstance(line_number, int)
    # And the scanner's operator-facing output never prints the secret. The
    # real allowlist is replaced by an empty one so the planted finding is
    # judged on its own.
    empty_allowlist = tmp_path / "empty-allowlist.txt"
    empty_allowlist.write_text("", encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    original_scan = scan_secrets.scan_tree
    original_allowlist = scan_secrets.ALLOWLIST_PATH

    def planted():
        return [("planted.py", "aws-access-key-id", 2)]

    scan_secrets.scan_tree = planted  # type: ignore[method-assign]
    scan_secrets.ALLOWLIST_PATH = empty_allowlist  # type: ignore[method-assign]
    try:
        code = int(scan_secrets.main([]))
    finally:
        scan_secrets.scan_tree = original_scan  # type: ignore[method-assign]
        scan_secrets.ALLOWLIST_PATH = original_allowlist  # type: ignore[method-assign]
        sys.stdout, sys.stderr = old_out, old_err
    assert code == 1
    combined = out.getvalue() + err.getvalue()
    assert secret not in combined
    assert "aws-access-key-id" in combined  # the RULE is reported, the value is not


def test_every_rule_has_a_self_test_fixture():
    rules = {name for name, _pattern in scan_secrets.RULES}
    assert rules == set(scan_secrets.SELF_TEST_SECRETS)


def test_tracked_reader_does_not_follow_symlinks(tmp_path: Path, monkeypatch):
    outside = tmp_path / "outside.txt"
    outside.write_text(FAKE_AWS_KEY, encoding="utf-8")
    link = tmp_path / "tracked-link.txt"
    link.symlink_to(outside)
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    assert scan_secrets._read_tracked_text(link) is None
    assert outside.read_text(encoding="utf-8") == FAKE_AWS_KEY


def test_tracked_reader_rejects_hardlink_aliases(tmp_path: Path, monkeypatch):
    original = tmp_path / "original.txt"
    original.write_text("ordinary text", encoding="utf-8")
    alias = tmp_path / "alias.txt"
    alias.hardlink_to(original)
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    assert scan_secrets._read_tracked_text(alias) is None


def test_tracked_reader_skips_oversized_files(tmp_path: Path, monkeypatch):
    path = tmp_path / "large.txt"
    path.write_text("x" * 32, encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", tmp_path)
    monkeypatch.setattr(scan_secrets, "MAX_TRACKED_FILE_BYTES", 16)
    assert scan_secrets._read_tracked_text(path) is None



def test_allowlist_symlink_is_rejected_without_following_it(tmp_path: Path):
    target = tmp_path / "outside.txt"
    target.write_text("fixture.py|password-assignment|1\n", encoding="utf-8")
    link = tmp_path / "allowlist.txt"
    link.symlink_to(target)
    _remaining, errors = scan_secrets.apply_allowlist(
        [("fixture.py", "password-assignment", 1)], link
    )
    assert any("regular single-link file" in error for error in errors)
    assert target.read_text(encoding="utf-8") == "fixture.py|password-assignment|1\n"



def test_tracked_reader_rejects_parent_directory_symlink(tmp_path: Path, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "credential.txt").write_text(
        FAKE_AWS_KEY, encoding="utf-8"
    )
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "vendor").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(scan_secrets, "ROOT", repository)
    assert scan_secrets._read_tracked_text(repository / "vendor/credential.txt") is None
    assert (outside / "credential.txt").read_text(encoding="utf-8") == FAKE_AWS_KEY


def test_tracked_reader_rejects_paths_outside_repository(tmp_path: Path, monkeypatch):
    repository = tmp_path / "repo"
    repository.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("ordinary", encoding="utf-8")
    monkeypatch.setattr(scan_secrets, "ROOT", repository)
    try:
        scan_secrets._read_tracked_bytes(outside)
    except ValueError as exc:
        assert "outside the repository root" in str(exc)
    else:
        raise AssertionError("scanner accepted a path outside the repository")
