"""Tests for scripts/mypy_gate.py — the fingerprinted net-new-error gate.

Second-round hardening (2026-11-27): the fingerprint keeps the message
verbatim (quoted type names, attribute names and argument indices are
semantically relevant) and occurrences are counted as a multiset, so a
same-count substitution or a repeated occurrence of an already-baselined
error both fail the gate.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts import mypy_gate


def _error(path: str, message: str, code: str) -> str:
    return f"{path}:1:1: error: {message}  [{code}]"


def _run(monkeypatch, tmp_path: Path, return_code: int, lines: list[str]):
    monkeypatch.setattr(
        mypy_gate, "_run_mypy", lambda: (return_code, "\n".join(lines) + "\n"))
    baseline = tmp_path / "mypy-fingerprints.txt"
    return baseline


def test_passes_when_identical_to_baseline(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    assert mypy_gate.main(["--baseline", str(baseline)]) == 0


def test_baseline_preserves_multiplicity(monkeypatch, tmp_path):
    """Two identical errors at different lines are two occurrences, not one."""
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    text = baseline.read_text(encoding="utf-8")
    duplicate = [ln for ln in text.splitlines() if ln.startswith("engine/")]
    assert len(duplicate) == 2 and duplicate[0] == duplicate[1]


def test_matches_mypy_output_without_column(monkeypatch, tmp_path):
    """mypy omits the column unless --show-column-numbers; the fingerprint
    must still match real output (`path:line: error: ...  [code]`), and the
    same error at a different line keeps its identity (no line drift)."""
    baseline = _run(monkeypatch, tmp_path, 1, [
        "scripts/parse_qnx_lifecycle.py:30: error: Need type annotation for \"product_buf\"  [var-annotated]",
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, "scripts/parse_qnx_lifecycle.py:31: error: Need type annotation for \"product_buf\"  [var-annotated]\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 0


def test_fails_on_new_fingerprint(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 1, [_error("engine/x.py", "old error", "arg-type")])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", "old error", "arg-type") + "\n"
        + _error("engine/llm_privacy.py", "new error", "union-attr") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 1


def test_same_count_error_substitution_fails(monkeypatch, tmp_path):
    """Adversarial (review round 2): replacing one baselined error with a
    different one at an unchanged total count must FAIL."""
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/a.py", 'Argument 1 to "foo" has incompatible type "int"; expected "str"',
               "arg-type"),
        _error("engine/b.py", 'Argument 1 to "bar" has incompatible type "int"; expected "str"',
               "arg-type"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    # Same count (2), but engine/b.py's error is replaced by one in engine/c.py.
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/a.py", 'Argument 1 to "foo" has incompatible type "int"; expected "str"', "arg-type") + "\n"
        + _error("engine/c.py", 'Argument 1 to "baz" has incompatible type "bytes"; expected "object"', "arg-type") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 1


def test_message_identifiers_are_significant(monkeypatch, tmp_path):
    """Adversarial (review round 2): the first-round normalisation masked
    quoted strings and digits. Two messages that differ ONLY in those
    identifiers are different errors and must not share a fingerprint."""
    old_style = 'Argument 1 to "foo" has incompatible type "int"; expected "str"'
    substituted = 'Argument 2 to "bar" has incompatible type "str"; expected "int"'
    baseline = _run(monkeypatch, tmp_path, 1, [_error("engine/x.py", old_style, "arg-type")])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", substituted, "arg-type") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 1


def test_repeated_occurrence_exceeding_baseline_fails(monkeypatch, tmp_path):
    """Adversarial (review round 2): the first-round set semantics collapsed
    duplicate fingerprints. A SECOND occurrence of an already-baselined error
    must fail even though the fingerprint itself is baselined."""
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item") + "\n"
        + _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 1


def test_occurrence_drop_passes_and_reports_prune(monkeypatch, tmp_path, capsys):
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
        _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", 'Dict "a" has no key "b"', "dict-item") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 0
    captured = capsys.readouterr()
    assert "no longer occur" in captured.err
    assert "1 baseline fingerprint occurrence(s)" in captured.err


def test_pipe_inside_message_survives_roundtrip(monkeypatch, tmp_path):
    """Adversarial C-6: union types put '|" inside the verbatim message
    (70 of the 269 real baseline lines). The `split("|", 2)` contract must
    survive a write/read round-trip with such messages."""
    message = 'Incompatible types in assignment (expression has type "str | None", variable has type "str")'
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("twin/state.py", message, "assignment"),
        _error("twin/state.py", message, "assignment"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    # Re-read the same errors from a fresh "run": identical multiset → PASS.
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("twin/state.py", message, "assignment") + "\n"
        + _error("twin/state.py", message, "assignment") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 0
    # One extra occurrence → FAIL (multiplicity over the pipe-bearing entry).
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("twin/state.py", message, "assignment") + "\n"
        + _error("twin/state.py", message, "assignment") + "\n"
        + _error("twin/state.py", message, "assignment") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 1


def test_unparseable_error_line_fails_closed(monkeypatch, tmp_path):
    """Adversarial A-4: an error line whose code does not match the expected
    pattern must NOT be silently ignored while the rest parses — the gate
    fails closed (exit 2) instead of PASSing with a hidden new error."""
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", "known error", "arg-type"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", "known error", "arg-type") + "\n"
        + "engine/y.py:9:9: error: Something unexpected  [MyCode]\n"))
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline)])
    assert excinfo.value.code == 2


def test_unexpected_mypy_exit_preserves_baseline(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 1, [_error("engine/x.py", "old", "arg-type")])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    before = baseline.read_text(encoding="utf-8")
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (2, "mypy: usage error\n"))
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline), "--update"])
    assert excinfo.value.code == 2
    assert baseline.read_text(encoding="utf-8") == before


def test_exit1_without_parseable_errors_fails_closed(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 1, ["mypy: internal panic\n"])
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline)])
    assert excinfo.value.code == 2
    assert not baseline.exists()


def test_exit0_with_parseable_errors_fails_closed(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 0, [_error("engine/x.py", "phantom", "arg-type")])
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline)])
    assert excinfo.value.code == 2


def test_update_never_writes_on_unexpected_exit(monkeypatch, tmp_path):
    baseline = _run(monkeypatch, tmp_path, 130, [])
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline), "--update"])
    assert excinfo.value.code == 130
    assert not baseline.exists()


def test_ratcheted_down_fingerprints_are_reported(monkeypatch, tmp_path, capsys):
    baseline = _run(monkeypatch, tmp_path, 1, [
        _error("engine/x.py", "still there", "arg-type"),
        _error("engine/y.py", "was fixed", "attr-defined"),
    ])
    mypy_gate.main(["--baseline", str(baseline), "--update"])
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (
        1, _error("engine/x.py", "still there", "arg-type") + "\n"))
    assert mypy_gate.main(["--baseline", str(baseline)]) == 0
    captured = capsys.readouterr()
    assert "no longer occur" in captured.err


def test_baseline_with_invalid_fingerprint_line_fails_closed(monkeypatch, tmp_path):
    baseline = tmp_path / "mypy-fingerprints.txt"
    baseline.write_text("not-a-fingerprint\n", encoding="utf-8")
    monkeypatch.setattr(mypy_gate, "_run_mypy", lambda: (0, ""))
    with pytest.raises(SystemExit) as excinfo:
        mypy_gate.main(["--baseline", str(baseline)])
    assert excinfo.value.code == 1
