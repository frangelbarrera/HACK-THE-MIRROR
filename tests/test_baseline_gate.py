"""Unit tests for scripts/baseline_gate.py.

Covers the contract required by the quality gates: the literal ``--``
separator, regex counting, the baseline ratchet semantics (regression /
equality / improvement), missing baseline, corrupt baseline, invalid regex,
command not found, unexpected exit code, and the ``--update`` path.
"""
from __future__ import annotations

import sys
from pathlib import Path

from scripts import baseline_gate


def _run(args: list[str]) -> tuple[int, str, str]:
    """Run baseline_gate.main with captured stdout/stderr."""
    import io

    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = baseline_gate.main(args)
    except SystemExit as exc:
        code = exc.code
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return int(code), out.getvalue(), err.getvalue()


def test_pass_when_count_equals_baseline(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("2\n")
    # A command that prints two matching lines and exits 1 (finding exit code).
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c",
        "print('FIND one'); print('FIND two')",
    ])
    assert code == 0
    assert "PASS" in err


def test_fail_on_regression_above_baseline(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c",
        "print('FIND one'); print('FIND two')",
    ])
    assert code == 1
    assert "exceed baseline 1" in err


def test_pass_with_hardening_note_when_below_baseline(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("5\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c",
        "print('FIND one')",
    ])
    assert code == 0
    assert "Harden" in err


def test_missing_baseline_fails(tmp_path: Path) -> None:
    code, out, err = _run([
        "--baseline", str(tmp_path / "absent.txt"),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c", "print('FIND')",
    ])
    assert code == 1
    assert "not found" in err


def test_corrupt_baseline_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("not-a-number\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c", "print('FIND')",
    ])
    assert code == 1
    assert "non-integer" in err


def test_invalid_regex_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "(unclosed",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c", "print('x')",
    ])
    assert code == 2
    assert "invalid regex" in err


def test_command_not_found_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", "this-command-does-not-exist-xyz",
    ])
    assert code == 127
    assert "not found" in err


def test_unexpected_exit_code_fails(tmp_path: Path) -> None:
    """An exit code that is neither 0 nor finding-exit-code is an execution error."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c", "import sys; sys.exit(42)",
    ])
    assert code == 42
    assert "unexpected code 42" in err


def test_finding_exit_code_with_zero_matches_fails(tmp_path: Path) -> None:
    """Exit code 1 with no matching lines is ambiguous and must fail."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c", "print('no match here'); import sys; sys.exit(1)",
    ])
    assert code == 1
    assert "no lines matched" in err


def test_update_writes_measured_count(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--update",
        "--", sys.executable, "-c",
        "print('FIND one'); print('FIND two'); print('FIND three')",
    ])
    assert code == 0
    assert baseline.read_text().strip() == "3"


def test_update_rejects_unexpected_exit_code(tmp_path: Path) -> None:
    """--update with an unexpected exit code (e.g. 42) must NOT write the
    baseline: a real command failure can never become a valid update."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("5\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--update",
        "--", sys.executable, "-c", "import sys; sys.exit(42)",
    ])
    assert code == 42
    assert "unexpected code 42" in err
    assert "NOT updated" in err
    # The baseline must be untouched.
    assert baseline.read_text().strip() == "5"


def test_update_rejects_finding_exit_code_with_zero_matches(tmp_path: Path) -> None:
    """--update when the command exits with the finding code but no line
    matches the pattern is ambiguous (configuration/output-format error) and
    must NOT seed a zero baseline."""
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--update",
        "--", sys.executable, "-c",
        "print('no match here'); import sys; sys.exit(1)",
    ])
    assert code == 1
    assert "no lines matched" in err
    assert "NOT updated" in err
    assert not baseline.exists()


def test_finding_exit_code_with_matching_findings_passes(tmp_path: Path) -> None:
    """A real command that exits 1 AND emits matching findings is the normal
    ruff/mypy case: the gate must PASS when the count is at or below the
    baseline (not be confused with an execution error)."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("2\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c",
        "print('FIND one'); print('FIND two'); import sys; sys.exit(1)",
    ])
    assert code == 0
    assert "PASS" in err


def test_stdout_stderr_not_fused_without_trailing_newline(tmp_path: Path) -> None:
    """stdout ending without a newline must not merge its last line with the
    first stderr line when counting matches. Here stdout prints a matching
    line with no trailing newline and stderr prints a non-matching line; the
    count must be exactly 1 (not 0, not 2)."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--", sys.executable, "-c",
        "import sys; sys.stdout.write('FIND one'); sys.stderr.write('noise line\\n')",
    ])
    assert code == 0
    assert "PASS" in err


def test_missing_separator_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "ruff", "check", ".",
    ])
    assert code == 2
    assert "separator" in err


def test_empty_command_after_separator_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--pattern", "FIND",
        "--finding-exit-code", "1",
        "--",
    ])
    assert code == 2
    assert "no external command" in err
