"""Tests for scripts/ruff_si_gate.py — the zero-tolerance S/I gate.

Covers the adversarial substitution case (Subagent 5 #1): a new S finding must
NOT hide behind a removed C901 finding. The gate counts ONLY S/I rules
(excludes C90), so a new S finding increases the S/I count independently of the
C90 ratchet.

Also covers the fail-open fix: exit code 1 with zero matched S/I findings is a
command/format failure, not a clean result. The gate must refuse to update the
baseline in that case.
"""
from __future__ import annotations

import sys
from pathlib import Path

from scripts import ruff_si_gate


def _run(args: list[str]) -> tuple[int, str, str]:
    import io

    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = ruff_si_gate.main(args)
    except SystemExit as exc:
        code = exc.code
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return int(code), out.getvalue(), err.getvalue()


def _stub(exit_code: int, *prints: str) -> list[str]:
    """Build a `python -c` stub that prints the given lines then exits with
    exit_code. This simulates ruff's behaviour: exit 0 when clean, exit 1 when
    findings are present."""
    parts = [f"print({p!r})" for p in prints]
    parts.append(f"import sys; sys.exit({exit_code})")
    return [sys.executable, "-c", "; ".join(parts)]


def test_passes_when_zero_si_findings(tmp_path: Path) -> None:
    """A clean repo (0 S/I findings, exit 0) passes against a 0 baseline."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(0, "no findings here"),
    ])
    assert code == 0
    assert "PASS" in err


def test_fails_on_new_si_finding(tmp_path: Path) -> None:
    """A new S finding (S605) must FAIL the gate against a 0 baseline, even
    though the command also emits a C901 (which the gate deliberately ignores).
    This is the substitution attack: a pure count ratchet on S/I/C90 would
    see count stay the same (1 C901 removed, 1 S605 added), but this gate
    catches the new S finding independently."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    # ruff exits 1 when findings are present.
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(1,
                     "tests/x.py:1:1: S605 Starting a process with a shell",
                     "scripts/y.py:2:1: C901 too complex"),
    ])
    assert code == 1
    assert "S/I findings exceed baseline 0" in err
    assert "delta +1" in err


def test_ignores_c90_findings(tmp_path: Path) -> None:
    """C901 findings must NOT count toward the S/I gate (they are tracked by
    the separate ruff-security-baseline.txt ratchet). A C901-only output must
    PASS against a 0 S/I baseline — BUT only when the command exits 0. A real
    ruff invocation that reports a C901 exits 1 (it is a finding); the gate
    would then fail-open if C901 were the only finding. This test therefore
    uses exit 0 (clean lint with a C901-shaped informational line, e.g. a
    debug echo) to confirm C901 lines are not counted as S/I."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(0, "scripts/y.py:2:1: C901 too complex (62 > 10)"),
    ])
    assert code == 0


def test_update_refuses_nonzero_si_findings(tmp_path: Path) -> None:
    """Zero-tolerance policy: --update must NEVER write a nonzero S/I count.

    The previous behaviour wrote the measured count (this test asserted the
    baseline became "2"), which allowed real security findings to be baselined
    forever. --update now refuses and preserves/does not create the baseline."""
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--baseline", str(baseline),
        "--update",
        "--", *_stub(1,
                     "tests/x.py:1:1: S605 shell",
                     "tests/x.py:2:1: S104 bind",
                     "scripts/y.py:3:1: C901 complex"),
    ])
    assert code == 2
    assert "refusing to update" in err
    assert "zero-tolerance" in err
    assert not baseline.exists()


def test_update_refuses_nonzero_si_findings_preserving_existing_baseline(tmp_path: Path) -> None:
    """--update with S/I findings leaves an existing (0) baseline untouched."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--update",
        "--", *_stub(1, "tests/x.py:1:1: I001 un-sorted import"),
    ])
    assert code == 2
    assert baseline.read_text().strip() == "0"


def test_update_writes_zero_for_clean_run(tmp_path: Path) -> None:
    """A genuinely clean run (exit 0, zero S/I findings) may write baseline 0."""
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--baseline", str(baseline),
        "--update",
        "--", *_stub(0, "All checks passed!"),
    ])
    assert code == 0
    assert baseline.read_text().strip() == "0"


def test_nonzero_baseline_file_is_a_configuration_error(tmp_path: Path) -> None:
    """A committed S/I baseline above zero violates the zero-tolerance policy.

    The baseline exists only to prove the measured count is zero; a stored
    nonzero value would let security findings pass forever, so the gate
    fails closed (exit 2) even when the current run itself is clean."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("2\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(0, "clean"),
    ])
    assert code == 2
    assert "zero-tolerance" in err


def test_update_rejects_unexpected_exit_code(tmp_path: Path) -> None:
    """--update with an unexpected exit code (42) must NOT write the baseline."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("5\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--update",
        "--", *_stub(42),
    ])
    assert code == 42
    assert "unexpected code 42" in err
    assert baseline.read_text().strip() == "5"


# --- fail-open adversarial cases (Block C) ----------------------------------


def test_exit1_with_zero_findings_fails_and_preserves_baseline(tmp_path: Path) -> None:
    """Exit 1 + zero S/I findings is a command/format failure, NOT a clean run.
    The gate must fail and must NOT update the baseline. This is the core
    fail-open that Block C closes: previously a misconfigured ruff (exit 1,
    no recognised finding) would silently seed the baseline at 0."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(1, "error: could not read pyproject.toml: invalid syntax"),
    ])
    assert code == 2
    assert "NO S/I finding matched" in err or "exit" in err.lower()
    # baseline untouched
    assert baseline.read_text().strip() == "0"


def test_update_exit1_with_zero_findings_refuses_to_write(tmp_path: Path) -> None:
    """--update with exit 1 + zero findings must refuse to write a 0 baseline.
    A real config error must not be persisted as 'baseline 0'."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("3\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--update",
        "--", *_stub(1, "ruff: unknown option --bogus"),
    ])
    assert code == 2
    assert "NOT updated" in err
    # baseline untouched
    assert baseline.read_text().strip() == "3"


def test_exit0_with_findings_disagreement_fails(tmp_path: Path) -> None:
    """Exit 0 + matched findings is also an inconsistency (command claims clean
    but the parser saw findings). Fail-closed."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(0, "tests/x.py:1:1: S605 shell"),
    ])
    assert code == 2
    assert "disagree" in err or "misconfigured" in err


def test_exit1_with_only_c90_fails_open_guard(tmp_path: Path) -> None:
    """Exit 1 with ONLY a C901 finding (no S/I) must now FAIL: the command
    reported a finding and exited 1, but no S/I matched. Previously this was
    accepted (C90 ignored, exit 1 tolerated, count 0 = pass). Now it fails
    because exit-1-without-S/I is treated as a command failure. This forces
    the C90 ratchet to be the single owner of C901."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(1, "scripts/y.py:2:1: C901 too complex (62 > 10)"),
    ])
    assert code == 2
    assert "NOT updated" in err or "NO S/I" in err


def test_other_exit_codes_fail(tmp_path: Path) -> None:
    """Exit codes other than 0 or the configured finding code always fail."""
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "--finding-exit-code", "1",
        "--", *_stub(130),  # SIGINT-like
    ])
    assert code == 130


def test_missing_separator_fails(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run([
        "--baseline", str(baseline),
        "ruff", "check", ".",
    ])
    assert code == 2
    assert "missing '--'" in err


def test_missing_baseline_fails(tmp_path: Path) -> None:
    code, out, err = _run([
        "--baseline", str(tmp_path / "absent.txt"),
        "--", *_stub(0, "x"),
    ])
    assert code == 1
    assert "not found" in err
