"""Tests for scripts/ruff_ratchet_gate.py — the legacy (rule, path) ratchet.

Covers the legacy (rule, path) ratchet: the raw ``ruff check .`` CI step fails
on ~967 legacy findings, and a plain total-count ratchet would let a new
finding hide behind a removed one. The gate ratchets per (rule, path); these
tests prove, with offline stub ruff commands (no network, no real ruff run
required):

- identical findings pass;
- a NEW finding — even at an unchanged total count — fails (substitution);
- a second occurrence of a baselined (rule, path) fails (multiplicity);
- count drops pass and are reported as prunes;
- S/I/C90 entries are refused in the baseline and in --update seeds;
- an unexpected ruff exit code never seeds the baseline (fail closed);
- the seeded baseline file format round-trips.
"""
from __future__ import annotations

import sys
from pathlib import Path

from scripts import ruff_ratchet_gate


def _run(args: list[str]) -> tuple[int, str, str]:
    import io

    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = ruff_ratchet_gate.main(args)
    except SystemExit as exc:
        code = exc.code
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return int(code), out.getvalue(), err.getvalue()


def _stub(exit_code: int, *prints: str) -> list[str]:
    parts = [f"print({p!r})" for p in prints]
    parts.append(f"import sys; sys.exit({exit_code})")
    return [sys.executable, "-c", "; ".join(parts)]


def _seed(baseline: Path, lines: list[str]) -> Path:
    baseline.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return baseline


def test_passes_when_identical_to_baseline(tmp_path: Path) -> None:
    baseline = _seed(tmp_path / "b.txt", ["F401|legacy.py|2", "E712|other.py|1"])
    code, out, _ = _run([
        "--baseline", str(baseline),
        "--", *_stub(
            1,
            "legacy.py:1:1: F401 'x' imported but unused",
            "legacy.py:9:5: F401 'y' imported but unused",
            "other.py:3:7: E712 comparison to True",
        ),
    ])
    assert code == 0, out
    assert "PASS" in out


def test_new_finding_at_unchanged_total_fails(tmp_path: Path) -> None:
    """Substitution: one F401 removed, one E712 added — the total is
    unchanged but the (rule, path) pair is new, so the gate must fail."""
    baseline = _seed(tmp_path / "b.txt", ["F401|legacy.py|1"])
    code, _out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(
            1,
            "other.py:3:7: E712 comparison to True",
        ),
    ])
    assert code == 1
    assert "rose" in err
    assert "E712 other.py: 0 -> 1" in err


def test_second_occurrence_of_baselined_pair_fails(tmp_path: Path) -> None:
    baseline = _seed(tmp_path / "b.txt", ["F401|legacy.py|1"])
    code, _out, err = _run([
        "--baseline", str(baseline),
        "--", *_stub(
            1,
            "legacy.py:1:1: F401 'x' imported but unused",
            "legacy.py:2:1: F401 'y' imported but unused",
        ),
    ])
    assert code == 1
    assert "F401 legacy.py: 1 -> 2" in err


def test_count_drop_passes_and_reports_prune(tmp_path: Path) -> None:
    baseline = _seed(tmp_path / "b.txt", ["F401|legacy.py|2"])
    code, out, _ = _run([
        "--baseline", str(baseline),
        "--", *_stub(1, "legacy.py:1:1: F401 'x' imported but unused"),
    ])
    assert code == 0
    assert "improved" in out and "--update" in out


def test_baseline_refuses_reserved_codes(tmp_path: Path) -> None:
    """S/I/C90 findings belong to their own gates; a baseline containing them
    is a configuration error, never a tolerance level."""
    for reserved in ("S110", "I001", "C901"):
        baseline = _seed(tmp_path / "b.txt", [f"{reserved}|legacy.py|1"])
        code, _out, err = _run([
            "--baseline", str(baseline),
            "--", *_stub(0, "clean"),
        ])
        assert code == 1, reserved
        assert "own gates" in err


def test_update_refuses_reserved_findings(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    code, _out, err = _run([
        "--baseline", str(baseline), "--update",
        "--", *_stub(1, "engine/x.py:1:1: S110 try-except-pass"),
    ])
    assert code == 2
    assert not baseline.exists(), "a refused update must never write the baseline"


def test_update_never_writes_on_unexpected_ruff_exit(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    code, _out, err = _run([
        "--baseline", str(baseline), "--update",
        "--", *_stub(2, "configuration error"),  # ruff exit 2 = ruff failure
    ])
    assert code == 2
    assert not baseline.exists()


def test_update_seeds_sorted_baseline(tmp_path: Path) -> None:
    baseline = tmp_path / "b.txt"
    code, out, _ = _run([
        "--baseline", str(baseline), "--update",
        "--", *_stub(
            1,
            "b.py:1:1: E712 comparison to True",
            "a.py:2:1: F401 'x' imported but unused",
            "a.py:3:1: F401 'y' imported but unused",
        ),
    ])
    assert code == 0 and "seeded" in out
    text = baseline.read_text(encoding="utf-8")
    assert "E712|b.py|1" in text and "F401|a.py|2" in text
    entries = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert entries == ["E712|b.py|1", "F401|a.py|2"]  # sorted by (code, path)


def test_prune_via_update_then_pass(tmp_path: Path) -> None:
    """The deliberate prune flow: re-seed after fixing findings, then the gate
    passes with the smaller baseline."""
    baseline = _seed(tmp_path / "b.txt", ["F401|legacy.py|2"])
    code, _out, _err = _run([
        "--baseline", str(baseline), "--update",
        "--", *_stub(1, "legacy.py:1:1: F401 'x' imported but unused"),
    ])
    assert code == 0
    code, out, _ = _run([
        "--baseline", str(baseline),
        "--", *_stub(1, "legacy.py:1:1: F401 'x' imported but unused"),
    ])
    assert code == 0 and "PASS" in out
