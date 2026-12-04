#!/usr/bin/env python3
"""Zero-tolerance gate for Ruff security/import (S/I) findings.

The ``quality/ruff-security-baseline.txt`` ratchet counts S/I/C90 findings
together. A pure count cannot detect *substitution*: a new S finding can hide
behind a removed C901 (the adversarial audit proved this). This gate closes
that hole by counting ONLY the S and I rules (excluding C90 complexity) and
requiring the count to stay at zero. The C90 complexity debt is tracked
separately and may ratchet, but security/import findings must never appear
without an explicit per-line ``# noqa`` with a concrete justification.

Usage::

    python -m scripts.ruff_si_gate \\
        --baseline quality/ruff-si-baseline.txt \\
        -- ruff check --select S,I --output-format=concise .

Exit 0 if the S/I count equals the baseline (expected 0); exit 1 on regression.

Zero-tolerance update policy (2026-11 hardening): ``--update`` refuses to
write any measured S/I count above 0, and a baseline file containing a value
above 0 is a configuration error (exit 2). The baseline may only ever
contain ``0``; security findings are fixed or individually annotated, never
baselined.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


def _fail(msg: str, code: int = 2) -> None:
    print(f"ruff_si_gate: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _read_baseline(path: Path) -> int:
    if not path.is_file():
        _fail(
            f"baseline file not found: {path}. Run with --update after "
            "reviewing the findings to create it.",
            code=1,
        )
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        _fail(f"baseline file {path} is empty; run with --update", code=1)
    try:
        value = int(raw)
    except ValueError:
        _fail(f"baseline file {path} contains a non-integer value: {raw!r}", code=1)
    if value < 0:
        _fail(f"baseline file {path} contains a negative value: {value}", code=1)
    if value > 0:
        # Zero-tolerance policy (2026-11 hardening): the S/I baseline exists
        # only so the gate can prove it measured zero. A committed baseline
        # above zero would let security/import findings pass forever, so any
        # nonzero value is a configuration error, not a tolerance level.
        _fail(
            f"baseline file {path} contains {value}, but the S/I baseline is "
            "zero-tolerance: security/import findings must be fixed or "
            "annotated with a per-line `# noqa: Sxxx` + justification, never "
            "baselined. Restore the baseline to 0.",
            code=2,
        )
    return value


def _write_baseline(path: Path, value: int) -> None:
    if value != 0:
        # Defence in depth: even if a caller bypasses the --update check,
        # a nonzero S/I baseline must never reach disk.
        _fail(
            f"refusing to write baseline {value}: the S/I baseline is "
            "zero-tolerance and may only ever contain 0",
            code=2,
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{value}\n", encoding="utf-8")


# Matches ruff concise lines like ``path:line:col: S605 message`` or
# ``path:line:col: I001 message``. Excludes C901 (complexity) which is tracked
# by the separate ruff-security-baseline.txt ratchet.
_SI_PATTERN = re.compile(r"\.py:[0-9]+:[0-9]+: (S[0-9]+|I[0-9]+)")


def _run_command(cmd: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(  # noqa: S603 - argv is the caller-provided lint command; no shell
            cmd, capture_output=True, text=True, check=False
        )
    except FileNotFoundError:
        _fail(f"command not found: {cmd[0]!r}", code=127)
    except PermissionError:
        _fail(f"command not executable: {cmd[0]!r}", code=126)
    output = proc.stdout
    if not output.endswith("\n") and proc.stderr:
        output = output + "\n" + proc.stderr
    elif proc.stderr:
        output = output + proc.stderr
    return proc.returncode, output


def _count_si_findings(output: str) -> int:
    """Count lines that are S or I findings (exclude C901)."""
    count = 0
    for line in output.splitlines():
        if _SI_PATTERN.search(line):
            count += 1
    return count


def _split_argv(argv: list[str]) -> tuple[list[str], list[str]]:
    argv = list(argv)
    if "--" not in argv:
        _fail(
            "missing '--' separator before the external command. "
            "Usage: ruff_si_gate --baseline FILE [--update] -- CMD [ARGS...]"
        )
    idx = argv.index("--")
    own, cmd = argv[:idx], argv[idx + 1:]
    if not cmd:
        _fail("no external command found after '--' separator")
    return own, cmd


def main(argv: list[str] | None = None) -> int:
    # Split the literal `--` BEFORE argparse so argparse does not consume it
    # as a terminator and lose the external command.
    raw = list(sys.argv[1:] if argv is None else argv)
    own_args, cmd = _split_argv(raw)
    parser = argparse.ArgumentParser(
        prog="ruff_si_gate",
        description=(
            "Zero-tolerance gate for Ruff S/I findings (excludes C90). "
            "Prevents substitution: a new security finding cannot hide "
            "behind a removed complexity finding."
        ),
    )
    parser.add_argument("--baseline", required=True, type=Path, help="S/I count baseline file.")
    parser.add_argument("--update", action="store_true", help="Write the measured count and exit 0.")
    parser.add_argument(
        "--finding-exit-code", type=int, default=1, help="Exit code ruff uses for findings."
    )
    args = parser.parse_args(own_args)

    return_code, output = _run_command(cmd)
    if output:
        sys.stdout.write(output)
        if not output.endswith("\n"):
            sys.stdout.write("\n")

    count = _count_si_findings(output)

    # Strict exit-code / finding-count invariant. The gate is fail-closed: a
    # ruff invocation that exits with the findings code (default 1) MUST be
    # accompanied by at least one S/I finding recognised by the pattern. An
    # exit-1 with zero matched findings is a configuration error, a format
    # change, or a partial output (truncated stderr) — never a clean result.
    # Accepting it would silently seed the baseline at 0 and let real findings
    # through on the next run. See test_ruff_si_gate.py::test_*_exit1_*.
    if return_code == 0:
        if count != 0:
            _fail(
                f"command exited 0 but {count} S/I finding(s) were parsed from "
                "its output (exit code and finding count disagree; the command "
                "may be misconfigured). The baseline was NOT updated.",
                code=2,
            )
    elif return_code == args.finding_exit_code:
        if count == 0:
            _fail(
                f"command exited {return_code} (findings code) but NO S/I "
                "finding matched the expected pattern. This is a command, "
                "configuration or output-format failure — not a clean run. "
                "The baseline was NOT updated. Inspect the command output above.",
                code=2,
            )
    else:
        _fail(
            f"command {' '.join(cmd)!r} exited with unexpected code {return_code} "
            f"(expected 0 or {args.finding_exit_code}). The baseline was NOT updated.",
            code=return_code or 1,
        )

    if args.update:
        if count > 0:
            # Zero-tolerance policy (2026-11 hardening): --update may never
            # seed the baseline with S/I findings. A nonzero result here
            # means real security/import findings exist; they must be fixed
            # or individually annotated, not baselined.
            _fail(
                f"refusing to update {args.baseline}: {count} S/I finding(s) "
                "measured. The S/I baseline is zero-tolerance — fix the "
                "findings above or annotate each with a per-line "
                "`# noqa: Sxxx` + concrete justification. The baseline was "
                "NOT updated.",
                code=2,
            )
        _write_baseline(args.baseline, count)
        print(
            f"ruff_si_gate: updated {args.baseline} to {count} "
            "(review the findings above before committing).",
            file=sys.stderr,
        )
        return 0

    baseline = _read_baseline(args.baseline)
    if count > baseline:
        print(
            f"ruff_si_gate: FAIL — {count} S/I findings exceed baseline {baseline} "
            f"(delta +{count - baseline}). A new security/import finding appeared; "
            "fix it or annotate with a per-line `# noqa: Sxxx` + justification.",
            file=sys.stderr,
        )
        return 1
    if count < baseline:
        print(
            f"ruff_si_gate: Harden — {count} S/I findings below baseline {baseline} "
            f"(delta {count - baseline}); lower the baseline.",
            file=sys.stderr,
        )
        return 0
    print(f"ruff_si_gate: PASS — {count} S/I findings match baseline {baseline}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
