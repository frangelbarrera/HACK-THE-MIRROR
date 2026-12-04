#!/usr/bin/env python3
"""Generic baseline gate for ratcheting lint/type findings.

Runs an external command, counts stdout+stderr lines matching a regex, and
compares the count against an integer baseline file. Designed for tools
(ruff, mypy) that exit non-zero when they find issues, while still allowing
the gate to distinguish "expected findings" from genuine execution errors.

Usage::

    python -m scripts.baseline_gate \\
        --baseline quality/ruff-security-baseline.txt \\
        --pattern ':[SC][0-9]+|:I[0-9]+|:C90' \\
        --finding-exit-code 1 \\
        -- ruff check --select S,I,C90 .

The literal ``--`` separator splits the wrapper's own arguments from the
external command. The external command is preserved verbatim (flags, order,
quoting) and executed without an intermediate shell.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Sequence


def _split_argv(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split ``argv`` at the first literal ``--`` separator.

    Arguments before ``--`` belong to the wrapper; arguments after ``--`` are
    the external command, preserved verbatim. Raises ``SystemExit`` if the
    separator is missing or if no external command follows it.
    """
    argv = list(argv)
    if "--" not in argv:
        _fail(
            "missing '--' separator before the external command. "
            "Usage: baseline_gate --baseline FILE --pattern REGEX "
            "[--finding-exit-code N] [--update] -- CMD [ARGS...]"
        )
    idx = argv.index("--")
    own, cmd = argv[:idx], argv[idx + 1 :]
    if not cmd:
        _fail("no external command found after '--' separator")
    return own, cmd


def _fail(msg: str, code: int = 2) -> None:
    print(f"baseline_gate: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _read_baseline(path: Path) -> int:
    """Read and validate the integer baseline from ``path``.

    A missing baseline is a hard failure that tells the user to run with
    ``--update`` after reviewing the findings. A corrupt baseline (non-integer,
    negative, empty) is also a hard failure.
    """
    if not path.is_file():
        _fail(
            f"baseline file not found: {path}. Run with --update after "
            "reviewing the findings to create it.",
            code=1,
        )
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        _fail(f"baseline file {path} is empty; run with --update to regenerate", code=1)
    try:
        value = int(raw)
    except ValueError:
        _fail(
            f"baseline file {path} contains a non-integer value: {raw!r}",
            code=1,
        )
    if value < 0:
        _fail(f"baseline file {path} contains a negative value: {value}", code=1)
    return value


def _write_baseline(path: Path, value: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{value}\n", encoding="utf-8")


def _run_command(cmd: list[str]) -> tuple[int, str, str]:
    """Run ``cmd`` without a shell and capture stdout and stderr separately.

    Returns ``(returncode, stdout, stderr)``. The caller is responsible for
    joining them for display with a newline boundary so the last line of stdout
    is never concatenated with the first line of stderr.
    """
    try:
        proc = subprocess.run(  # noqa: S603 - argv is the caller-provided lint command; no shell, fixed wrapper semantics
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        _fail(f"command not found: {cmd[0]!r}", code=127)
    except PermissionError:
        _fail(f"command not executable: {cmd[0]!r}", code=126)
    return proc.returncode, proc.stdout, proc.stderr


def _join_output(stdout: str, stderr: str) -> str:
    """Combine stdout and stderr with a guaranteed newline boundary.

    A bare ``stdout + stderr`` concatenation merges the last stdout line with
    the first stderr line when stdout does not end in a newline, which would
    corrupt per-line regex counting. Always insert a separator between them
    (and avoid a doubled blank line when both already end in newlines).
    """
    if not stdout:
        return stderr
    if not stderr:
        return stdout
    if stdout.endswith("\n"):
        return stdout + stderr
    return stdout + "\n" + stderr


def _count_matches(pattern: re.Pattern[str], output: str) -> int:
    """Count lines of ``output`` that contain a match for ``pattern``."""
    return sum(1 for line in output.splitlines() if pattern.search(line))


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    own, cmd = _split_argv(argv)

    parser = argparse.ArgumentParser(
        prog="baseline_gate",
        description=(
            "Run a command, count regex-matching lines, and ratchet against "
            "an integer baseline."
        ),
        add_help=True,
    )
    parser.add_argument(
        "--baseline",
        required=True,
        type=Path,
        help="Path to the integer baseline file.",
    )
    parser.add_argument(
        "--pattern",
        required=True,
        help="Regex applied per line to count findings.",
    )
    parser.add_argument(
        "--finding-exit-code",
        type=int,
        default=1,
        help=(
            "Exit code the external command returns when it finds findings "
            "(default: 1). Any other non-zero exit code is treated as an "
            "execution error."
        ),
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Write the measured count to the baseline file and exit 0.",
    )
    args = parser.parse_args(own)

    try:
        pattern = re.compile(args.pattern)
    except re.error as exc:
        _fail(f"invalid regex pattern {args.pattern!r}: {exc}", code=2)

    return_code, stdout, stderr = _run_command(cmd)
    output = _join_output(stdout, stderr)
    # Re-emit combined output so the user sees the tool's findings verbatim.
    # stdout and stderr are echoed in order with a newline boundary so a
    # trailing-stdout line is never fused with the first stderr line.
    if output:
        sys.stdout.write(output)
        if not output.endswith("\n"):
            sys.stdout.write("\n")

    count = _count_matches(pattern, output)

    # Distinguish "tool found issues" from genuine execution errors. This check
    # runs BEFORE --update so a real command failure (e.g. exit 42, or the
    # finding exit code with zero matches) can never be persisted as a valid
    # baseline. Only 0 and the configured finding-exit-code are acceptable.
    if return_code not in (0, args.finding_exit_code):
        _fail(
            f"command {' '.join(cmd)!r} exited with unexpected code "
            f"{return_code} (expected 0 or {args.finding_exit_code}). "
            "This is an execution error, not a baseline decision; the "
            "baseline was NOT updated.",
            code=return_code or 1,
        )

    # An exit code of finding-exit-code with zero matching lines is ambiguous:
    # the tool may have failed to configure itself, or its output format may
    # have changed. This is rejected before --update so it cannot seed a zero
    # baseline from a broken run.
    if return_code == args.finding_exit_code and count == 0:
        _fail(
            f"command exited with {args.finding_exit_code} but no lines matched "
            f"the pattern {args.pattern!r}. This is likely a configuration or "
            "output-format error, not a clean result; the baseline was NOT "
            "updated.",
            code=args.finding_exit_code,
        )

    if args.update:
        # Only reached after the command exited cleanly (0) or with the
        # expected finding exit code AND produced at least one matching line
        # (or exited 0 with zero findings, which legitimately lowers the
        # baseline to 0).
        _write_baseline(args.baseline, count)
        print(
            f"baseline_gate: updated {args.baseline} to {count} "
            f"(review the findings above before committing).",
            file=sys.stderr,
        )
        return 0

    baseline = _read_baseline(args.baseline)

    if count > baseline:
        print(
            f"baseline_gate: FAIL — {count} findings exceed baseline "
            f"{baseline} (delta +{count - baseline}).",
            file=sys.stderr,
        )
        return 1
    if count < baseline:
        print(
            f"baseline_gate: PASS — {count} findings are below baseline "
            f"{baseline} (delta {count - baseline}). Harden the baseline by "
            f"running with --update after reviewing the findings.",
            file=sys.stderr,
        )
        return 0
    print(
        f"baseline_gate: PASS — {count} findings match baseline {baseline}.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
