#!/usr/bin/env python3
"""Fingerprinted mypy gate: blocks net-NEW type errors, not just count rises.

The count ratchet (``quality/mypy-baseline.txt`` via ``scripts.baseline_gate``)
cannot detect substitution: a new error in a security-critical module can hide
behind a fixed error elsewhere at the same count, and a plain count is fragile
across mypy version bumps (the 262 -> 270 drift when the pinned toolchain moved
to mypy 2.4.1 happened without a single code change).

Fingerprint identity (second-round hardening, 2026-11-27)
---------------------------------------------------------

An earlier design note rejected fingerprints because ``file:line:col``
identifiers drift under innocent edits. This gate avoids that: a fingerprint
is ``path|error-code|message`` with NO line/column, so innocent edits that
only move code do not change identity.

The message part is kept VERBATIM (only internal whitespace is collapsed).
The first-round implementation additionally normalised every quoted string to
``"…"`` and every digit to ``N``; the independent review showed that this can
hide substitution — ``Argument 1 to "a" has incompatible type "int";
expected "str"`` and ``Argument 2 to "b" has incompatible type "str";
expected "int"`` collapse to the same fingerprint even though they name
different arguments, callees and types. Quoted identifiers and numeric
message content are exactly the semantically relevant identifiers mypy uses,
so they are now significant: replacing one error with another fails the gate
even at an unchanged total count. The trade-off is explicit and accepted: a
message change is treated as a new error and must be reviewed, which is the
conservative direction for a security gate.

Multiplicity (second-round hardening)
-------------------------------------

Occurrences are counted as a multiset (``collections.Counter``), not a set.
The first-round implementation collapsed duplicate fingerprints, so a second
occurrence of an already-baselined error (e.g. the same error twice in one
module) passed silently. Now ``current - baseline`` is a multiset difference:
two identical errors against a baseline holding one fail the gate with the
extra occurrence reported, while a count drop is reported as a ratchet-down
so the baseline can be pruned deliberately.

Usage::

    python -m scripts.mypy_gate --baseline quality/mypy-fingerprints-baseline.txt
    python -m scripts.mypy_gate --baseline ... --update   # re-seed after review

Exit 0 when no new fingerprint appears; exit 1 when a new fingerprint appears;
exit 2 on gate/mypy configuration failure (the baseline is never written then).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# Mirrors the CI mypy step and [tool.mypy].files.
MYPY_TARGETS = ("engine", "twin", "knowledge", "integrations", "ui", "scripts", "intel")

_ERROR_LINE = re.compile(r"^(.+?):\d+(?::\d+)?: error: (.+?)\s+\[([a-z0-9_-]+)\]$")


def _fail(msg: str, code: int = 2) -> None:
    print(f"mypy_gate: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _normalise_message(message: str) -> str:
    """Collapse internal whitespace only; quoted and numeric content stays verbatim.

    mypy's messages carry the semantically relevant identifiers inside quotes
    (type names, attribute names, module names) and as digits (argument
    indices, numeric type parameters). Masking them would let one error be
    substituted for another at the same fingerprint, so they are preserved.
    """
    return " ".join(message.split())


def _fingerprint(line: str) -> str | None:
    match = _ERROR_LINE.match(line.strip())
    if match is None:
        return None
    path, message, code = match.groups()
    return f"{path}|{code}|{_normalise_message(message)}"


def _run_mypy() -> tuple[int, str]:
    cmd = [sys.executable, "-m", "mypy", "--show-error-codes", *MYPY_TARGETS]
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, repo-local tool
            cmd, capture_output=True, text=True, check=False
        )
    except (FileNotFoundError, PermissionError) as exc:
        _fail(f"cannot execute mypy: {type(exc).__name__}", code=127)
    output = proc.stdout
    if proc.stderr:
        output = output + ("\n" if output else "") + proc.stderr
    return proc.returncode, output


def _fingerprints_from_output(output: str) -> Counter[str]:
    """Parse every error line into the fingerprint multiset (multiplicity kept)."""
    found: Counter[str] = Counter()
    for line in output.splitlines():
        fingerprint = _fingerprint(line)
        if fingerprint is not None:
            found[fingerprint] += 1
    return found


def _read_baseline(path: Path) -> Counter[str]:
    if not path.is_file():
        _fail(
            f"baseline file not found: {path}. Re-seed it with --update after "
            "reviewing the errors.",
            code=1,
        )
    entries: Counter[str] = Counter()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Only path and code are separated by "|"; the verbatim message MAY
        # itself contain "|" (e.g. union types like "str | None"), so the
        # third field is split with maxsplit and may hold further pipes.
        parts = line.split("|", 2)
        if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
            _fail(f"baseline file {path} line {line_number} is not a valid fingerprint", code=1)
        # Duplicate lines are meaningful: they record repeated occurrences of
        # the same error and must keep their multiplicity.
        entries[line] += 1
    return entries


def _write_baseline(path: Path, fingerprints: Counter[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# mypy fingerprint baseline — one path|code|verbatim-message per line.\n"
        "# Seeded by `python -m scripts.mypy_gate --update` after review; the gate\n"
        "# fails when a fingerprint NOT in this file appears (net-new type error)\n"
        "# or when an error occurs MORE times than its recorded multiplicity.\n"
        "# Repeated identical lines are deliberate: they are the recorded\n"
        "# occurrences of a fingerprint that appears several times.\n"
    )
    body = "".join(
        f"{entry}\n" * count for entry, count in sorted(fingerprints.items())
    )
    path.write_text(header + body, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mypy_gate",
        description="Fail when mypy reports an error fingerprint absent from the baseline.",
    )
    parser.add_argument("--baseline", required=True, type=Path, help="fingerprint baseline file")
    parser.add_argument("--update", action="store_true",
                        help="re-seed the baseline from the current run (review first)")
    args = parser.parse_args(argv)

    return_code, output = _run_mypy()
    if output:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    if return_code not in (0, 1):
        # Exit 2 = mypy configuration/usage error: never a clean result and
        # never a baseline update.
        _fail(
            f"mypy exited with unexpected code {return_code} (expected 0 or 1); "
            "the baseline was NOT updated.",
            code=return_code or 2,
        )
    fingerprints = _fingerprints_from_output(output)
    if return_code == 1 and not fingerprints:
        _fail(
            "mypy exited 1 (findings code) but no error line matched the "
            "expected format — a configuration or output-format failure, not "
            "a clean run. The baseline was NOT updated.",
            code=2,
        )
    if return_code == 0 and fingerprints:
        _fail(
            f"mypy exited 0 but {sum(fingerprints.values())} error fingerprint "
            "occurrence(s) were parsed from its output (exit code and findings "
            "disagree); the baseline was NOT updated.",
            code=2,
        )
    # Fail-closed on PARTIAL parsing (second-round adversarial A-4): a line
    # carrying " error: " that did not yield a fingerprint would otherwise be
    # ignored silently while the rest of the run compares cleanly, hiding a
    # net-new error behind an unparsed line (e.g. an unknown error code).
    raw_error_lines = sum(1 for line in output.splitlines() if " error: " in line)
    if raw_error_lines > sum(fingerprints.values()):
        _fail(
            f"mypy emitted {raw_error_lines} error line(s) but only "
            f"{sum(fingerprints.values())} matched the expected "
            "'path:line[:col]: error: message [code]' format — unparsed error "
            "lines cannot be baselined. The baseline was NOT updated.",
            code=2,
        )

    if args.update:
        _write_baseline(args.baseline, fingerprints)
        print(
            f"mypy_gate: seeded {args.baseline} with "
            f"{sum(fingerprints.values())} fingerprint occurrence(s) "
            f"({len(fingerprints)} distinct) — review the errors above before "
            "committing.",
            file=sys.stderr,
        )
        return 0

    baseline = _read_baseline(args.baseline)
    new_errors = fingerprints - baseline
    if new_errors:
        total_new = sum(new_errors.values())
        print(
            f"mypy_gate: FAIL — {total_new} new mypy error occurrence(s) not in "
            "the baseline:",
            file=sys.stderr,
        )
        for entry, count in sorted(new_errors.items()):
            suffix = f" (x{count})" if count > 1 else ""
            print(f"  {entry}{suffix}", file=sys.stderr)
        return 1
    ratcheted = baseline - fingerprints
    if ratcheted:
        print(
            f"mypy_gate: PASS — no new mypy errors; "
            f"{sum(ratcheted.values())} baseline fingerprint occurrence(s) "
            "no longer occur — prune them from the baseline.",
            file=sys.stderr,
        )
        return 0
    print(
        f"mypy_gate: PASS — {sum(fingerprints.values())} fingerprint "
        "occurrence(s), identical to the baseline.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
