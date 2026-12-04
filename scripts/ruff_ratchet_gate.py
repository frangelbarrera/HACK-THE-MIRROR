#!/usr/bin/env python3
"""Per-(rule, path) ratchet gate for the legacy Ruff findings (E/F/W/B).

``ruff check .`` on the
default rule set (E, F, W, B minus E501) reports ~967 legacy findings across
long-lived modules; an unconditional ``ruff check .`` CI step therefore fails
on every run, and a plain total-count ratchet would let a new finding hide
behind a removed one (the substitution hole the S/I gates already closed for
security rules). This gate ratchets the legacy debt per (rule code, path):

- the baseline ``quality/ruff-legacy-baseline.txt`` records ``CODE|path|count``
  lines measured on the reviewed tree;
- any (rule, path) pair whose count RISES fails the build (exit 1), so no new
  finding — and no additional occurrence in an already-baselined file — can
  pass;
- a count drop is reported as a prune so the baseline can be ratcheted down
  deliberately with ``--update`` (never silently rewritten);
- the S/I rules are NOT accepted here at any count: the zero-tolerance
  ``scripts.ruff_si_gate`` stays authoritative, and this gate refuses to run
  against a baseline containing S/I/C90 entries (they belong to their own
  gates).

Usage::

    python -m scripts.ruff_ratchet_gate \\
        --baseline quality/ruff-legacy-baseline.txt \\
        -- ruff check --output-format=concise .
    python -m scripts.ruff_ratchet_gate --baseline ... --update  # re-seed after review

Exit 0 when no (rule, path) count increased; exit 1 on regression; exit 2 on
gate/ruff configuration failure (the baseline is never written then).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# Security/import/complexity findings belong to the dedicated gates
# (scripts.ruff_si_gate, quality/ruff-security-baseline.txt via
# scripts.baseline_gate); this legacy ratchet never tolerates them.
RESERVED_CODES = ("S", "I", "C90")

_FINDING = re.compile(r"^(.+?):(\d+):(\d+): ([A-Z]+[0-9]+(?:\([A-Z0-9]+\))?) (.*)$")


def _fail(msg: str, code: int = 2) -> None:
    print(f"ruff_ratchet_gate: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _parse_findings(output: str) -> Counter:
    """Parse concise ruff output into a {(code, path): count} multiset."""
    counts: Counter = Counter()
    for line in output.splitlines():
        match = _FINDING.match(line.strip())
        if match is None:
            continue
        path, _line, _col, code, _message = match.groups()
        counts[(code, path)] += 1
    return counts


def _is_reserved(code: str) -> bool:
    return code == "C90" or code.startswith("C90") or code[:1] in ("S", "I")


def _read_baseline(path: Path) -> Counter:
    if not path.is_file():
        _fail(
            f"baseline file not found: {path}. Run with --update after reviewing "
            "the findings to create it.",
            code=1,
        )
    baseline: Counter = Counter()
    for line_number, raw in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) != 3:
            _fail(
                f"baseline file {path} line {line_number} is not CODE|path|count",
                code=1,
            )
        code, baseline_path, count = parts
        if _is_reserved(code):
            _fail(
                f"baseline file {path} line {line_number} records {code}; "
                "S/I/C90 findings belong to their own gates, never to the "
                "legacy ratchet",
                code=1,
            )
        try:
            baseline[(code, baseline_path)] = int(count)
        except ValueError:
            _fail(
                f"baseline file {path} line {line_number} has a non-integer "
                f"count: {count!r}",
                code=1,
            )
        if int(count) < 0:
            _fail(f"baseline file {path} line {line_number} is negative", code=1)
    return baseline


def _write_baseline(path: Path, counts: Counter) -> None:
    lines = [
        "# Legacy Ruff findings ratchet.",
        "# Format: CODE|path|count. Any rise of a (CODE, path) count fails CI;",
        "# reductions are pruned deliberately with --update after review. The",
        "# S/I/C90 rules are intentionally absent: they are governed by the",
        "# zero-tolerance S/I gate and the S/I/C90 baseline gate.",
    ]
    for (code, baseline_path), count in sorted(counts.items()):
        lines.append(f"{code}|{baseline_path}|{count}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _run_ruff(command: list) -> str:
    if any(isinstance(token, (list, tuple)) for token in command):
        _fail("ruff command must be a flat token list after --")
    try:
        completed = subprocess.run(  # noqa: S603 - argv comes from the pinned CI workflow definition, never from user input; no shell
            command, capture_output=True, text=True, check=False
        )
    except FileNotFoundError:
        _fail(f"ruff executable not found: {command[0]}")
    if completed.returncode not in (0, 1):
        # Exit 2 means ruff itself failed (bad config); never seed a baseline
        # from a failed invocation.
        _fail(
            f"ruff exited with unexpected code {completed.returncode}: "
            f"{completed.stderr.strip()[:400]}"
        )
    return completed.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument(
        "--update",
        action="store_true",
        help="re-seed the baseline from the current findings (deliberate prune)",
    )
    parser.add_argument(
        "command", nargs=argparse.REMAINDER, help="-- ruff check ... command"
    )
    args = parser.parse_args(argv)

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        _fail("no ruff command provided after --")

    counts = _parse_findings(_run_ruff(command))
    reserved = {(code, path) for (code, path) in counts if _is_reserved(code)}
    if reserved and args.update:
        _fail(
            "refusing to seed the legacy baseline while S/I/C90 findings are "
            "present in the ruff output; fix them or run the dedicated gates "
            "with the right --select",
        )

    if args.update:
        _write_baseline(args.baseline, counts)
        print(f"ruff_ratchet_gate: baseline seeded with {len(counts)} entries")
        return 0

    baseline = _read_baseline(args.baseline)
    regressions = {
        key: (baseline.get(key, 0), current)
        for key, current in counts.items()
        if current > baseline.get(key, 0)
    }
    pruned = {key: baseline[key] - counts.get(key, 0) for key in baseline if counts.get(key, 0) < baseline[key]}
    if regressions:
        print(f"ruff_ratchet_gate: FAIL — {len(regressions)} (rule, path) count(s) rose:", file=sys.stderr)
        for (code, path), (old, new) in sorted(regressions.items()):
            print(f"  {code} {path}: {old} -> {new}", file=sys.stderr)
        return 1
    if pruned:
        print(
            f"ruff_ratchet_gate: PASS — no new findings; {len(pruned)} entry(ies) "
            "improved; prune them from the baseline deliberately (--update)."
        )
    else:
        print("ruff_ratchet_gate: PASS — no new findings; baseline unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
