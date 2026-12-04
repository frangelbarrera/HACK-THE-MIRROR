#!/usr/bin/env python3
"""CodeQL SARIF baseline gate.

Counts the real results across one or more SARIF files produced by CodeQL
and ratchets the total against an integer baseline (``quality/codeql-baseline.txt``).

The gate:

- Accepts a single SARIF file or a directory of ``*.sarif`` files.
- Walks ``runs[].results[]`` and counts every entry (a result with no
  ``run`` or no ``results`` array is a structural error, not a zero).
- Fails if the count rises above the baseline.
- Passes silently if the count equals the baseline.
- Passes with a "harden the baseline" note if the count drops.
- Fails with an explicit message if the baseline is missing (telling the
  user to run ``--update`` after reviewing the SARIF).
- Rejects malformed JSON, invalid SARIF structure, or a corrupt baseline.

In addition to the count ratchet, the gate enforces a **high-severity
allowlist** (``quality/codeql-high-severity-allowlist.txt``): every finding
with ``security-severity >= 7.0`` (high or critical) must have its
composite fingerprint present in the allowlist. This closes the substitution
hole a pure count ratchet has — a new high-severity finding cannot hide
behind a removed low-severity one.

Two SEPARATE operations govern the allowlist (Block D):

- ``--update`` writes ONLY the integer count baseline. It does NOT touch the
  high-severity allowlist. If new high-severity findings exist that are not
  yet approved, ``--update`` fails and prints them, telling the user to
  approve each one explicitly with ``--approve-high``.
- ``--approve-high FINGERPRINT --reason "..."`` appends a single fingerprint
  with its justification to the allowlist. It never removes or rewrites
  existing entries. The fingerprint must be one of the currently-unapproved
  high-severity findings reported by a normal run.

The composite fingerprint is ``ruleId:uri:startLine:startColumn:primaryLocationLineHash``
so two findings of the same rule on lines with identical content but in
different files (or at different columns) get distinct identities.

Usage::

    python -m scripts.sarif_baseline \\
        --sarif results.sarif \\
        --baseline quality/codeql-baseline.txt

    # Update ONLY the count baseline (fails if new high-severity findings exist):
    python -m scripts.sarif_baseline --update \\
        --sarif ./sarif-out/ --baseline quality/codeql-baseline.txt

    # Approve a single new high-severity finding with justification:
    python -m scripts.sarif_baseline --approve-high "py/rule:engine/x.py:10:5:abc123:1" \\
        --reason "test fixture, not a production path (verified YYYY-MM-DD)" \\
        --sarif results.sarif --baseline quality/codeql-baseline.txt
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterable, NoReturn

# Findings at or above this security-severity are "high" and must be on the
# allowlist. CodeQL uses a 0-10 CVSS-style scale; 7.0 is the high threshold.
HIGH_SEVERITY_THRESHOLD = 7.0


def _fail(msg: str, code: int = 2) -> NoReturn:
    print(f"sarif_baseline: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _discover_sarif(path: Path) -> list[Path]:
    if path.is_dir():
        files = sorted(path.glob("*.sarif")) + sorted(path.glob("*.sarif.json"))
        if not files:
            _fail(f"no *.sarif files found in directory {path}", code=1)
        return files
    if not path.is_file():
        _fail(f"SARIF file not found: {path}", code=1)
    return [path]


def _load_sarif(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot read SARIF file {path}: {exc}", code=1)
    if not text.strip():
        _fail(f"SARIF file {path} is empty", code=1)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        _fail(f"SARIF file {path} is not valid JSON: {exc}", code=1)
    if not isinstance(data, dict):
        _fail(f"SARIF file {path}: top-level JSON must be an object", code=1)
    return data


def _result_severity(result: dict, rules_by_id: dict[str, dict]) -> float | None:
    """Resolve a result's security-severity as a float, or None if absent.

    SARIF §3.27.10: a result's ``level`` inherits from the rule's
    ``defaultConfiguration.level`` when omitted. The numeric
    ``security-severity`` (0-10) lives in ``rule.properties``; we read it
    from the rule index built by ``_collect_results``.
    """
    rid = result.get("ruleId")
    if not rid:
        return None
    rule = rules_by_id.get(rid, {})
    raw = rule.get("properties", {}).get("security-severity")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _result_fingerprint(result: dict) -> str:
    """Stable COMPOSITE identity for a result.

    Format: ``ruleId:uri:startLine:startColumn:primaryLocationLineHash``.
    Including the uri, line and column distinguishes two findings of the
    same rule on lines with identical content but in different files or at
    different positions (the primaryLocationLineHash alone collides on
    identical line content). Falls back to the location-only form when the
    line hash is absent.
    """
    rid = result.get("ruleId", "?")
    loc = result.get("locations", [{}])[0] if result.get("locations") else {}
    pl = loc.get("physicalLocation", {}) if isinstance(loc, dict) else {}
    uri = pl.get("artifactLocation", {}).get("uri", "?")
    region = pl.get("region", {})
    line = region.get("startLine", "?")
    col = region.get("startColumn", "?")
    pf = result.get("partialFingerprints", {})
    line_hash = ""
    if isinstance(pf, dict):
        h = pf.get("primaryLocationLineHash")
        if h:
            # Strip the trailing ":N" suffix CodeQL appends; it is a stable
            # per-location index but redundant with our explicit line/col.
            line_hash = str(h).split(":", 1)[0]
    if line_hash:
        return f"{rid}:{uri}:{line}:{col}:{line_hash}"
    return f"{rid}:{uri}:{line}:{col}"


def _validate_sarif_run(run: object, source: str, index: int) -> tuple[list[dict], dict[str, dict]]:
    """Validate one SARIF run and return results plus its rule index."""
    if not isinstance(run, dict):
        _fail(f"SARIF {source}: runs[{index}] is not an object", code=1)
    results = run.get("results")
    if results is None:
        _fail(
            f"SARIF {source}: runs[{index}] has no 'results' field; "
            "CodeQL always emits a results array.",
            code=1,
        )
    if not isinstance(results, list):
        _fail(f"SARIF {source}: runs[{index}].results is not a list", code=1)
    _validate_sarif_invocation(run, source, index)
    rules_by_id = _sarif_rules_by_id(run, source, index)
    return results, rules_by_id


def _validate_sarif_invocation(run: dict, source: str, index: int) -> None:
    """Require evidence that CodeQL completed the invocation successfully."""
    invocations = run.get("invocations")
    if not isinstance(invocations, list) or not invocations:
        _fail(
            f"SARIF {source}: runs[{index}] has no 'invocations' array. A "
            "genuine CodeQL run records its invocation with "
            "executionSuccessful; a SARIF lacking invocations is not a "
            "real analysis output and cannot be trusted as '0 findings'.",
            code=1,
        )
    if not any(
        isinstance(invocation, dict) and invocation.get("executionSuccessful") is True
        for invocation in invocations
    ):
        _fail(
            f"SARIF {source}: runs[{index}] has no invocation with "
            "executionSuccessful == true. The CodeQL analysis did not "
            "complete successfully; this is NOT zero findings.",
            code=1,
        )


def _sarif_component_rules(
    component: object, source: str, index: int, component_name: str
) -> list[dict]:
    """Validate and return the rule metadata for one SARIF tool component."""
    if not isinstance(component, dict):
        _fail(
            f"SARIF {source}: runs[{index}] {component_name} is not an object",
            code=1,
        )
    rules = component.get("rules", [])
    if not isinstance(rules, list):
        _fail(
            f"SARIF {source}: runs[{index}] {component_name}.rules is not a list",
            code=1,
        )
    if any(not isinstance(rule, dict) for rule in rules):
        _fail(
            f"SARIF {source}: runs[{index}] {component_name} contains a non-object rule",
            code=1,
        )
    return rules


def _sarif_rules_by_id(run: dict, source: str, index: int) -> dict[str, dict]:
    """Index rule metadata from the driver and SARIF tool extensions."""
    tool = run.get("tool")
    if not isinstance(tool, dict):
        _fail(f"SARIF {source}: runs[{index}].tool is not an object", code=1)
    driver = tool.get("driver", {})
    extensions = tool.get("extensions", [])
    if not isinstance(extensions, list):
        _fail(f"SARIF {source}: runs[{index}].tool.extensions is not a list", code=1)

    # CodeQL SARIF commonly stores query-pack metadata in
    # tool.extensions[].rules while tool.driver.rules is empty. SARIF permits
    # both components; requiring driver.rules alone rejects a complete scan.
    components = [
        _sarif_component_rules(driver, source, index, "tool.driver"),
        *[
            _sarif_component_rules(item, source, index, f"tool.extensions[{i}]")
            for i, item in enumerate(extensions)
        ],
    ]
    rules_by_id: dict[str, dict] = {}
    for component_rules in components:
        for rule in component_rules:
            rule_id = rule.get("id")
            if not isinstance(rule_id, str) or not rule_id:
                continue
            existing = rules_by_id.get(rule_id)
            if existing is not None and existing != rule:
                _fail(
                    f"SARIF {source}: runs[{index}] has conflicting metadata for rule {rule_id!r}",
                    code=1,
                )
            rules_by_id[rule_id] = rule

    if not rules_by_id:
        _fail(
            f"SARIF {source}: runs[{index}] has no rules in tool.driver.rules "
            "or tool.extensions[].rules; this is not a verifiable analysis output.",
            code=1,
        )
    return rules_by_id


def _collect_run_findings(
    results: list[dict], rules_by_id: dict[str, dict]
) -> list[tuple[str, float]]:
    """Return fingerprints and severities for high-severity SARIF results."""
    high_severity = []
    for result in results:
        if not isinstance(result, dict):
            _fail("SARIF result entry is not an object", code=1)
        severity = _result_severity(result, rules_by_id)
        if severity is not None and severity >= HIGH_SEVERITY_THRESHOLD:
            high_severity.append((_result_fingerprint(result), severity))
    return high_severity


def _collect_results(data: dict, source: str) -> tuple[int, list[tuple[str, float]]]:
    """Count completed SARIF results and collect high-severity fingerprints."""
    runs = data.get("runs")
    if not isinstance(runs, list):
        _fail(
            f"SARIF {source}: missing or non-list 'runs' field; the file is "
            "not a valid CodeQL SARIF output.",
            code=1,
        )
    if not runs:
        _fail(
            f"SARIF {source}: 'runs' is an empty list. CodeQL always emits at "
            "least one analysis run, so an empty runs array means the SARIF "
            "was not produced by a real CodeQL analysis (truncated output, "
            "wrong tool, or a failed run). It is NOT zero findings.",
            code=1,
        )
    total = 0
    high_severity = []
    for index, run in enumerate(runs):
        results, rules_by_id = _validate_sarif_run(run, source, index)
        total += len(results)
        high_severity.extend(_collect_run_findings(results, rules_by_id))
    return total, high_severity


def _count_results(data: dict, source: str) -> int:
    """Backward-compatible count-only accessor (used by older callers/tests)."""
    total, _ = _collect_results(data, source)
    return total


def _count_all(paths: Iterable[Path]) -> tuple[int, list[tuple[str, float]]]:
    total = 0
    all_high: list[tuple[str, float]] = []
    for p in paths:
        data = _load_sarif(p)
        t, h = _collect_results(data, str(p))
        total += t
        all_high.extend(h)
    return total, all_high


def _read_high_severity_allowlist(path: Path) -> set[str]:
    """Read the set of accepted high-severity fingerprints. Empty if missing.

    Each non-comment line is ``FINGERPRINT  # reason ...``; only the
    whitespace-delimited token before the first ``#`` is kept.
    """
    if not path.is_file():
        return set()
    raw = path.read_text(encoding="utf-8")
    fps: set[str] = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Take the first whitespace-delimited token (the fingerprint); the
        # remainder (after an inline #) is the approval justification.
        fp = stripped.split("#", 1)[0].split()
        if fp:
            fps.add(fp[0])
    return fps


def _append_high_severity_approval(path: Path, fingerprint: str, reason: str) -> None:
    """Append a single approval line to the allowlist. Never rewrites or
    removes existing entries."""
    path.parent.mkdir(parents=True, exist_ok=True)
    header = ""
    if not path.is_file():
        header = (
            "# Accepted high-severity (security-severity >= 7.0) CodeQL findings.\n"
            "# Each line is FINGERPRINT  # reason-for-approval.\n"
            "# Add entries ONLY via `sarif_baseline --approve-high FINGERPRINT --reason ...`;\n"
            "# never bulk-regenerate (Block D: --update must not auto-approve).\n"
        )
    existing = ""
    if path.is_file():
        existing = path.read_text(encoding="utf-8")
        if not existing.endswith("\n") and existing:
            existing += "\n"
    # Refuse to add a duplicate (idempotent approval).
    already = _read_high_severity_allowlist(path)
    if fingerprint in already:
        return
    line = f"{fingerprint}  # {reason}\n"
    path.write_text(existing + (header if header else "") + line, encoding="utf-8")


def _read_baseline(path: Path) -> int:
    if not path.is_file():
        _fail(
            f"baseline file not found: {path}. Run with --update after "
            "reviewing the SARIF findings to create it.",
            code=1,
        )
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        _fail(f"baseline file {path} is empty; run with --update", code=1)
    try:
        value = int(raw)
    except ValueError:
        _fail(f"baseline file {path} contains a non-integer: {raw!r}", code=1)
    if value < 0:
        _fail(f"baseline file {path} contains a negative value: {value}", code=1)
    return value


def _write_baseline(path: Path, value: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{value}\n", encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    """Build the stable SARIF baseline CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="sarif_baseline",
        description="Count CodeQL SARIF results and ratchet against a baseline.",
    )
    parser.add_argument(
        "--sarif", required=True, type=Path,
        help="SARIF file or directory of *.sarif files.",
    )
    parser.add_argument(
        "--baseline", required=True, type=Path,
        help="Path to the integer baseline file.",
    )
    parser.add_argument(
        "--high-severity-allowlist", type=Path, default=None,
        help="Path to the high-severity fingerprint allowlist. Defaults to "
        "quality/codeql-high-severity-allowlist.txt next to the baseline.",
    )
    parser.add_argument(
        "--update", action="store_true",
        help="Write ONLY the integer count baseline (does NOT touch the "
        "high-severity allowlist). Fails if new high-severity findings exist "
        "that are not yet approved.",
    )
    parser.add_argument(
        "--approve-high", metavar="FINGERPRINT", default=None,
        help="Append a single high-severity fingerprint to the allowlist with "
        "the justification from --reason. The fingerprint must be one of the "
        "currently-unapproved high-severity findings. Never rewrites existing "
        "entries.",
    )
    parser.add_argument(
        "--reason", default=None,
        help="Justification for --approve-high (required when --approve-high is set).",
    )
    return parser


def _handle_high_approval(
    args: argparse.Namespace,
    high_findings: list[tuple[str, float]],
    allowed: set[str],
    allowlist_path: Path,
) -> int:
    """Approve exactly one currently reported high-severity finding."""
    if args.reason is None or not args.reason.strip():
        _fail(
            "--approve-high requires --reason with a concrete justification "
            "for this finding (when it was verified, by whom, and why it is "
            "acceptable).",
            code=2,
        )
    target = args.approve_high
    valid_fingerprints = {fingerprint for fingerprint, _ in high_findings}
    if target not in valid_fingerprints:
        _fail(
            f"--approve-high fingerprint {target!r} is not among the "
            f"current high-severity findings {sorted(valid_fingerprints)!r}. "
            "Approve only a finding that the current SARIF actually reports.",
            code=2,
        )
    if target in allowed:
        print(
            f"sarif_baseline: {target} is already on the allowlist; nothing to approve.",
            file=sys.stderr,
        )
        return 0
    reason = args.reason.strip()
    _append_high_severity_approval(allowlist_path, target, reason)
    print(
        f"sarif_baseline: approved {target} -> {allowlist_path} (reason: {reason}).",
        file=sys.stderr,
    )
    return 0


def _handle_baseline_update(
    baseline_path: Path,
    count: int,
    paths: list[Path],
    new_high: list[tuple[str, float]],
    allowlist_path: Path,
) -> int:
    """Update only the count baseline, never silently approving high severity."""
    if new_high:
        print(
            f"sarif_baseline: FAIL — {len(new_high)} NEW high-severity "
            f"(>= {HIGH_SEVERITY_THRESHOLD}) finding(s) not on the allowlist "
            f"{allowlist_path}:",
            file=sys.stderr,
        )
        for fingerprint, severity in new_high:
            print(f"  {fingerprint}  (security-severity {severity})", file=sys.stderr)
        print(
            "--update writes ONLY the count baseline and refuses to "
            "auto-approve high-severity findings. Review each one and "
            "approve it explicitly with:\n"
            "  sarif_baseline --approve-high FINGERPRINT --reason \"...\" "
            "--sarif ... --baseline ...\n"
            "A new high/critical finding cannot be silently accepted.",
            file=sys.stderr,
        )
        return 1
    _write_baseline(baseline_path, count)
    print(
        f"sarif_baseline: updated {baseline_path} to {count} across {len(paths)} "
        "SARIF file(s) — review the findings before committing. "
        "High-severity allowlist was NOT modified.",
        file=sys.stderr,
    )
    return 0


def _check_baseline(
    baseline_path: Path,
    count: int,
    paths: list[Path],
    new_high: list[tuple[str, float]],
    allowlist_path: Path,
) -> int:
    """Apply the severity substitution guard and integer result-count ratchet."""
    baseline = _read_baseline(baseline_path)
    print(
        f"sarif_baseline: {count} result(s) across {len(paths)} SARIF file(s); "
        f"baseline={baseline}.",
        file=sys.stderr,
    )
    if new_high:
        print(
            f"sarif_baseline: FAIL — {len(new_high)} NEW high-severity "
            f"(>= {HIGH_SEVERITY_THRESHOLD}) finding(s) not on the allowlist "
            f"{allowlist_path}:",
            file=sys.stderr,
        )
        for fingerprint, severity in new_high:
            print(f"  {fingerprint}  (security-severity {severity})", file=sys.stderr)
        print(
            "A new high/critical finding cannot hide behind a removed one. "
            "Fix it, or review and approve it explicitly with "
            "`sarif_baseline --approve-high FINGERPRINT --reason \"...\"`.",
            file=sys.stderr,
        )
        return 1
    if count > baseline:
        print(
            f"sarif_baseline: FAIL — {count} results exceed baseline {baseline} "
            f"(delta +{count - baseline}).",
            file=sys.stderr,
        )
        return 1
    if count < baseline:
        print(
            f"sarif_baseline: PASS — {count} results below baseline {baseline} "
            f"(delta {count - baseline}). Harden the baseline with --update "
            "after reviewing the findings.",
            file=sys.stderr,
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the CodeQL SARIF result-count and high-severity gates."""
    args = _build_parser().parse_args(argv)
    paths = _discover_sarif(args.sarif)
    count, high_findings = _count_all(paths)
    allowlist_path = args.high_severity_allowlist or (
        args.baseline.parent / "codeql-high-severity-allowlist.txt"
    )
    allowed = _read_high_severity_allowlist(allowlist_path)
    new_high = [
        (fingerprint, severity)
        for fingerprint, severity in high_findings
        if fingerprint not in allowed
    ]
    if args.approve_high is not None:
        return _handle_high_approval(args, high_findings, allowed, allowlist_path)
    if args.update:
        return _handle_baseline_update(
            args.baseline, count, paths, new_high, allowlist_path
        )
    return _check_baseline(args.baseline, count, paths, new_high, allowlist_path)


if __name__ == "__main__":
    sys.exit(main())
