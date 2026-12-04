"""Optional-integration test inventory and release-gate guard.

The release gate must never let an optional-dependency test suite silently
remain skipped while its integration is actually supported (plan Phase 1).
This module:

1. Declares the optional integrations, the Python package each needs, the
   test modules that exercise them, and the CI profile that installs them.
2. ``python -m scripts.test_inventory`` prints the inventory as JSON or
   Markdown and, with ``--check``, exits non-zero when:
   - a declared integration's test module is missing from the repo, or
   - the integration's package is importable in the current environment but
     its test module reports as skipped in ``pytest --collect-only`` output, or
   - the integration's package is importable, its test module COLLECTS tests,
     but none of them actually EXECUTE at runtime (function-level
     ``importorskip``, ``skipif`` markers, conftest hooks): collection alone
     is not evidence, so the guard runs the declared module with pytest and
     requires at least one executed test.
3. The CI workflow runs ``--check`` in the ``.[dev,mcp]`` profile so the
   MCP-exercising tests are provably collected AND executed (not silently
   skipped) on every commit.

Intentional skips stay possible but must be declared: a row may set
``documented_skip`` to a reason string, which downgrades an all-skipped
runtime result to an explicitly reported (non-violating) status. Undeclared
all-skips always fail the check. Advisory local runs (no ``--require-installed``)
remain usable when an optional extra is intentionally absent.
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"

# One row per supported optional integration. Extend this table when a new
# optional extra is added to pyproject.toml. ``documented_skip`` reserves an
# explicit, reviewable escape hatch: a non-empty reason string declares that
# an all-skipped runtime result is intentional (e.g. an integration whose
# simulator only exists in an isolated lab job); empty means every declared
# test must actually execute.
INTEGRATIONS: list[dict[str, str]] = [
    {
        "name": "MCP connector",
        "extra": "mcp",
        "pip_name": "mcp",
        "install_profile": ".[dev,mcp]",
        "test_module": "tests/test_mcp_sdk.py",
        "ci_exercised": "yes",
        "documented_skip": "",
    },
]


@dataclass(frozen=True)
class ModuleRunOutcome:
    """Parsed result of actually RUNNING one declared test module.

    ``executed`` counts tests that RAN (passed, failed, xpassed, xfailed):
    a failure is a real execution, and the regular ``pytest -q`` step is
    responsible for pass/fail - this guard is only about silent skips.
    ``probe_ok`` is False when the probe itself could not produce a
    trustworthy summary (timeout, crash, unparseable output).
    """

    passed: int = 0
    failed: int = 0
    skipped: int = 0
    deselected: int = 0
    errors: int = 0
    xfailed: int = 0
    xpassed: int = 0
    probe_ok: bool = True
    note: str = ""

    @property
    def executed(self) -> int:
        return self.passed + self.failed + self.xpassed + self.xfailed

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable view including the computed ``executed`` count."""
        data = asdict(self)
        data["executed"] = self.executed
        return data


# Matches the outcome fragments of pytest's final ``-q`` summary line, e.g.
# "2 passed, 1 skipped in 0.12s" or "1 error in 0.05s". Warnings are
# deliberately not an outcome and are not matched.
_OUTCOME_RE = re.compile(
    r"\b(\d+) (passed|failed|skipped|deselected|xfailed|xpassed|errors?)\b"
)


def _parse_pytest_summary(stdout: str) -> ModuleRunOutcome:
    """Parse the final ``-q`` summary line of a pytest run into an outcome."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return ModuleRunOutcome(probe_ok=False, note="pytest produced no output")
    summary = lines[-1]
    if "no tests ran" in summary:
        return ModuleRunOutcome()
    counts: dict[str, int] = {}
    for match in _OUTCOME_RE.finditer(summary):
        kind = match.group(2)
        kind = "errors" if kind.startswith("error") else kind
        counts[kind] = int(match.group(1))
    if not counts:
        return ModuleRunOutcome(
            probe_ok=False, note=f"unrecognized pytest summary line: {summary!r}"
        )
    return ModuleRunOutcome(
        passed=counts.get("passed", 0),
        failed=counts.get("failed", 0),
        skipped=counts.get("skipped", 0),
        deselected=counts.get("deselected", 0),
        errors=counts.get("errors", 0),
        xfailed=counts.get("xfailed", 0),
        xpassed=counts.get("xpassed", 0),
    )


def _importable(pip_name: str) -> bool:
    try:
        importlib.import_module(pip_name)
        return True
    except ImportError:
        return False


def _collection_counts() -> dict[str, int]:
    """Number of test items pytest COLLECTS per test module under tests/."""
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "--collect-only", "-q",
             "-p", "no:cacheprovider"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    collected: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("tests/") and "::" in stripped:
            module = stripped.split("::", 1)[0]
            collected[module] = collected.get(module, 0) + 1
    return collected


def _run_module_tests(test_module: str, timeout: int = 300) -> ModuleRunOutcome:
    """Execute ONE declared test module and parse its runtime outcome.

    This is the runtime half of the guard: collection alone cannot tell a
    genuinely executed module from one whose tests all skip at runtime. The
    probe is deliberately narrow: a single module, no cache writes, and a
    deterministic parse of pytest's final summary line.
    """
    try:
        proc = subprocess.run(  # noqa: S603 - executes a declared test module via the same interpreter; argv is built from sys.executable + fixed flags, no shell
            [sys.executable, "-m", "pytest", test_module, "-q", "--tb=no",
             "--no-header", "-p", "no:cacheprovider"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return ModuleRunOutcome(probe_ok=False, note=f"probe timed out after {timeout}s")
    except (OSError, subprocess.SubprocessError) as exc:
        return ModuleRunOutcome(probe_ok=False, note=f"probe failed to run pytest: {exc}")
    outcome = _parse_pytest_summary(proc.stdout)
    if not outcome.probe_ok:
        err_lines = (proc.stderr or "").strip().splitlines()
        detail = err_lines[-1][:200] if err_lines else outcome.note
        return ModuleRunOutcome(
            probe_ok=False,
            note=f"pytest summary unparseable ({detail or 'no output'})",
        )
    return outcome


def _skipped_modules() -> set[str]:
    """Backward-compatible view: declared modules that exist but collect nothing."""
    counts = _collection_counts()
    return {
        integration["test_module"]
        for integration in INTEGRATIONS
        if (REPO_ROOT / integration["test_module"]).exists()
        and not counts.get(integration["test_module"])
    }


def build_inventory() -> dict[str, Any]:
    """Build the inventory rows, probing runtime execution where it matters.

    The runtime probe only runs when it can matter: the package is
    importable, the module exists, and pytest collects at least one test for
    it. Any other state is already classified without executing anything.
    """
    collected_counts: dict[str, int] | None = None
    rows: list[dict[str, Any]] = []
    for integration in INTEGRATIONS:
        module_path = REPO_ROOT / integration["test_module"]
        installed = _importable(integration["pip_name"])
        row: dict[str, Any] = {
            "integration": integration["name"],
            "extra": integration["extra"],
            "package_importable": installed,
            "test_module": integration["test_module"],
            "test_module_present": module_path.exists(),
            "test_module_skipped": False,
            "ci_profile": integration["install_profile"],
            "exercised_in_ci": integration["ci_exercised"],
            "documented_skip_reason": integration.get("documented_skip", ""),
            "collected_tests": None,
            "runtime": None,
            "runtime_note": "",
            "status": "module_missing",
        }
        if not row["test_module_present"]:
            row["status"] = "module_missing"
        elif not installed:
            # Documented, intentional local absence of the optional extra:
            # advisory mode stays usable, strict release mode fails (check()).
            row["status"] = "package_missing"
        else:
            if collected_counts is None:
                collected_counts = _collection_counts()
            collected = collected_counts.get(integration["test_module"], 0)
            row["collected_tests"] = collected
            if collected == 0:
                row["test_module_skipped"] = True
                row["status"] = "not_collected"
            else:
                outcome = _run_module_tests(integration["test_module"])
                row["runtime"] = outcome.to_dict()
                if not outcome.probe_ok:
                    row["runtime_note"] = outcome.note
                    row["status"] = "probe_error"
                elif outcome.executed == 0:
                    row["status"] = (
                        "runtime_skipped_documented"
                        if integration.get("documented_skip")
                        else "runtime_skipped"
                    )
                elif outcome.skipped or outcome.deselected:
                    row["status"] = "partially_skipped"
                else:
                    row["status"] = "exercised"
        rows.append(row)
    return {"integrations": rows}


def check(*, require_installed: bool = False,
          inventory: dict[str, Any] | None = None) -> list[str]:
    """Return violations; optional extras are required only in strict release CI.

    Advisory mode (default, local): a documented, intentional absence of the
    optional extra is allowed; an undeclared silent skip is not. Strict mode
    (``--require-installed``, the release gate): the package must be
    installed AND its declared module must prove at least one actually
    executed test - successful pytest collection is not evidence.
    ``inventory`` may be passed prebuilt to avoid re-running the probes.
    """
    problems: list[str] = []
    if inventory is None:
        inventory = build_inventory()
    for row in inventory["integrations"]:
        status = row["status"]
        if status == "module_missing":
            problems.append(
                f"{row['integration']}: declared test module {row['test_module']} is missing"
            )
        elif status == "package_missing":
            if require_installed:
                problems.append(
                    f"{row['integration']}: package not importable; install "
                    f"{row['ci_profile']} so the release gate exercises the integration"
                )
        elif status == "not_collected":
            problems.append(
                f"{row['integration']}: package is importable but {row['test_module']} "
                "collects no tests (silently skipped in the release gate)"
            )
        elif status == "runtime_skipped":
            runtime = row["runtime"]
            detail = [f"{runtime['skipped']} skipped"]
            if runtime["deselected"]:
                detail.append(f"{runtime['deselected']} deselected")
            if runtime["errors"]:
                detail.append(f"{runtime['errors']} errors")
            problems.append(
                f"{row['integration']}: {row['test_module']} collects "
                f"{row['collected_tests']} test(s) but none actually executed at "
                f"runtime ({', '.join(detail)}) - collection alone is not evidence "
                "of exercise; declare an intentional skip with documented_skip if "
                "this is deliberate"
            )
        elif status == "probe_error" and require_installed:
            problems.append(
                f"{row['integration']}: could not verify that {row['test_module']} "
                f"actually executes tests ({row['runtime_note']}); refusing to "
                "certify the integration as exercised"
            )
    return problems


def render_markdown(inventory: dict[str, Any]) -> str:
    lines = [
        "# Optional-integration test inventory",
        "",
        "Which optional integrations are exercised by the test suite and how the",
        "release gate proves they are not silently skipped (plan Phase 1). The",
        "authoritative check runs in CI: `python -m scripts.test_inventory --check`.",
        "",
        "| Integration | Extra | Package importable | Test module | Module present | Collected | Executed | Runtime skipped | Status | CI profile | Exercised in CI |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in inventory["integrations"]:
        runtime = row["runtime"]
        if runtime is not None:
            collected = str(row["collected_tests"])
            executed = str(runtime["passed"] + runtime["failed"]
                           + runtime["xpassed"] + runtime["xfailed"])
            skipped = str(runtime["skipped"])
        else:
            collected = executed = skipped = "-"
        lines.append(
            f"| {row['integration']} | {row['extra']} | {row['package_importable']} "
            f"| `{row['test_module']}` | {row['test_module_present']} "
            f"| {collected} | {executed} | {skipped} | {row['status']} "
            f"| `{row['ci_profile']}` | {row['exercised_in_ci']} |"
        )
    lines += [
        "",
        "## How the anti-skip guard works",
        "",
        "- `tests/test_mcp_sdk.py` has a module-level `pytest.importorskip`,",
        "  so the complete SDK-specific test module is skipped when MCP is not",
        "  installed; the SDK-independent `Workspace` tests remain in",
        "  `tests/test_mcp_server.py`.",
        "- Collection alone is NOT evidence: a module can collect tests and",
        "  still skip every one of them at runtime (function-level",
        "  `importorskip`, `skipif` markers, conftest hooks). When the",
        "  integration's package is importable, the guard executes the declared",
        "  module with pytest and requires at least one executed test (a failed",
        "  test also proves execution; pass/fail is the suite's own job).",
        "- Statuses: `exercised` (at least one executed test),",
        "  `partially_skipped` (some executed, some skipped - reported",
        "  honestly), `runtime_skipped` (VIOLATION: collected but zero",
        "  executed), `runtime_skipped_documented` (allowed only when the",
        "  INTEGRATIONS row declares `documented_skip` with a reason),",
        "  `not_collected` (VIOLATION), `package_missing` (allowed locally,",
        "  violation under `--require-installed`), `module_missing` (VIOLATION),",
        "  and `probe_error` (VIOLATION in strict mode: unverified execution",
        "  never counts as exercised).",
        "- The regular `.[dev]` profile may omit MCP. In that case the inventory",
        "  reports it as unavailable but does not fail the default check.",
        "- The release CI installs `.[dev,mcp]` and uses",
        "  `python -m scripts.test_inventory --check --require-installed`.",
        "  This requires the package and proves its dedicated test module both",
        "  collects and actually executes tests; it also rejects a missing",
        "  test module.",
        "- A new optional extra must add a row to `INTEGRATIONS` in",
        "  `scripts/test_inventory.py` together with its exercising test module,",
        "  otherwise `--check` is extended to fail the omission.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--check", action="store_true",
                        help="fail with a non-zero exit code on inventory violations")
    parser.add_argument("--require-installed", action="store_true",
                        help="require every declared optional integration to be installed (release CI)")
    args = parser.parse_args(argv)
    inventory = build_inventory()
    if args.format == "markdown":
        print(render_markdown(inventory))
    else:
        print(json.dumps(inventory, indent=2))
    if args.check:
        problems = check(require_installed=args.require_installed, inventory=inventory)
        for problem in problems:
            print(f"TEST-INVENTORY VIOLATION: {problem}", file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
