"""Release-gate guard: optional integrations must not silently skip (Phase 1).

Covers the reopened criterion: a module whose tests COLLECT successfully but
all SKIP at runtime must be detected. Collection alone is not evidence of
exercise, so the guard probes actual execution and classifies every
integration as missing / skipped / exercised - with an explicit, declared
escape hatch for intentional skips (``documented_skip``).
"""

from __future__ import annotations

import yaml

import scripts.test_inventory as inventory
from scripts.test_inventory import (
    INTEGRATIONS,
    REPO_ROOT,
    ModuleRunOutcome,
    build_inventory,
    check,
)

MCP_MODULE = next(i["test_module"] for i in INTEGRATIONS if i["extra"] == "mcp")


def test_every_declared_integration_has_an_existing_test_module():
    for integration in INTEGRATIONS:
        assert (REPO_ROOT / integration["test_module"]).exists(), (
            f"{integration['name']}: missing test module {integration['test_module']}"
        )


def test_every_declared_extra_exists_in_pyproject():
    # Text-based check (no tomllib) so the guard runs on the full CI matrix
    # back to Python 3.10.
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for integration in INTEGRATIONS:
        assert integration["extra"] in pyproject, (
            f"{integration['name']}: extra '{integration['extra']}' is not referenced "
            "in pyproject.toml"
        )


def test_every_declared_integration_declares_its_skip_policy():
    # The documented_skip escape hatch must be an explicit, reviewable field
    # on every row; empty means runtime skips are NOT allowed for that row.
    for integration in INTEGRATIONS:
        assert isinstance(integration.get("documented_skip", ""), str), (
            f"{integration['name']}: documented_skip must be a reason string"
        )


def test_mcp_test_module_actually_exercises_the_connector():
    # The inventory's value depends on the declared module genuinely touching
    # the integration import path; a renamed import would silently void it.
    module = next(i for i in INTEGRATIONS if i["extra"] == "mcp")
    source = (REPO_ROOT / module["test_module"]).read_text(encoding="utf-8")
    assert "integrations.mcp_server" in source
    assert "importorskip" in source  # the documented skip behavior is explicit


def test_inventory_rows_are_consistent_with_the_repo():
    snapshot = build_inventory()
    assert snapshot["integrations"], "the inventory must not be empty"
    valid_statuses = {
        "exercised", "partially_skipped", "runtime_skipped",
        "runtime_skipped_documented", "not_collected", "package_missing",
        "module_missing", "probe_error",
    }
    for row in snapshot["integrations"]:
        assert row["test_module_present"] is True
        assert isinstance(row["package_importable"], bool)
        assert isinstance(row["test_module_skipped"], bool)
        assert row["status"] in valid_statuses, f"unknown status {row['status']}"
    # Real end-to-end proof for the declared MCP module: when the SDK is
    # installed the tests must be COLLECTED and EXECUTED, not merely
    # collected; when absent the row says so and no probe ran.
    mcp_row = next(r for r in snapshot["integrations"] if r["extra"] == "mcp")
    if mcp_row["package_importable"]:
        assert mcp_row["status"] == "exercised"
        assert mcp_row["collected_tests"] >= 1
        assert mcp_row["runtime"]["executed"] >= 1
    else:
        assert mcp_row["status"] == "package_missing"
        assert mcp_row["runtime"] is None


def test_runtime_probe_parses_the_real_declared_module():
    # Direct probe against the real declared module (subprocess pytest, no
    # containers/network): deterministic whichever way the SDK is installed.
    outcome = inventory._run_module_tests(MCP_MODULE)
    assert outcome.probe_ok
    total = (outcome.passed + outcome.failed + outcome.skipped
             + outcome.deselected + outcome.errors)
    assert total >= 1
    if inventory._importable("mcp"):
        assert outcome.executed >= 1
    else:
        assert outcome.executed == 0 and outcome.skipped >= 1


def test_default_check_allows_an_absent_optional_extra(monkeypatch):
    # Advisory local usability: without the extra, the row is honestly
    # reported as package_missing and NO runtime probe is needed.
    monkeypatch.setattr(inventory, "_importable", lambda _: False)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 0})
    assert check() == []
    row = build_inventory()["integrations"][0]
    assert row["status"] == "package_missing"
    assert row["runtime"] is None


def test_strict_release_check_requires_optional_extra(monkeypatch):
    monkeypatch.setattr(inventory, "_importable", lambda _: False)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: set())
    problems = check(require_installed=True)
    assert any("package not importable" in problem for problem in problems)


def test_check_rejects_installed_but_uncollected_integration(monkeypatch):
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 0})
    problems = check()
    assert any("collects no tests" in problem for problem in problems)


def test_check_rejects_all_tests_skipped_at_runtime(monkeypatch):
    # THE reopened gap: collection succeeds (5 items) but every test skips at
    # runtime (e.g. function-level importorskip, skipif markers). A
    # collection-only inventory reported this integration as covered.
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 5})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(skipped=5),
    )
    problems = check()
    assert any("none actually executed at runtime" in problem for problem in problems)
    assert any("5 skipped" in problem for problem in problems)
    row = build_inventory()["integrations"][0]
    assert row["status"] == "runtime_skipped"


def test_check_allows_partially_skipped_module_with_executed_tests(monkeypatch):
    # Some tests skip, at least one executes: the gate passes, and the skips
    # stay visible in the inventory instead of being hidden.
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 5})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(passed=1, skipped=4),
    )
    assert check() == []
    assert check(require_installed=True) == []
    row = build_inventory()["integrations"][0]
    assert row["status"] == "partially_skipped"
    assert row["runtime"]["executed"] == 1
    assert row["runtime"]["skipped"] == 4


def test_check_allows_fully_passing_integration(monkeypatch):
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 2})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(passed=2),
    )
    assert check() == []
    assert check(require_installed=True) == []
    row = build_inventory()["integrations"][0]
    assert row["status"] == "exercised"
    assert row["runtime"]["executed"] == 2


def test_failed_tests_still_count_as_executed(monkeypatch):
    # A failing test EXECUTED the integration code path; pass/fail is the
    # regular pytest step's job, this guard only rejects silent skips.
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 2})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(passed=1, failed=1),
    )
    assert check() == []
    assert build_inventory()["integrations"][0]["status"] == "exercised"


def test_documented_intentional_runtime_skip_is_allowed_but_explained(monkeypatch):
    # The only sanctioned way to ship an all-skipped integration: declare it
    # on the INTEGRATIONS row with a reason, so the skip is reviewable and
    # reported rather than silent.
    declared = dict(
        INTEGRATIONS[0],
        documented_skip="simulator image only exists in the isolated lab job",
    )
    monkeypatch.setattr(inventory, "INTEGRATIONS", [declared])
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 5})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(skipped=5),
    )
    assert check() == []
    assert check(require_installed=True) == []
    row = build_inventory()["integrations"][0]
    assert row["status"] == "runtime_skipped_documented"
    assert row["documented_skip_reason"] == (
        "simulator image only exists in the isolated lab job"
    )


def test_probe_failure_fails_closed_in_strict_mode(monkeypatch):
    # If execution cannot be verified, strict mode refuses to certify the
    # integration; advisory mode stays usable locally.
    monkeypatch.setattr(inventory, "_importable", lambda _: True)
    monkeypatch.setattr(inventory, "_collection_counts", lambda: {MCP_MODULE: 5})
    monkeypatch.setattr(
        inventory, "_run_module_tests",
        lambda _module: ModuleRunOutcome(probe_ok=False, note="probe timed out"),
    )
    strict = check(require_installed=True)
    assert any("could not verify" in problem for problem in strict)
    assert check() == []


def test_summary_parser_understands_real_pytest_summary_lines():
    parse = inventory._parse_pytest_summary
    outcome = parse("2 passed, 1 skipped in 0.12s")
    assert (outcome.passed, outcome.skipped) == (2, 1)
    assert outcome.executed == 2 and outcome.probe_ok
    outcome = parse("1 failed, 2 passed in 0.30s")
    assert outcome.executed == 3 and outcome.probe_ok
    outcome = parse("no tests ran in 0.01s")
    assert outcome.executed == 0 and outcome.probe_ok
    outcome = parse("3 errors in 0.20s")
    assert outcome.errors == 3 and outcome.executed == 0 and outcome.probe_ok
    outcome = parse("1 deselected, 4 passed in 0.10s")
    assert outcome.deselected == 1 and outcome.executed == 4
    outcome = parse("2 skipped in 0.05s")
    assert outcome.skipped == 2 and outcome.executed == 0 and outcome.probe_ok
    outcome = parse("2 xfailed, 1 xpassed in 0.04s")
    assert outcome.executed == 3
    assert not parse("").probe_ok
    assert not parse("completely unexpected output").probe_ok


def test_ci_workflow_runs_the_inventory_guard():
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["test"]["steps"]
    scripts = [s.get("run", "") for s in steps if isinstance(s, dict)]
    assert any("scripts.test_inventory --check --require-installed" in s for s in scripts), (
        "CI must run the optional-integration inventory guard"
    )
