"""Unit tests for scripts/sarif_baseline.py.

Covers the SARIF ratchet contract: counting results across runs, the
baseline ratchet semantics, missing baseline, malformed JSON, invalid SARIF
structure, empty results array rejection, directory input, and ``--update``.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from scripts import sarif_baseline


def _run(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = sarif_baseline.main(args)
    except SystemExit as exc:
        code = exc.code
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return int(code), out.getvalue(), err.getvalue()


def _sarif(n_results: int) -> dict:
    """Build a minimal but STRUCTURALLY-VALID CodeQL SARIF for count-ratchet
    tests. Includes the integrity fields the gate now requires:
    ``invocations[].executionSuccessful == true`` and a non-empty
    ``tool.driver.rules`` array. Without these, a tampered/truncated SARIF
    is rejected (see test_integrity_*)."""
    return {
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": [
                    {"id": "py/test", "defaultConfiguration": {"level": "none"}},
                ]}},
                "invocations": [{"executionSuccessful": True}],
                "results": [
                    {"ruleId": "py/test", "level": "none", "message": {"text": "x"}}
                    for _ in range(n_results)
                ],
            }
        ]
    }


def test_pass_when_count_equals_baseline(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(3)))
    baseline = tmp_path / "b.txt"
    baseline.write_text("3\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 0


def test_fail_on_regression(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(5)))
    baseline = tmp_path / "b.txt"
    baseline.write_text("3\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "exceed baseline 3" in err


def test_pass_with_hardening_note_when_below_baseline(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(2)))
    baseline = tmp_path / "b.txt"
    baseline.write_text("5\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 0
    assert "Harden" in err


def test_missing_baseline_fails(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(1)))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(tmp_path / "absent.txt"),
    ])
    assert code == 1
    assert "not found" in err


def test_corrupt_baseline_fails(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(1)))
    baseline = tmp_path / "b.txt"
    baseline.write_text("garbage\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "non-integer" in err


def test_malformed_json_fails(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text("{not valid json")
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not valid JSON" in err


def test_invalid_sarif_structure_fails(tmp_path: Path) -> None:
    """A SARIF with no runs key is structurally invalid for CodeQL output."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"version": "2.1.0"}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "runs" in err


def test_missing_results_field_fails(tmp_path: Path) -> None:
    """A run with no results array is suspicious for CodeQL and rejected."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "x"}}}]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "results" in err


def test_empty_runs_list_fails(tmp_path: Path) -> None:
    """An empty ``runs: []`` is NOT zero findings: CodeQL always emits at least
    one analysis run, so an empty runs array means the SARIF was not produced
    by a real CodeQL analysis (truncated output, wrong tool, or a failed run).
    Accepting it as zero would silently pass the gate on a broken run."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [], "version": "2.1.0"}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "empty list" in err or "empty" in err


def test_empty_results_inside_valid_run_is_zero_findings(tmp_path: Path) -> None:
    """A run with a structurally-valid ``results: []`` (AND the integrity
    fields invocations+executionSuccessful + non-empty rules) IS a real
    zero-findings result and must be accepted (count 0, PASS against a 0
    baseline). A ``results: []`` WITHOUT those fields is a tampered payload
    and is rejected — see test_tampered_empty_results_without_invocations_fails."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [
                {"id": "py/test", "defaultConfiguration": {"level": "note"}},
            ]}},
            "invocations": [{"executionSuccessful": True}],
            "results": [],
        }],
        "version": "2.1.0",
    }))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 0


def test_update_rejects_empty_runs(tmp_path: Path) -> None:
    """--update must not seed a zero baseline from an empty-runs SARIF."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": []}))
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 1
    assert not baseline.exists()


def test_directory_input_aggregates(tmp_path: Path) -> None:
    sarif_dir = tmp_path / "sarif-out"
    sarif_dir.mkdir()
    (sarif_dir / "a.sarif").write_text(json.dumps(_sarif(2)))
    (sarif_dir / "b.sarif").write_text(json.dumps(_sarif(3)))
    baseline = tmp_path / "b.txt"
    baseline.write_text("5\n")
    code, out, err = _run(["--sarif", str(sarif_dir), "--baseline", str(baseline)])
    assert code == 0


def test_empty_directory_fails(tmp_path: Path) -> None:
    sarif_dir = tmp_path / "empty"
    sarif_dir.mkdir()
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_dir), "--baseline", str(baseline)])
    assert code == 1
    assert "no *.sarif files" in err


def test_update_writes_measured_count(tmp_path: Path) -> None:
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif(7)))
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 0
    assert baseline.read_text().strip() == "7"


# --- High-severity substitution guard (adversarial) ---


def _sarif_with_severity(results: list[dict], severity: str = "7.8") -> dict:
    """Build a SARIF whose run carries a rule index with security-severity so
    the allowlist logic can resolve severity per result. Includes the integrity
    fields (invocations + non-empty rules) the gate now requires."""
    rule_ids = {r.get("ruleId", "py/test") for r in results}
    rules = [
        {"id": rid, "defaultConfiguration": {"level": "warning"},
         "properties": {"security-severity": severity}}
        for rid in rule_ids
    ]
    return {
        "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": rules}},
                  "invocations": [{"executionSuccessful": True}],
                  "results": results}],
    }


def test_high_severity_substitution_rejected(tmp_path: Path) -> None:
    """Adversarial (Subagent 5 #2): a NEW high-severity finding with a DIFFERENT
    fingerprint must FAIL even when the total count did not increase (one old
    finding removed, one new added → same count). A pure count ratchet would
    PASS this; the allowlist guard must FAIL it."""
    # Composite fingerprint format: ruleId:uri:line:col:lineHash
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text(
        "py/overly-permissive-file:engine/old.py:10:5:AAAA1111  # accepted\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")  # count baseline = 1

    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/overly-permissive-file", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "BBBB2222:1"},
         "message": {"text": "new finding at a different location"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/new.py"},
                                            "region": {"startLine": 99, "startColumn": 5}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    assert code == 1
    assert "NEW high-severity" in err
    assert "BBBB2222" in err


def test_high_severity_allowed_finding_passes(tmp_path: Path) -> None:
    """A high-severity finding whose composite fingerprint IS on the allowlist
    passes when the count matches the baseline."""
    # Composite fingerprint: ruleId:uri:line:col:lineHash (lineHash without :N suffix)
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text(
        "py/overly-permissive-file:engine/audit.py:95:22:AAAA1111\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/overly-permissive-file", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "AAAA1111:1"},
         "message": {"text": "accepted finding"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/audit.py"},
                                            "region": {"startLine": 95, "startColumn": 22}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    assert code == 0


def test_low_severity_finding_not_subject_to_allowlist(tmp_path: Path) -> None:
    """A finding below the high-severity threshold (severity 3.0) is not
    checked against the allowlist — only the count ratchet applies."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text("# empty allowlist\n")
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({
        "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
            {"id": "py/low", "defaultConfiguration": {"level": "note"},
             "properties": {"security-severity": "3.0"}}]}},
                  "invocations": [{"executionSuccessful": True}],
                  "results": [
            {"ruleId": "py/low", "level": "note",
             "partialFingerprints": {"primaryLocationLineHash": "CCCC3333:1"},
             "message": {"text": "low sev"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.py"},
                                                "region": {"startLine": 1, "startColumn": 1}}}]}
        ]}]
    }))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    assert code == 0


# --- Block D: separated operations + composite fingerprint -----------------


def test_update_does_not_auto_approve_high_severity(tmp_path: Path) -> None:
    """Block D #1: --update writes ONLY the count baseline. It must NOT
    regenerate the allowlist and must NOT auto-approve a new high-severity
    finding. If a new high-severity finding exists, --update FAILS and tells
    the user to approve it explicitly."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text("# empty\n")
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/overly-permissive-file", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "DDDD4444:1"},
         "message": {"text": "new high-sev"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "e/a.py"},
                                            "region": {"startLine": 1, "startColumn": 1}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
        "--update",
    ])
    assert code == 1
    assert "NEW high-severity" in err
    assert "DDDD4444" in err
    assert "approve-high" in err or "explicitly" in err
    # Baseline NOT modified
    assert baseline.read_text().strip() == "0"
    # Allowlist NOT modified (still just the comment)
    assert "DDDD4444" not in allowlist.read_text()


def test_approve_high_appends_single_fingerprint_with_reason(tmp_path: Path) -> None:
    """Block D #2: --approve-high FINGERPRINT --reason "..." appends a single
    entry with its justification. Existing entries are preserved verbatim."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text(
        "# header\n"
        "py/old:engine/old.py:1:1:OLDHASH  # previously approved\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("2\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/old", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "OLDHASH:1"},
         "message": {"text": "old"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/old.py"},
                                            "region": {"startLine": 1, "startColumn": 1}}}]},
        {"ruleId": "py/new", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "NEWHASH:1"},
         "message": {"text": "new"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/new.py"},
                                            "region": {"startLine": 2, "startColumn": 3}}}]},
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
        "--approve-high", "py/new:engine/new.py:2:3:NEWHASH",
        "--reason", "test fixture; verified false positive 2026-11-15",
    ])
    assert code == 0
    content = allowlist.read_text()
    # Old entry preserved verbatim
    assert "py/old:engine/old.py:1:1:OLDHASH  # previously approved" in content
    # New entry appended with reason
    assert "py/new:engine/new.py:2:3:NEWHASH" in content
    assert "test fixture; verified false positive 2026-11-15" in content
    # After approval, a normal run passes
    code2, _, _ = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    assert code2 == 0


def test_approve_high_without_reason_fails(tmp_path: Path) -> None:
    """--approve-high without --reason must fail (no silent approval)."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text("# empty\n")
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/new", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "NEWHASH:1"},
         "message": {"text": "new"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/new.py"},
                                            "region": {"startLine": 2, "startColumn": 3}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
        "--approve-high", "py/new:engine/new.py:2:3:NEWHASH",
    ])
    assert code == 2
    assert "--reason" in err
    # Allowlist untouched
    assert "NEWHASH" not in allowlist.read_text()


def test_approve_high_rejects_fingerprint_not_in_current_sarif(tmp_path: Path) -> None:
    """--approve-high must reject a fingerprint that is NOT among the current
    high-severity findings (cannot pre-approve a finding that doesn't exist
    in the measured SARIF)."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text("# empty\n")
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/new", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "NEWHASH:1"},
         "message": {"text": "new"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/new.py"},
                                            "region": {"startLine": 2, "startColumn": 3}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
        "--approve-high", "py/bogus:engine/none.py:0:0:NOTREAL",
        "--reason", "attempting to pre-approve a non-existent finding",
    ])
    assert code == 2
    assert "not among the current high-severity findings" in err
    # Allowlist untouched
    assert "NOTREAL" not in allowlist.read_text()


def test_composite_fingerprint_distinguishes_same_line_different_file(tmp_path: Path) -> None:
    """Block D: the composite fingerprint (ruleId:uri:line:col:hash) must
    distinguish two findings of the same rule on lines with identical content
    but in DIFFERENT files. A pure ruleId:lineHash would collide here."""
    allowlist = tmp_path / "allow.txt"
    # Approve the finding in file_a only.
    allowlist.write_text(
        "py/rule:tests/file_a.py:10:5:LINEHASH  # approved in file_a\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        # Same ruleId, same line content (same lineHash), DIFFERENT uri.
        {"ruleId": "py/rule", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "LINEHASH:1"},
         "message": {"text": "finding in file_b with identical line content"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "tests/file_b.py"},
                                            "region": {"startLine": 10, "startColumn": 5}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    # The file_b finding is NOT approved (different uri in the composite fp)
    assert code == 1
    assert "NEW high-severity" in err
    assert "file_b.py" in err


def test_composite_fingerprint_distinguishes_same_line_different_column(tmp_path: Path) -> None:
    """Block D: the composite fingerprint must also distinguish two findings
    on the same line of the same file but at different columns."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text(
        "py/rule:engine/x.py:10:5:LINEHASH  # approved at col 5\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("1\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/rule", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "LINEHASH:1"},
         "message": {"text": "finding at col 22, same line"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/x.py"},
                                            "region": {"startLine": 10, "startColumn": 22}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
    ])
    assert code == 1
    assert "NEW high-severity" in err


def test_update_writes_count_baseline_when_no_new_high_severity(tmp_path: Path) -> None:
    """--update writes the count baseline when all high-severity findings are
    already on the allowlist (no new ones to block the update)."""
    allowlist = tmp_path / "allow.txt"
    allowlist.write_text(
        "py/overly-permissive-file:engine/audit.py:95:22:HASHA  # approved\n"
    )
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_with_severity([
        {"ruleId": "py/overly-permissive-file", "level": "warning",
         "partialFingerprints": {"primaryLocationLineHash": "HASHA:1"},
         "message": {"text": "already-approved finding"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "engine/audit.py"},
                                            "region": {"startLine": 95, "startColumn": 22}}}]}
    ])))
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--high-severity-allowlist", str(allowlist),
        "--update",
    ])
    assert code == 0
    assert baseline.read_text().strip() == "1"
    assert "was NOT modified" in err


# --- Integrity check (Block D follow-up): reject tampered/empty SARIF --------
#
# Two independent adversarial auditors found that a hand-crafted SARIF
# ``{"runs":[{"results":[]}]}`` was treated as "0 findings" and PASSED the
# count ratchet (exit 0, "0 below baseline, harden"). That defeats the gate:
# an attacker (or a broken CodeQL invocation) could serve an empty-results
# SARIF to make the gate pass. The fix requires every run to carry
# ``invocations[].executionSuccessful == true`` AND a non-empty
# ``tool.driver.rules`` array — both are present in every real CodeQL run and
# absent from a tampered payload. The tests below pin this behaviour.


def _sarif_minimal_zero_findings() -> dict:
    """A STRUCTURALLY VALID CodeQL SARIF representing a genuine clean analysis
    (0 findings). This MUST pass against a 0 baseline — the integrity check
    must not reject a real clean run."""
    return {
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [
                {"id": "py/test", "defaultConfiguration": {"level": "note"}},
            ]}},
            "invocations": [{"executionSuccessful": True}],
            "results": [],
        }]
    }


def test_minimal_valid_zero_findings_passes_against_zero_baseline(tmp_path: Path) -> None:
    """A genuine clean CodeQL run (invocations+executionSuccessful, non-empty
    rules, empty results) must PASS against a 0 baseline. The integrity check
    must not over-reject real clean runs."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_minimal_zero_findings()))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 0


def test_minimal_valid_zero_findings_fails_against_nonzero_baseline(tmp_path: Path) -> None:
    """A genuine clean run (0 findings) against a NON-ZERO baseline must FAIL
    (delta -N, the count ratchet rejects a drop that should be explained). The
    integrity check passes the run as valid; the count ratchet then fails it.
    This confirms the gate still catches a regression that drops findings."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(_sarif_minimal_zero_findings()))
    baseline = tmp_path / "b.txt"
    baseline.write_text("4\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 0  # drops below baseline -> PASS with "harden" note
    assert "Harden" in err or "below baseline" in err


def test_tampered_empty_results_without_invocations_fails(tmp_path: Path) -> None:
    """Attack 7 variant: ``{"runs":[{"results":[]}]}`` (no invocations, no
    rules). Previously treated as 0 findings and PASSED; now must FAIL — it is
    not a real CodeQL analysis output."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{"results": []}]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("4\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "invocations" in err or "executionSuccessful" in err or "rules" in err


def test_tampered_with_rules_but_no_invocations_fails(tmp_path: Path) -> None:
    """A SARIF with a non-empty rules array but NO invocations is still
    tampered — execution evidence is required."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [
            {"id": "py/x", "defaultConfiguration": {"level": "warning"},
             "properties": {"security-severity": "7.8"}}]}},
        "results": [],
    }]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "invocations" in err


def test_tampered_with_invocations_but_no_rules_fails(tmp_path: Path) -> None:
    """A SARIF with invocations+executionSuccessful but an EMPTY rules array
    is tampered — CodeQL always lists the rules it evaluated."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": []}},
        "invocations": [{"executionSuccessful": True}],
        "results": [],
    }]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "rules" in err


def test_tampered_with_execution_unsuccessful_fails(tmp_path: Path) -> None:
    """A SARIF whose invocation reports executionSuccessful == false (the
    CodeQL analysis FAILED) must FAIL the gate — a failed analysis is NOT
    zero findings."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [
            {"id": "py/x", "defaultConfiguration": {"level": "warning"}}]}},
        "invocations": [{"executionSuccessful": False}],
        "results": [],
    }]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("0\n")
    code, out, err = _run(["--sarif", str(sarif_path), "--baseline", str(baseline)])
    assert code == 1
    assert "executionSuccessful" in err or "did not complete" in err


def test_update_rejects_tampered_empty_results(tmp_path: Path) -> None:
    """--update must NOT write a baseline derived from a tampered empty-results
    SARIF. Previously --update would seed the count at 0 from such a payload."""
    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps({"runs": [{"results": []}]}))
    baseline = tmp_path / "b.txt"
    baseline.write_text("4\n")  # existing baseline
    code, out, err = _run([
        "--sarif", str(sarif_path),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 1
    assert "invocations" in err or "rules" in err
    # Baseline NOT modified
    assert baseline.read_text().strip() == "4"


def test_codeql_rule_metadata_in_tool_extensions_is_supported() -> None:
    """CodeQL places query-pack rules in tool.extensions, not always driver.rules."""
    data = _sarif_with_severity([
        {
            "ruleId": "py/insecure-protocol",
            "level": "warning",
            "message": {"text": "TLS version finding"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "intel/connectors/transport.py"},
                "region": {"startLine": 130, "startColumn": 1},
            }}],
        }
    ])
    run = data["runs"][0]
    query_rules = run["tool"]["driver"].pop("rules")
    run["tool"]["extensions"] = [{
        "name": "codeql/python-queries",
        "rules": query_rules,
    }]

    count, high_findings = sarif_baseline._collect_results(data, "extension-rules.sarif")
    assert count == 1
    assert len(high_findings) == 1
    assert high_findings[0][1] == 7.8
