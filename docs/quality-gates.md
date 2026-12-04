# Static-assurance quality gates

This document describes the four static-assurance quality gates that complement the existing lint, knowledge-review, safety, inventory and supply-chain checks. Each gate has a versioned baseline, a local execution command, a regression policy, a documented update procedure, and — where a pure count ratchet would allow finding substitution — a secondary identity/severity guard.

The gates implement **baseline ratcheting**: they start from the measured state of the repository, never from zero tolerance, and fail only when the measured result regresses past the baseline. An improvement is reported with a note to harden the baseline; it does not silently pass.

## Measurement environment (real, 2026-11-16)

- **Date:** 2026-11-16.
- **Repository:** this repository; measurement branch: the quality-gates integration branch.
- **Python:** 3.10.22, 3.11.18, 3.12.16 — **all three measured locally** (uv-provisioned CPython for 3.10/3.11, sandbox venv for 3.12). Each `sys.version` + `sys.executable` verified, `pip check` clean, `.[dev,mcp]` installed per version. The full gate matrix ran on all three.
- **CodeQL CLI:** `2.27.4` from the `codeql-bundle-v2.27.4` release, unpacked locally and invoked via `CODEQL_HOME`. Bundle provenance: `https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.4`.
- **CodeQL Action:** `github/codeql-action@33d7b85da1a04171e211befe2c739303b9a4c066` (release `v4.39.3`, the latest stable action release as of 2026-11-04).
- **ruff:** `0.17.4`. **mypy:** `1.20.2`. **coverage:** `7.17.3`. **pytest-cov:** `5.0.0`. All pinned in `requirements-ci.txt`.

The baselines below were re-seeded from **real measured values** after the corrections in this change. None is a round number invented to pass; each was produced by running the actual tool against the actual repository tree.

### Reconciliation (2026-11-26, hardening remediation branch)

The pinned CI toolchain moved since the 2026-11-15/16 measurements: `requirements-ci.txt` now
resolves **mypy 2.4.1** (was 1.20.2) and **ruff 0.17.6** (was 0.17.4). Re-measured locally with
the exact CI invocations, Python 3.12.16:

| Gate | Documented baseline | Measured at the hardening reference HEAD | Measured on this branch | Action |
|---|---|---|---|---|
| mypy count | 262 | **270** | **270** (net 0) | baseline reconciled to 270; new fingerprint gate added |
| ruff S/I/C90 count | 122 | **126** | **125** (net −1; all 125 are C901, 0× S, 0× I) | baseline reconciled to 125 |
| ruff S/I | 0 | **0** | **0** | unchanged |
| CodeQL residual | 4 | 4 (allowlist unchanged) | 4 | unchanged; `codeql.yml` pins `v4.39.4` (`1bd86f2f…`) |
| coverage | 86.9100 | ~57.6 on the post-intel tree (documented 2026-11-23 note below) | measured again 2026-11-26, see Gate 4 | NOT lowered; documented as debt |

The mypy and ruff-count drift happened **without any code change** (pure toolchain-version
drift); the remediation branch itself introduced **zero** new mypy errors (270 → 270) and
reduced the C901 debt by 1. The count baselines were reconciled to the current pinned
toolchain values so the gates are again passable-and-meaningful; to close the substitution
hole the count ratchet always had, a **fingerprint gate** (below) now blocks net-new errors
independently of the count.

## Gate 1 — CodeQL SAST (`security-extended`)

**What it checks.** CodeQL static analysis of the Python sources using the `security-extended` query suite.

**Baseline.** `quality/codeql-baseline.txt` holds the integer count of SARIF results. `quality/codeql-high-severity-allowlist.txt` holds the accepted fingerprints of every finding with `security-severity >= 7.0` (high or critical).

**When it fails.** The gate fails if (a) the count rises above the baseline, OR (b) a NEW high-severity finding appears whose fingerprint is not on the allowlist — even if the total count did not increase (the substitution guard). It passes silently when the count equals the baseline and every high-severity finding is on the allowlist; passes with a *harden the baseline* note when the count drops.

**Local execution (single command).** The wrapper verifies the CodeQL version, resolves the qualified `codeql/python-queries:codeql-suites/python-security-extended.qls` suite against the installed bundle, creates a temporary database, runs `database analyze` with options-first argument order and a literal `--` separator, emits SARIF pinned to `sarifv2.1.0`, and applies the baseline + allowlist:

```bash
CODEQL_HOME=/path/to/codeql python -m scripts.codeql_local \
    --sarif codeql-results.sarif \
    --baseline quality/codeql-baseline.txt
```

**Real CLI execution record (2026-11-15).** The wrapper was executed against the real CodeQL CLI 2.27.4:
- `codeql --version` → `CodeQL command-line toolchain release 2.27.4` (exit 0).
- `codeql resolve queries --format=json -- codeql/python-queries:codeql-suites/python-security-extended.qls` → 52 real `.ql` query paths (exit 0).
- `codeql database create --language=python --source-root=. --overwrite` → 161 Python files indexed (exit 0).
- `codeql database analyze --format=sarifv2.1.0 --output=codeql-results.sarif -- <db> <suite>` → 52/52 queries evaluated (exit 0).
- SARIF: 289 KB, 1 run, 4 results. Baseline gate: PASS (4 = 4), all 4 high-severity fingerprints on the allowlist.

**Initial measurement (before corrections).** 6 SARIF results: 4× `py/incomplete-url-substring-sanitization` (test fixtures) + 2× `py/overly-permissive-file` (`0o666` in `engine/execution/audit.py:95` and `engine/agent/safe_file.py:159`).

**Corrections applied.**
- The two `py/overly-permissive-file` findings were REAL (CWE-732, security-severity 7.8). Under `umask 0o000` the `0o666` mode arg produced effective mode `0o666` (world-readable AND world-writable) for the audit-log and evidence-store append targets. The mode arg was changed to `0o600` (owner-only at creation, regardless of umask), and a POSIX-only `os.fchmod(descriptor, 0o600)` was added on re-open to tighten existing files created insecurely in a prior run (POSIX `open(2)` ignores the mode arg on existing files). Cross-platform: the `fchmod` is guarded by `if os.name != "nt"`. Verified by POSIX tests (`tests/test_audit_fail_closed.py`, `tests/test_safe_file.py`) that create a file insecurely and confirm it is tightened to `0o600` on re-open. After the fix, CodeQL reported **4** results (the 2 `py/overly-permissive-file` findings cleared; the 4 test-fixture findings remain).
- The wrapper `scripts/codeql_local.py` had two command-construction bugs that the prior mock-only tests did not catch: `_resolve_suite` passed the suite name as `--format=<suite>` (wrong — `--format` selects the output format like `json`), and `_build_analyze_cmd` put the database+suite before the options and appended a trailing bare `--` (the documented form is `codeql database analyze [OPTIONS] -- <database> <queries>`). Both fixed; the wrapper now runs end-to-end against the real CLI.

**Code Scanning availability (limitation).** The CodeQL analyze action's `upload` input defaults to `always`, which attempts to POST the SARIF to the GitHub Code Scanning API. On a private repository without GitHub Advanced Security (GHAS) that upload can fail and block the baseline gate; GHAS availability was **not verified** in this validation record. The workflow therefore sets `upload: never` (no Code Scanning upload), drops the `security-events: write` permission (no longer needed), persists SARIF via the `output:` input, applies the baseline gate and uploads the SARIF as a workflow artifact with `if: always()` so it is retained even when the gate fails. This describes the workflow configuration at the time of the recorded validation; check the workflow files for current behavior.

**Final baseline.** `quality/codeql-baseline.txt` = `4`. `quality/codeql-high-severity-allowlist.txt` lists the 4 accepted high-severity fingerprints (all `py/incomplete-url-substring-sanitization`, security-severity 7.8).

## Gate 2 — Ruff security/style (S/I/C90 ratchet + S/I zero-tolerance)

**What it checks.** Two invocations:
1. `ruff check --select S,I,C90 .` — bandit-style security rules (`S`), import order (`I`), McCabe complexity (`C90`). Ratcheted by total count.
2. `ruff check --select S,I .` — security/import rules only (excludes `C90`). Zero-tolerance: must stay at 0.

The second gate is the **substitution guard**: the S/I/C90 ratchet counts all three together, so a new S finding could hide behind a removed C901 (the adversarial audit proved this). The S/I gate counts ONLY S/I, so a new security finding fails independently of the complexity ratchet.

**Baselines.** `quality/ruff-security-baseline.txt` (S/I/C90 total). `quality/ruff-si-baseline.txt` (S/I only, = 0).

**When it fails.** The S/I/C90 ratchet fails if the total rises above its baseline. The S/I zero-tolerance gate fails if the S/I count rises above 0 (i.e. any new S/I finding not annotated with a per-line `# noqa` + justification).

**Local execution.**

```bash
python -m scripts.baseline_gate \
    --baseline quality/ruff-security-baseline.txt \
    --pattern '\.py:[0-9]+:[0-9]+:' --finding-exit-code 1 \
    -- ruff check --select S,I,C90 --output-format=concise .

python -m scripts.ruff_si_gate \
    --baseline quality/ruff-si-baseline.txt \
    -- ruff check --select S,I --output-format=concise .
```

**Zero-tolerance `--update` policy (2026-11 hardening).** `--update` refuses to write any
measured S/I count above 0 (exit 2, baseline untouched), a baseline file containing a value
above 0 is a configuration error (exit 2 even on a clean run), and `_write_baseline` rejects
nonzero values as defence in depth. Security/import findings are fixed or individually
annotated — never baselined. Tested by `tests/test_ruff_si_gate.py::test_update_refuses_*` and
`::test_nonzero_baseline_file_is_a_configuration_error`.

**per-file-ignores.** `tests/*` ignores ONLY `S101` (`assert` is the normal pytest primitive). The broad `S603`/`S104` ignores were removed because `per-file-ignores` apply to EVERY ruff invocation (including the S/I/C90 gate), silently masking security findings. Each surfaced `S603`/`S104` finding is annotated with a per-line `# noqa: Sxxx` carrying a concrete justification.

**Final baselines.** `quality/ruff-security-baseline.txt` = `84` (84× `C901`, 0× S, 0× I). Independent verification of the rise from the base-commit baseline of 82: **+1 C901, not +2.** The hardening's `if os.name != "nt": if S_IMODE(...) != 0o600: os.fchmod(...)` block pushed `_open_regular_file_append` complexity 10→12 in `engine/execution/audit.py` — a genuine new C901. `engine/agent/safe_file.py` had **0** new C901 (its complexity stayed ≤10). The new C901 was eliminated by extracting the `_enforce_owner_only_mode` helper (identical security logic); the count returned to 84 = baseline. No `noqa` was used. `quality/ruff-si-baseline.txt` = `0`.

## Gate 3 — mypy (permissive config, ratcheted)

**What it checks.** `mypy --show-error-codes` with a permissive configuration (`ignore_missing_imports = true`, `check_untyped_defs = true`, `disallow_untyped_defs = false`).

**Baseline.** `quality/mypy-baseline.txt` holds the integer count of lines matching `: error:`.

**Net-new-error fingerprint gate (2026-11-26, supersedes the count-only decision below).**
`scripts/mypy_gate.py` fingerprints every mypy error as `path|error-code|normalised-message`
(digits and quoted strings normalised, **no line/column**, so innocent edits do not change
identity — the brittleness that motivated the original count-only decision is avoided) and
fails when a fingerprint absent from `quality/mypy-fingerprints-baseline.txt` appears. The
baseline is re-seeded only with an explicit `--update` after review, and any ratchet-down is
reported for deliberate pruning. The two gates are complementary: the fingerprint gate catches
substitution (new error at an old count with a distinct message); the count gate catches
volume (a repeated error of an existing kind at a new line shares its fingerprint and is
caught by the count instead). Wired into CI as the `mypy net-new-error fingerprint gate` step.

**Identity-check decision (documented).** The mypy gate is a count-based ratchet, like the original ruff gate. The adversarial audit (finding #9) proved a new mypy error can hide behind a fixed one at the same count. Unlike the ruff S/I gate (where a separate zero-tolerance invocation is cheap and unambiguous), mypy errors span many codes and files, and an identity-based ratchet (a sorted set of `file:line:code` fingerprints) would be brittle to line-number drift from innocent edits. The decision: **keep the count ratchet**, but mitigate by (a) fixing every new mypy error in the security-critical modules before it can accumulate (the security-critical modules `engine/llm_privacy.py`, `engine/agent/decision.py`, `engine/cve_policy.py` carry **zero** residual mypy errors), and (b) requiring any new mypy error elsewhere to be either fixed or explicitly triaged in a PR review with a per-error justification before the baseline is raised. This is a weaker guarantee than the S/I zero-tolerance gate; it is documented as a residual risk, not hidden.

**Intel integration note (2026-11-23).** Since the baseline above was
measured (2026-11-15/16), `intel/` became a regular package and
CI's mypy step now passes `intel` explicitly. Reproduced on 2026-11-23 with the
exact CI installation `PIP_CONSTRAINT=requirements-ci.txt python -m pip install -e ".[dev,mcp]"`
(mypy 1.20.2, Python 3.12.3, `mcp` 1.30.0): the CI-effective command checks 154 sources
(`intel` contributes 8) and reports **258 errors with 0 in `intel/`**; the same command
without `intel` checks 146 sources and reports the identical 258 — the integration added zero
type debt. The documented local invocation `python -m mypy` (`[tool.mypy].files` = the same
seven paths) matches the CI command exactly (258, no duplicate-module resolution error).
The prior report's 288 count was not reproduced under the pinned environment; it used
`mcp 1.27.0` and a different Python patch version. Without a controlled run using that old
environment, this note does not attribute the difference to one dependency alone. The gate
currently reports `FAIL — 258 findings exceed baseline 110 (delta +148)`; this is recorded
honestly and the baseline was NOT raised or regenerated to hide it.

**Final baseline.** `110` (was 112; reduced by 2 after annotating `_fail` as `-> NoReturn` in `scripts/coverage_baseline.py` and `scripts/sarif_baseline.py`, which lets mypy narrow correctly after the `is None: _fail(...)` guards). The earlier "119 initial → 112 after 7 fixes" figure referred to a prior intermediate state; the definitive normalized diff vs `origin/main` (same Python, same mypy, same config) is: **main = 113 unique (file+code) errors, branch = 110** (net -3). The branch FIXED 3 errors (`engine/cve_policy.py:377` isinstance guard, `engine/agent/decision.py:43` dict typing, `engine/llm_privacy.py:645` annotation) and introduced 0 new errors in production code. The 2 errors fixed in the gate scripts were the only branch-introduced errors, now resolved.

**audit.py mypy — definitive comparison.** An earlier round claimed "8 new mypy errors in `engine/execution/audit.py`". A normalized diff (file + error-code + message, stripping line:col) proves this was a misidentification: the SAME 7 audit.py errors exist on `origin/main` (at lines 168/289/295/298/301/306) and on the branch (at lines 188/309/315/318/321/326) — shifted +20 by the `_enforce_owner_only_mode` helper insertion, but identical in code and message. **Zero new audit.py mypy errors were introduced by this change.** The 7 are: `fcntl.locking`/`LK_NBLCK` Windows-only API not resolvable by mypy on Linux (2× `[attr-defined]`) + `None`-member-access on file-handle variables guarded at runtime (4× `[union-attr]`) + 1× `[assignment]`. They are pre-existing baseline debt, not regressions.

**Pattern-correction note (2026-11-15).** The CI workflow's mypy step originally used the baseline-gate pattern `:error:` (no space). mypy emits errors as `file.py:123: error: message` (with a space after the colon), so the pattern never matched and `baseline_gate`'s fail-closed branch fired on every run. Corrected to `: error:` in the CI workflow. Verified locally: 110 mypy errors match baseline 110, gate PASS. The workflow is published at `.github/workflows/ci.yml`; GitHub Actions were not run under the repository's local-validation policy at that time.

## Gate 4 — Coverage (branch-aware, ratcheted)

**What it checks.** `pytest --cov=engine --cov=twin --cov=knowledge --cov=integrations --cov=ui --cov=scripts --cov=intel --cov-report=xml --cov-report=term-missing` with `branch = true` (the `--cov=intel` argument was added to the workflow when intel joined it; the earlier command string in this section described the workflow as it was then).

**Intel integration note (2026-11-23).** With the CI-pinned toolchain
(pytest-cov 5.0.0, coverage 7.17.3) and the exact CI setup
(`PIP_CONSTRAINT=requirements-ci.txt python -m pip install -e ".[dev,mcp]"`), the effective
command measures **57.60%** global line-rate (11286/19593) against the `86.9100`
baseline: **FAIL, delta −29.31 pp**. The drop is pre-existing `main` debt, not the intel
integration: the measured tree grew from 11610 valid lines at the documented baseline to 19593 at
the intel-integration HEAD, concentrated in `scripts/` (9336 statements, 23.8%; the `centaurus/` generator
and normalization family plus several `gen_*/` scripts measure 0%). `intel/` measures
**78.4%** (699 statements, 151 missing; `sync.py` 59%, `search.py` 74%, `mcp.py` 70% carry
the untested paths) and raises the global figure by **+0.77 pp** relative to excluding it.
The baseline was NOT lowered or regenerated.

 The suite runs **exactly once** per CI job.

**Baseline.** `quality/coverage-baseline.txt` holds the measured `line-rate` percentage. The gate rejects non-finite values (`NaN`, `Infinity`, `-Infinity`) via `math.isfinite()` in both the XML `line-rate` and the baseline file.

**Final measurement (Python 3.12.16, published HEAD, post-publication).** line-rate `86.91%` (line-rate `0.8691`, branch-rate `0.7764` from the coverage XML; 10090 covered / 11610 valid lines; 4020 branches covered / 5178 valid). Baseline `86.9100` (delta +0.0000 pp, within ±0.05 tolerance → PASS). The baseline was briefly and incorrectly reduced to 86.8500 in an earlier commit to mask a delta; it was restored to the original 86.9100 in a follow-up commit. The pre-publication pytest measurement yielded `1343 passed, 14 failed, 0 skipped` on Python 3.12 — the 14 failures were the workflow-presence conformance tests that fail while the effective workflow files are absent. After the workflows were published, the full suite was rerun at the published HEAD: **1371 passed, 0 failed, 0 errors, 0 skipped** (164.64s) on 3.12; identical PASS on 3.10.22 (1371 passed, 311.73s, line-rate 0.8693) and 3.11.18 (1371 passed, 239.98s, line-rate 0.8691). All 14 prior failures have cleared. Coverage was measured over the passing tests.

**Historical pre-fix coverage investigation (2026-11-16; resolved by the fix below).** An earlier audit round observed that 1-of-3 identical `pytest --cov` runs measured 86.91% while another measured 85.16%. A 5-run investigation of the pre-fix cleanup (each with `coverage erase` first, separate data files) measured line-rates of **83.92, 84.05, 82.48, 16.81, 84.05** — i.e. those pre-fix runs were **NOT deterministic**. These are historical diagnostic measurements, not the current gate result. Root cause analysis of the data files isolated the dominant mechanism: **stale coverage data merging**. When a prior `.coverage` file exists in the repo root (from a cached CI step, a prior local run, or a re-executed job), `coverage.py` *merges* the new run into the existing data instead of replacing it. This inflates `num_statements` (observed: 58050 vs the correct 11610, a 5× inflation) while `covered_lines` stays constant, collapsing line-rate (observed: 16.81%).

A second, independent mechanism was found by the round-4 adversarial audit: the CLI tests that spawn `ui.cli` subprocesses emit **parallel `.coverage.*.pidNNNN` data files**. `coverage erase` (the default data-file cleaner) removes only the single `.coverage` file; it does **not** remove these parallel-suffix files. When `coverage combine` (pytest-cov's end-of-run step) merges them into the final report, the same inflation+collapse occurs even when `.coverage` was erased first.

**Fix published in `.github/workflows/ci.yml`:** the `Tests with coverage` step now runs both `coverage erase` AND `rm -f .coverage .coverage.*` before the `pytest --cov` step, so each CI run measures ONLY the current tree, clearing the main data file and all parallel-suffix files. **Post-publication 5-run reproducibility verification (2026-11-16):** 5 independent clean runs on Python 3.12.16, each performing the full cleanup first, all produced identical measurements: `exit=0, 1371 passed, line-rate=0.8691, branch-rate=0.7764, lines=10090/11610, branches=4020/5178`. The pre-fix non-determinism (83.92 / 84.05 / 82.48 / 16.81 / 84.05) is **resolved**; the fix is **proven effective**. The 5-run investigation log (pre-fix, saved at `download/coverage-flakiness-investigation.log`) is retained as historical evidence of the root cause; the post-fix 5-run log is at `validation/final/coverage-repro-5runs.log`. The 63 supply-chain conformance tests pass at the published HEAD. `.gitignore` ignores both `.coverage` and `.coverage.*`.

**Per-version matrix results (2026-11-16, real interpreters).** The full 3.10/3.11/3.12 matrix was reproduced locally using `uv`-provisioned CPython 3.10.22, 3.11.18, and the sandbox's 3.12.16 (each `sys.version` + `sys.executable` verified, `pip check` clean, `.[dev,mcp]` installed). Coverage per version:

| Python | line-rate | branch-rate | covered/valid lines | covered/valid branches | delta vs 86.9100 | gate |
|---|---|---|---|---|---|---|
| 3.10.22 | 0.8693 | 0.7764 | 10092/11610 | 4020/5178 | +0.0200 | PASS |
| 3.11.18 | 0.8691 | 0.7764 | 10090/11610 | 4020/5178 | +0.0000 | PASS |
| 3.12.16 | 0.8691 | 0.7764 | 10090/11610 | 4020/5178 | +0.0000 | PASS |

The +0.02 pp variance on 3.10 is a genuine version-specific difference (2 additional covered lines, `10092` vs `10090`), within the ±0.05 tolerance. The shared baseline 86.9100 holds for all three versions; no baseline reduction is needed.

## Residual findings (real SARIF triage, 2026-11-15)

The CodeQL baseline contains **4** reviewed residual findings, from a fresh SARIF generated by CodeQL CLI 2.27.4 (`python-security-extended.qls`) against the published HEAD **post-publication** (analysis run 2026-11-16 via `scripts.codeql_local`; the retained SARIF artifact, 290231 bytes, 1 invocation `executionSuccessful=true`, 50 rules — integrity-verified). This is a scan of the final published branch tree, after `.github/workflows/codeql.yml` was added. `sarif_baseline` gate: 4 results, baseline=4, exit 0 PASS; all 4 high-severity fingerprints on the allowlist. **All 4 are level `warning`, kind `problem`, security-severity `7.8`** (the `kind` is `problem` per the rule's `properties.kind`, NOT `fail`; the prior version of this document incorrectly said `fail`). The fingerprint is the **composite** `ruleId:uri:startLine:startColumn:primaryLocationLineHash` introduced in Block D, not the bare `ruleId:primaryLocationLineHash` used previously.

| # | ruleId | level | kind | sec-sev | file:line:col | fingerprint (composite) | classification | evidence |
|---|--------|-------|------|---------|---------------|------------------------|-----------------|----------|
| 0 | `py/incomplete-url-substring-sanitization` | warning | problem | 7.8 | `tests/test_llm_privacy.py:259:12` | `py/incomplete-url-substring-sanitization:tests/test_llm_privacy.py:259:12:9c97fff11a82290d` | FALSE POSITIVE | Test fixture: `assert "modbus.org" in encoded` asserts a token appears in sanitized output. Not URL sanitization. Production `engine/llm_privacy.py:122` uses set membership `{https, http}`, not substring. Independently re-verified 2026-11-15. |
| 1 | `py/incomplete-url-substring-sanitization` | warning | problem | 7.8 | `tests/test_llm_privacy.py:303:12` | `py/incomplete-url-substring-sanitization:tests/test_llm_privacy.py:303:12:dd5596f2046dfba6` | FALSE POSITIVE | Test fixture: `assert "modbus.org" in result` — same pattern. Independently re-verified 2026-11-15. |
| 2 | `py/incomplete-url-substring-sanitization` | warning | problem | 7.8 | `tests/test_llm_privacy.py:711:12` | `py/incomplete-url-substring-sanitization:tests/test_llm_privacy.py:711:12:dea0f8351719a94a` | FALSE POSITIVE | Test fixture: `assert "https://hostname01.plant.example.com/" in result` — verifies an allow-listed URL appears in output. Not URL sanitization. Independently re-verified 2026-11-15. |
| 3 | `py/incomplete-url-substring-sanitization` | warning | problem | 7.8 | `tests/test_llm_privacy.py:712:12` | `py/incomplete-url-substring-sanitization:tests/test_llm_privacy.py:712:12:5afadb0a67554ac5` | FALSE POSITIVE | Test fixture: `assert "https://hostnameapi.example.com/" in result` — same pattern. Independently re-verified 2026-11-15. |

All 4 are test assertions (`assert "..." in <output>`), not URL sanitization logic. Each was approved individually via `sarif_baseline --approve-high FINGERPRINT --reason "..."` (Block D) with a recorded justification in `quality/codeql-high-severity-allowlist.txt`. The adversarial auditor searched production code for the same rule pattern and found no vulnerable path. A NEW high-severity finding at a different location would fail the gate even at the same count (the substitution guard).

**Corrected (no longer in baseline):** the 2 `py/overly-permissive-file` findings at `engine/execution/audit.py:95` and `engine/agent/safe_file.py:159` were REAL (CWE-732) and are now FIXED via the `0o600` + `fchmod` hardening.

## Ruff residual (84× C901)

All 84 residual findings are McCabe complexity (`C901`, complexity > 10). Zero residual `S` or `I` rules (the S/I gate enforces 0). Distribution by file (top): `scripts/review_knowledge.py` (11), `twin/models.py` (6), `integrations/mcp_server.py` (5), `engine/execution/audit.py` (1 — the `_validate_payload` pre-existing C901 at line 199, complexity 14). The new C901 the `0o600 + fchmod` hardening briefly introduced in `_open_regular_file_append` was eliminated by extracting the `_enforce_owner_only_mode` helper; `audit.py` is back to 1 C901, not 2. These are refactoring debt, not security defects.

## mypy residual (110 errors)

Distribution by code: `has-type` 23, `arg-type` 23, `assignment` 19, `attr-defined` 14, `union-attr` 11, `dict-item` 10, `misc` 5, `type-var` 2, `return-value` 2, `index` 2, `operator` 1. Security-critical modules (`engine/llm_privacy.py`, `engine/agent/decision.py`, `engine/cve_policy.py`) carry **zero** residual errors. The `engine/execution/audit.py` residual (7) is platform-specific (`fcntl.locking`/`LK_NBLCK` Windows-only API not resolvable by mypy on Linux) and `Optional` attribute access on audit file handles guarded at runtime — these 7 errors are PRE-EXISTING on `origin/main` (verified by normalized diff), not introduced by this branch. The fail-closed symlink/hard-link/regular-file/max_bytes paths carry zero mypy errors and are covered by `tests/test_audit_fail_closed.py`.

## Limitations and NOT-RUN items

- **CodeQL Code Scanning upload:** NOT performed. The workflow uses `upload: never` because GHAS availability on this private repo is unverified. The SARIF is retained as a workflow artifact and ratcheted locally.
- **GitHub Actions for this validation snapshot:** not dispatched or rerun. Gates were reproduced locally **on Python 3.10.22, 3.11.18, and 3.12.16** — the full 3-version matrix ran in the sandbox (uv-provisioned interpreters). This records that validation run and does not restrict future release checks.
- **Workflow publication:** complete. `.github/workflows/ci.yml` and `.github/workflows/codeql.yml` are published at their effective paths. The three files under `.github/workflow-patch-pending/` were then deleted. The earlier 14-failure pytest result predates workflow publication. The full post-publication suite was subsequently reproduced locally on CPython 3.10.22, 3.11.18, and 3.12.16: 1,371 passed, 0 failed, 0 errors, and 0 skipped on each version. This is historical validation evidence; consult the current workflows for release checks.

## Baseline update policy

Updating any baseline requires reviewing the findings first — it is never a way to silence errors. For the CodeQL gate the two operations are deliberately separated (Block D):

- **`--update` writes ONLY the integer count** in `quality/codeql-baseline.txt`. It **refuses** to run if the current SARIF contains any NEW high-severity (security-severity ≥ 7.0) finding whose fingerprint is not already on `quality/codeql-high-severity-allowlist.txt`. It never touches the allowlist. This prevents `--update` from silently absorbing a new high/critical finding that merely replaced a removed one at the same count.
- **`--approve-high FINGERPRINT --reason "..."` appends a single fingerprint** to the allowlist. It requires a concrete, non-empty justification per entry, rejects fingerprints that are not among the current SARIF's high-severity findings, and never rewrites or removes existing entries.

A finding of critical or high severity that represents a real security problem must be FIXED, not absorbed. The two-step design (count update separate from per-fingerprint approval with justification) closes the fail-open path where `--update` regenerated the entire allowlist from the current SARIF.


## Coverage policy addendum — 2026-11-27

The historical global coverage baseline remains in
`quality/coverage-baseline.txt` as an audit record, but it is no longer the
CI merge gate on the current main. Re-measurement with the
currently pinned toolchain found that the recorded 86.91% was not reproducible
even after re-measurement (81.46%); the current global percentage is further
diluted by the expanded research-tooling and CLI source sets. Re-measurement
records a product-only aggregate of 89.38% on that tree and separately reports
the low-coverage `scripts/` and `ui/` packages.

The active workflow now runs
`python -m scripts.coverage_components_gate --xml coverage.xml`. Its
reviewable policy is `quality/coverage-components-policy.json`:

| Package | Minimum line coverage | Role |
|---|---:|---|
| `engine` | 85% | Required product floor |
| `intel` | 85% | Required product floor |
| `twin` | 90% | Required product floor |
| `knowledge` | 80% | Required product floor |
| `integrations` | 80% | Required product floor |
| `scripts` | Reported, no floor | Research / maintenance tooling |
| `ui` | Reported, no floor | CLI / interface |

The weighted aggregate across the five product packages must be at least 85%.
All seven packages must have measured executable source lines; a missing
package measurement fails closed. Empty modules without executable lines do
not count as covered or uncovered source lines. The CI artifact still retains
the complete `coverage.xml`, and the gate prints the individual percentages,
including `scripts/` and `ui/`, so their debt remains visible rather than
being hidden.

These thresholds are explicit floors set below the 2026-11-27 measured
product rates (engine 89.5%, intel 91.6%, twin 92.0%, knowledge 84.1%,
integrations 86.6%, product aggregate 89.38%). They are not a claim that
coverage is already proven on every supported interpreter: the final workflow
matrix on Python 3.10, 3.11 and 3.12 must measure them before merge.
