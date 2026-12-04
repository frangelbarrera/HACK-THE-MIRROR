# Supply-Chain Security Policy and Audit


Status: the supply-chain hardening changes are merged into `main`.
The original audit examined the pre-pinning `main` revision;
the hardening implementation and subsequent evidence-capture changes were
integrated afterwards. This document distinguishes historical audit findings
from the current repository state.

Audit date: 2026-11-02. Methods included clean dependency resolution,
point-in-time OSV/GHSA vulnerability scanning with `pip-audit`, two-build
wheel reproducibility checks, and manual review of CI, packaging metadata and
security policy. Vulnerability scan results are snapshots of the advisory
databases at scan time, not a continuous guarantee.

Post-hardening verification recorded:
- CI-parity installs under `PIP_CONSTRAINT=requirements-ci.txt` on Python
  3.10.22, 3.11.18 and 3.12.16, with no applicable pin drift.
- Full suite: **507 passed** on each Python version in the supply-chain PR
  verification.
- `ruff check .` clean and a fresh `pip-audit` scan reporting zero known
  vulnerabilities at that scan time (35 audited distributions at the
  original audit revision; the closure grew to 40 pinned
  distributions - 38 plus two 3.10-only backports - by the time the closure PR
  landed, and the F-03 numbers describe that state).
- Both hardening PR CI runs completed successfully (2026-11-02).
  Both PRs are now merged into `main`.
- The combined tree after benchmark and supply-chain integration recorded
  **538 passed** on Python 3.12 in the merge verification.

The GitHub Actions workflow is configured for pushes to `main`, pull
requests and manual dispatch. Its matrix targets Python 3.10, 3.11 and 3.12
on `ubuntu-24.04`. Passing historical runs do not guarantee that future runs
will pass; consult the live Actions page for current release evidence.

## 1. Objectives and non-goals

This document defines the project's software supply-chain policy: dependency
management, build reproducibility, CI/CD hardening, artifact integrity, and
the vulnerability-response process. It deliberately does **not** cover the
runtime evidence chain (scenario evidence, audit JSONL) or the evaluation
snapshots produced by the parallel evidence-capture line; section 8 defines
the interface between both efforts.

As everywhere else in this repository: no active probing of OT networks, no
downloads at assessment time, and no claim of guarantees this tooling cannot
make.

## 2. Findings register (original audit revision)

| ID | Severity | Historical finding | Current disposition |
|---|---|---|---|
| F-01 | High | Third-party GitHub Actions were pinned to mutable tags (`actions/checkout@v4`, `actions/setup-python@v5`). A moved tag or a compromised action repository would execute arbitrary code inside CI with access to repository content. | Fixed: both actions pinned to immutable commit SHAs with the released version in a comment; conformance test added (`test_workflow_actions_are_pinned_to_immutable_shas`). |
| F-02 | Medium | No automated dependency update or vulnerability-scanning loop (no Dependabot, no scanner configuration). Vulnerabilities would only be discovered by accident. | Fixed: `.github/dependabot.yml` added (pip + github-actions, weekly, grouped minor/patch, capped open PRs). |
| F-03 | Medium | CI installed unpinned transitive dependencies. Every build resolved whatever versions PyPI served that day: non-reproducible environments and silent adoption of newly published (potentially compromised) releases of the transitive tree (26 distributions including `mcp` itself). | Fixed: `requirements-ci.txt` pins the exact verified closure (40 distinct pins: 38 distributions on Python 3.11/3.12 including `pip` and `setuptools`, plus two 3.10-only backports as `python_version`-gated entries); CI installs through `PIP_CONSTRAINT`; conformance test enforces pin format and required entries; the frozen environment is verified against the applicable pins on every matrix Python. |
| F-04 | Medium | Wheels were not byte-reproducible: two builds of the same tree produced different SHA-256 hashes because zip entries embedded file mtimes. Integrity verification across rebuilds was impossible. | Fixed: CI builds with `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)`; byte-identical rebuilds verified empirically and locked in by `test_wheel_is_byte_reproducible_with_source_date_epoch`. |
| F-05 | Medium | `actions/checkout` persisted the runner's `GITHUB_TOKEN` credentials for the whole job (default behaviour), although no step needs repository write access. | Fixed: `persist-credentials: false`. |
| F-06 | Low | No job timeout: a hung job would consume runner minutes until the default 6-hour limit. | Fixed: `timeout-minutes: 30`. |
| F-07 | Low | No machine-readable inventory of shipped components (SBOM) and no checksum manifests for build artifacts. | Fixed: `scripts/generate_sbom.py` (stdlib-only, deterministic CycloneDX 1.5) and a `sha256sum` manifest over `dist/` are produced in CI; SBOM determinism and coverage are tested. |
| F-08 | Low | CI ran on the mutable `ubuntu-latest` alias: toolchain drift across builds without any repository change. | Fixed: runner pinned to `ubuntu-24.04`. |
| F-09 | Info | `docs/ci-workflow.yml` was a stale, explicitly-labelled documentation copy of the workflow; it no longer resembled the live configuration. | Fixed (R-05 executed 2026-11-02): the copy was deleted; the live configuration is `.github/workflows/ci.yml`. |
| F-10 | Info | `setup-python` pip cache had no dependency-path, so cache keys were not tied to the pinned constraint set. | Fixed: `cache-dependency-path: requirements-ci.txt`. |
| F-11 | Medium | At the original audit revision, the configured CI workflow had never executed on GitHub: the Actions API listed zero workflows and zero runs, and the repository settings endpoint could not be inspected with the audit token (403), so "Actions disabled repo-wide" was the most consistent explanation. Consequence: the advertised matrix gate was not enforced remotely; all assurance was local. Not fixable from code — a repository-settings change. | **Closed (R-07):** Actions was enabled in the repository settings on 2026-11-02. GitHub Actions then executed successfully for both hardening PRs; both were merged. The matrix now runs on every push to `main` and every pull request. |

Controls already adequate at audit time (no change required):

- `permissions: contents: read` at workflow level: least privilege, and no
  repository secrets are referenced anywhere in the workflow.
- Pull requests from forks get the same read-only token and no secret
  material; the workflow performs no privileged operations, so fork PRs are
  safe to run.
- Runtime dependency surface is minimal by design: a single direct runtime
  dependency (`PyYAML>=6.0`). The larger trees (`mcp`, `dev`, build tooling)
  are all optional or CI-only.
- `SECURITY.md` defines a private-vulnerability reporting path (GitHub
  Security Advisory) and an explicit supported-versions table.

## 3. Dependency policy

1. **Ranges are the contract.** `pyproject.toml` declares consumer-facing
   ranges (`PyYAML>=6.0`; `pytest>=7.4`, `ruff>=0.4`, `jsonschema>=4.22,<5`;
   `mcp>=1.28,<2`). Ranges change only for deliberate compatibility decisions.
2. **CI resolves inside a pinned set.** `requirements-ci.txt` records the
   exact closure CI verifies. It is updated by Dependabot and must be extended
   in the same change that adds a dependency. The file also pins `pip` and
   `setuptools` to remove toolchain drift.
3. **Upper caps are security-relevant, not cosmetic.** `mcp>=1.28,<2` exists
   because MCP 2.x renamed its public API (`FastMCP` → `MCPServer`); the cap
   prevents an accidental major-version adoption that would fail at runtime.
   Caps are lifted only with a reviewed migration.
4. **Update cadence and response targets.** Dependabot proposals are reviewed
   weekly. Vulnerability response targets: critical/high dependency
   advisories acted on within 7 days (constraint bump or cap), medium within
   30 days, low with the next planned change. Any exception is recorded in
   the PR description.
5. **No unjustified dependencies.** Every added dependency needs a stated
   reason in its introducing PR, a maintenance-status check (release
   activity, known advisories), and — if CI-visible — a pin in
   `requirements-ci.txt`.
6. **Audit tooling.** `pip-audit` (OSV/GHSA) is the reference scanner for
   point-in-time audits; it is intentionally *not* a project dependency.
   At the audit revision it reported zero known vulnerabilities for the full
   closure (`PyYAML 6.0.3`, `mcp 1.30.0`, `pydantic 2.14.2`, `cryptography
   50.0.2`, `jsonschema 4.26.0`, `pytest 9.2.0`, `ruff 0.17.3`, among others).

## 4. Build reproducibility

- Wheels build under a fixed `SOURCE_DATE_EPOCH` (the HEAD commit time in CI),
  producing **byte-identical artifacts for the same commit and tree**. Two
  builds of the audited revision with `SOURCE_DATE_EPOCH` fixed produced the same
  SHA-256; without it, they differed. This is enforced by a test, so a future
  packaging change that silently breaks determinism fails CI.
- CI installs through `PIP_CONSTRAINT=requirements-ci.txt`, so the tested
  environment is identical across the 3.10/3.11/3.12 matrix and across time.
- Known limitations (documented, not yet eliminated):
  - PEP 517 build isolation installs `setuptools` from PyPI into an isolated
    build environment. `PIP_CONSTRAINT` is inherited by that environment, and
    `setuptools==84.2.1` is pinned in the constraints file, but the exact
    version used inside isolation is not independently asserted. Mitigation:
    the recorded wheel hash in `SHA256SUMS` makes any backend drift visible.
  - The pinned runner image (`ubuntu-24.04`) is updated in place by GitHub;
    fully hermetic builds would require a containerized job (pending
    recommendation R-03).

## 5. CI/CD hardening baseline

Three workflows provide deterministic verification, consumer simulation and
continuous dependency-advisory monitoring, with deliberately different trust
models:

- **`.github/workflows/ci.yml` - the verification environment.** It
  resolves inside the pinned closure and guarantees:

1. Third-party actions pinned to immutable commit SHAs, version documented in
   a comment; conformance tests fail any future mutable ref.
2. Workflow-level `permissions: contents: read`; no secrets referenced;
   checkout drops credentials (`persist-credentials: false`).
3. Job timeout (30 minutes) and pinned runner image.
4. Deterministic, pinned installation; deterministic wheel build with
   checksum manifest and informational SBOM.
5. Unchanged behaviour elsewhere: matrix (3.10/3.11/3.12), `fail-fast: false`,
   ruff, safety self-test, knowledge review, full test suite.
6. Superseded runs are cancelled (concurrency group); the built wheel,
   SBOM and `SHA256SUMS` are uploaded as retained artifacts; pushes to
   `release/*` run the same matrix so release snapshots carry CI evidence.

- **`.github/workflows/onboarding-validation.yml` - the consumer
  simulation.** It intentionally installs the *documented consumer
  command* (`pip install -e ".[dev]"`, no `PIP_CONSTRAINT`) on a clean
  Ubuntu 24.04 runner, then exercises the documented user journey (safety
  self-test, twin validation, water-treatment assessment, offline
  baseline + manifest verification, scenario run, benchmark, knowledge
  review, ruff, full suite) plus an isolated Docker Modbus lab job. The
  unpinned resolution is an accepted exception: its breakage signal is CI
  itself (if the unconstrained consumer install breaks, this workflow is
  the one that turns red). It shares the same hardening baseline: SHA-
  pinned actions, `permissions: contents: read`, `persist-credentials:
  false`, pinned runner image, job timeouts and a concurrency group.

- **`.github/workflows/dependency-audit.yml` - continuous advisory signal.** It
  runs weekly (Monday 08:23 UTC), on changes to the dependency contract, and
  on manual dispatch. Its matrix scans Python 3.10, 3.11 and 3.12 using
  `pip-audit==2.10.1` against OSV. It audits the complete exact-pin closure in
  `requirements-ci.txt` with `--no-deps --strict`: resolver-free mode is valid
  here because that file explicitly lists the resolved packages and
  interpreter-specific pins. No vulnerability IDs are ignored and no
  automatic fixes are applied. A known advisory or incomplete collection
  fails the job; triage follows the response targets in Section 3. The job
  needs read-only repository access and public advisory-feed access only.
  Tool reference: [pip-audit on PyPI](https://pypi.org/project/pip-audit/).

Dependency and scanner ownership is recorded in `.github/CODEOWNERS`; the
repository maintainer `@frangelbarrera` owns dependency pins, Dependabot
configuration, the scheduled audit workflow, this policy and `SECURITY.md`.
CODEOWNERS routes matching changes for review but does not itself require an
approval; that enforcement still depends on a repository ruleset/branch
protection setting.

Fork pull requests execute with a read-only token and without secret access;
the workflow contains no privileged steps, so no fork-specific gating is
required. If a future workflow ever needs write access (for example, publishing
releases), it must use a separate job-scoped `permissions:` block and an
environment with explicit reviewers.

## 6. Artifact integrity, provenance and authenticity

These three properties are different and must not be conflated:

- **Integrity** — "this artifact is exactly the bytes that were produced."
  Provided today: CI emits `dist/SHA256SUMS` covering the wheel and the SBOM,
  and the wheel is reproducible from the same commit (Section 4). Anyone can
  rebuild and compare.
- **Provenance** — "these bytes were produced by this commit, this workflow,
  this repository state." Partially provided today: CI logs plus the
  reproducible build link a hash to a commit. Not yet materialized as a
  verifiable statement (pending recommendation R-01).
- **Authenticity** — "a trusted party cryptographically signed this."
  Not provided yet (pending recommendation R-01): no release channel exists,
  so there is nothing to sign. Do not mistake the SBOM for a signature: it is
  an inventory, not a proof.

## 7. SBOM policy

`scripts/generate_sbom.py` emits CycloneDX 1.5 JSON from installed
distribution metadata: standard library only, sorted and timestamp-free, with
a deterministic UUIDv5 serial number. CI stores it next to the wheel and
includes it in the checksum manifest. The SBOM describes the **tested
environment** (the project distribution and its full closure), which is the
honest scope: it does not claim to inventory anything beyond what was
installed and verified. Test coverage: determinism, root component, declared
dependencies present, sorted components with purls, and fail-closed behaviour
when the project is not installed.

## 8. Interface with the evidence-capture line

The parallel workstream ships offline-assessment reproducibility manifests
(`engine.assessment_manifest`, documented in `docs/assessment-manifest.md`):
an input fingerprint (SHA-256 per input, engine/Python version, `GITHUB_SHA`,
execution settings) with a canonical-JSON self-digest. That line owns
**runtime evidence**; this policy owns **build/release integrity**. Neither
re-implements the other. The concrete interfaces:

- The manifest already records the engine version and, when present, the
  `GITHUB_SHA` it ran under. The build-integrity complement from this line is
  the wheel checksum for that exact commit (`dist/SHA256SUMS`) plus the SBOM
  of the tested dependency environment: together they answer "which exact
  tooling bytes produced this evidence". The manifest should reference these
  by hash, never by embedding an SBOM copy.
- Dependency environment: an assessment manifest that wants a replayable
  environment statement should record the SHA-256 of `requirements-ci.txt`
  alongside the Python version; this file is the definition of "the verified
  dependency set" for the matrix CI verifies. This is a proposal for that
  line's schema, not an implementation here.
- Report integrity (added on `main`): full assessment JSON reports
  now carry canonical SHA-256 integrity digests, consumed by the offline
  verifier. That covers the *content* of an assessment; the build-integrity
  artifacts of this policy cover the *tooling* that produced it. A report
  digest plus the wheel checksum of the producing commit close that loop; both
  remain integrity mechanisms without authentication, so R-01 applies to both
  alike.
- Authentication gap (explicit in both documents): the manifest digest detects
  accidental changes but does not authenticate an author, and the artifacts in
  section 6 carry integrity hashes but no signatures. When recommendation
  R-01 (attestations/signatures) is implemented, it must cover both the build
  artifacts and the assessment manifests, using one mechanism rather than two.

## 9. Pending recommendations

- **R-01 (authenticity):** when a release channel exists, publish SLSA v1
  attestations (or equivalent) generated in CI with GitHub OIDC, and sign the
  `SHA256SUMS` manifest. Until then, state plainly that artifacts carry
  integrity hashes but no signatures.
- **R-02 (verify Dependabot semantics):** after the first Dependabot cycle,
  confirm it keeps `requirements-ci.txt` fresh; if it treats the file as a
  plain manifest instead of a constraint set, add a CI drift check
  (`pip install` resolves exactly the pinned versions).
  *First-cycle outcome (2026-11-02):* Dependabot immediately proposed an
  out-of-range major bump (mcp 2.3.0, widening the declared `<2` cap in
  `pyproject.toml`), confirming it will widen declared ranges for major
  releases. The proposal was closed unmerged and an explicit `ignore` rule
  (`mcp >=2`) now guards the cap; the action-bump proposals are held until
  the Actions matrix can validate them.
- **R-03 (hermetic builds):** run CI in a pinned container image to remove
  runner-image drift entirely.
- **R-04 (scanner in CI) — done 2026-11-02:** scheduled dependency audit
  added in `.github/workflows/dependency-audit.yml`. It runs every Monday at
  08:23 UTC, on dependency-contract changes, and by manual dispatch; scans the
  complete pinned closure on Python 3.10/3.11/3.12 with pinned
  `pip-audit==2.10.1`, OSV, `--no-deps --strict`, no ignored findings and no
  auto-fix. The CI workflow itself installs no new consumer dependency.
  `.github/CODEOWNERS` assigns dependency/security workflow review and triage
  ownership to `@frangelbarrera`. GitHub ruleset enforcement of code-owner
  approval remains a repository-settings follow-up.
- **R-05 (retire stale copy) - done:** `docs/ci-workflow.yml` was deleted
  on 2026-11-02; nothing else in the repository referenced it.
- **R-06 (hash-pinned constraints):** `pip-audit` advises auditing fully hashed
  requirement sets. Once Dependabot's handling of hash-pinned constraint files
  is confirmed, extend `requirements-ci.txt` with `--hash` entries and install
  CI with `--require-hashes`, so every CI build verifies artifact integrity at
  download time.
- **R-07 (actually run CI) — closed:** GitHub Actions was enabled in the
  repository settings on 2026-11-02. The matrix has since executed successfully
  on both hardening PRs, and runs on every
  push to `main` and every pull request. Branch protection on `main` (requiring
  the matrix to pass before merge) remains a worthwhile follow-up so the gate
  cannot be bypassed by merging with red checks; the current audit token could
  not independently verify branch-protection settings.
