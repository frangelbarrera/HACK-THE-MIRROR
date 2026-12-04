# Optional-integration test inventory

This inventory distinguishes optional integrations from the dependencies required
for ordinary development. It is generated at runtime by
`python -m scripts.test_inventory --format markdown` and enforced by
`python -m scripts.test_inventory --check`, optionally in strict mode with
`--require-installed`.

The regular `.[dev]` profile is allowed to omit optional integrations. The
release CI profile installs `.[dev,mcp]` and runs the strict guard as a
dedicated step (`.github/workflows/ci.yml`, "Optional-integration inventory
guard") immediately before the test suite:

```bash
python -m scripts.test_inventory --check --require-installed
```

| Integration | Extra | Test module | Why it is separate | Required in release CI |
|---|---|---|---|---|
| MCP connector | `mcp` | `tests/test_mcp_sdk.py` | Requires the optional MCP SDK; module-level `pytest.importorskip` skips the whole module when the extra is absent | yes |

## Guard behavior: collection plus runtime execution

Successful pytest collection alone is not evidence that an integration is
exercised. A module can collect tests and still skip every one of them at
runtime (function-level `pytest.importorskip`, `skipif` markers, conftest
hooks). The guard therefore has two halves, implemented in
`scripts/test_inventory.py`:

1. **Collection pass** - pytest `--collect-only` counts how many test items
   each declared module collects.
2. **Runtime probe** - when the declared package is importable, the module is
   present, and collection finds at least one test, the guard executes that
   single module with pytest (`-q --tb=no --no-header -p no:cacheprovider`,
   300-second timeout) and parses the final summary line. At least one test
   must actually execute: `passed`, `failed`, `xpassed`, and `xfailed` all
   prove execution. Pass/fail remains the job of the regular `pytest -q` step;
   the guard is only about silent skips.

The generated inventory reports, per integration, the number of collected and
executed tests, the runtime skip count, and exactly one status.

### Statuses

| Status | Meaning | Advisory `--check` | `--require-installed` |
|---|---|---|---|
| `exercised` | Tests were collected and at least one executed at runtime | pass | pass |
| `partially_skipped` | At least one test executed, but some were skipped or deselected; the skips are reported, never hidden | pass | pass |
| `runtime_skipped` | Tests were collected but none actually executed at runtime | violation | violation |
| `not_collected` | The module is present but pytest collects no tests for it | violation | violation |
| `package_missing` | The declared package is not importable; the probe never runs | allowed (reported) | violation |
| `module_missing` | The declared test module is absent from the repository | violation | violation |
| `probe_error` | The probe could not produce a trustworthy summary (timeout, crash, unparseable summary); unverified execution never counts as exercised | reported, not enforced | violation (fail-closed) |
| `runtime_skipped_documented` | All tests were skipped, but the `INTEGRATIONS` row declares `documented_skip` with a reason | pass (reported) | pass (reported) |

### Advisory local behavior versus strict CI behavior

- **Advisory (default `--check`, local development).** A documented,
  intentional absence of an optional extra stays green: the row reports
  `package_missing` and the runtime probe never runs. Silent skips that would
  hide a missing integration (`not_collected`, `runtime_skipped`) fail in
  advisory mode too - the guard never treats an undeclared skip as acceptable,
  even locally.
- **Strict (`--require-installed`, the release CI gate).** The declared package
  must be installed *and* its declared test module must prove at least one
  actually executed test. `package_missing` and `probe_error` become
  violations; a probe that cannot be verified fails closed rather than being
  counted as exercised. Successful collection alone is never accepted as
  evidence in either mode.
- **Onboarding** installs only `.[dev]` and does not run the guard; the strict
  gate is exclusive to the release CI profile.
- **`documented_skip` exception.** A row in `INTEGRATIONS`
  (`scripts/test_inventory.py`) may set `documented_skip` to a non-empty
  reason string, declaring that an all-skipped runtime result is intentional -
  for example, an integration whose simulator only exists in an isolated lab
  job. Such a row reports `runtime_skipped_documented` (reported, non-violating)
  instead of `runtime_skipped`, and the reason is surfaced in the JSON output
  (`documented_skip_reason`). No current row declares one, so today's CI
  outcome is unchanged; an undeclared all-skip always fails.

## Current integration state

- `tests/test_mcp_server.py` exercises the workspace boundary and offline
  assessment API without requiring the MCP SDK; it is not declared in the
  inventory table and therefore not probed by the guard.
- `tests/test_mcp_sdk.py` contains the actual FastMCP factory and tool
  registration tests. With the SDK installed, the probe executes the module
  and the inventory reports `exercised`. Without the extra, the row reports
  `package_missing` (advisory) or fails (strict).
- `tests/test_test_inventory.py` guards the whole contract: it verifies that
  every declared integration has an existing test module, that every declared
  extra exists in `pyproject.toml`, that each row declares its skip policy,
  and that the CI workflow really runs the strict guard step.

## Limitations

The guard's evidence is deliberately narrow, and this documentation must not
oversell it:

- **Only declared modules are probed.** A runtime skip hiding in a
  non-declared module (for example `tests/test_mcp_server.py`) is outside the
  guard's view by design. The `INTEGRATIONS` table declares which modules must
  prove execution; extend the table whenever a new optional integration is
  added.
- **The probe relies on pytest summary parsing.** It depends on the final `-q`
  summary line format (stable across the pinned `pytest>=7.4` range). If that
  format changes, the probe trips `probe_error` and fails closed - it never
  reports a false green.
- **Executed tests are not proof of field or product integration
  effectiveness.** The probe proves that the declared module's tests executed
  inside this repository's test environment. It says nothing about production
  devices, networks, or external systems, and pass/fail outcomes remain the
  regular test suite's job.
- **The probe re-executes the declared module in CI** - one extra single-module
  pytest invocation, on the order of seconds, before the same tests run again
  in `pytest -q`. This duplication is accepted in exchange for the anti-skip
  guarantee.
- **`documented_skip` reasons are free text declared in code** - reviewable in
  diffs, but not separately auditable at runtime.

## Adding a new optional integration

- Add a row to `INTEGRATIONS` in `scripts/test_inventory.py`, a dedicated test
  module that exercises the integration, and a CI install profile whenever a
  new optional extra is introduced to `pyproject.toml`. An incomplete addition
  fails `tests/test_test_inventory.py` locally before review.
- If an all-skipped runtime result is intentional for the new integration,
  declare `documented_skip` with a reason on its row; otherwise every declared
  test must actually execute.
