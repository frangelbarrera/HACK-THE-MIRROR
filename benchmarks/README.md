# Detection Benchmark Harness

Offline, deterministic and reproducible conformance benchmark for the
IDS-alert correlation engine (`engine/agent/detection.py`, consumed through
`scripts/run_read_only_assessment.py` and the agent runtime).

The harness runs a fixed catalogue of synthetic fixture cases through the
**public engine API only** — `load_twin`, `TwinScenarioAdapter`,
`load_detection_rules`, `correlate_alerts` — and compares the observed
behaviour against the expectations recorded in `fixtures/expectations.json`.
The correlation algorithm is never reimplemented, monkey-patched or relaxed.

## Purpose

The benchmark measures whether the engine, on synthetic fixtures:

- recognizes exact matches of detection-rule signatures and `signature_id`s,
- avoids attribution based on textual similarity, ports or ordinary traffic,
- links alerts **only** to IPs declared in the digital twin,
- distinguishes `confirmed`, `partial`, `not_observed` and `inconclusive`,
- preserves the difference between modelled data (the twin) and observed
  evidence (offline telemetry),
- rejects malformed technique ids, rule ids and telemetry identifiers instead
  of producing an implicit attribution.

## Scope and limitations (read this before quoting numbers)

- **These are conformance metrics, not quality metrics.** The results state
  that the engine behaves as specified *on these synthetic fixtures*. They are
  **not** real-world precision, recall, coverage or F1 estimates, and they say
  nothing about any production IDS, SIEM or OT network.
- **`matched` counts rule×alert evidence pairs, not distinct alerts.** An
  alert matched by two rules contributes 2 to `matched` against 1 to
  `observed`; `matched` may therefore exceed `observed` by design. None of the
  current fixtures exercises that case, so the semantics are pinned here
  rather than demonstrated.
- **Fully offline.** All inputs live in `benchmarks/fixtures/`. No downloads,
  no scanning, no network connections, no sensor or device interaction, no
  exploitation. The twin declares `simulation: true` and every IP in it is
  invented.
- **Exact-match semantics only.** The engine under test attributes a technique
  solely when an observed alert matches a user-authored rule exactly and the
  alert references an IP declared in the twin. Everything else is reported as
  `not_observed`, `inconclusive` or left unattributed.
- **Determinism.** Fixtures are static, the runner has no wall-clock inputs,
  and the JSON report is byte-identical across runs (only file hashes and
  counts, never timestamps or environment data).

## Layout

```
benchmarks/
├── README.md                        this file
├── run.py                           deterministic CLI runner (stdlib only)
└── fixtures/
    ├── expectations.json            case registry with expected outcomes
    ├── twin/benchmark_lab.yaml      synthetic twin (simulation: true)
    ├── rules/                       exact-match rule files
    ├── telemetry/                   offline JSONL telemetry, one per case
    └── malformed/                   intentionally invalid rules/telemetry
```

## How to run

From the repository root (requires the package's own dependencies only; the
runner adds none):

```bash
python benchmarks/run.py                                # report to stdout
python benchmarks/run.py --output benchmark-report.json # report to a file
python benchmarks/run.py --fail-fast                    # stop at first failure
pytest -q tests/test_detection_benchmarks.py            # harness tests
ruff check benchmarks tests/test_detection_benchmarks.py
```

Exit codes: `0` all executed cases passed, `1` at least one case failed,
`2` harness error (invalid expectations registry or unreadable fixtures).

The runner writes a JSON report with, per case: case id, expected and observed
status, `pass`/`fail`, rules evaluated, per-rule results (status, matched
alerts, linked asset ids, matched telemetry lines), alert counts (observed /
matched / linked-to-assets / matched-unlinked / unmatched), and, for rejected
cases, the rejection stage and error. Aggregates and SHA-256 hashes of every
consumed fixture are included for reproducibility.

## Case catalogue

| Case | Scenario | Expected |
|---|---|---|
| `case01-exact-signature-and-linked-asset` | Exact signature match; both alert endpoints are declared twin IPs | `confirmed` |
| `case02-exact-match-without-twin-ip` | Exact signature match; no endpoint is a declared twin IP | `partial` |
| `case03-text-similarity-is-not-a-match` | Alert textually resembles a rule signature but differs | `not_observed`, alert stays unattributed |
| `case04-ordinary-traffic-is-not-detection` | Ordinary Modbus/TCP reads and connections, no IDS alerts | `not_observed` |
| `case05-telemetry-without-matching-alert` | Telemetry loaded; alert matches no configured rule | `not_observed` |
| `case06a-no-telemetry-is-inconclusive` | Rules configured, no telemetry loaded | `inconclusive` |
| `case06b-no-rules-are-inconclusive` | Telemetry loaded, no explicit rules | `inconclusive`, zero attribution |
| `case07-multi-rule-partial-coverage` | Several rules, only some satisfied (one confirmed, one unlinked, one unobserved) | `partial` |
| `case08a-malformed-technique-id-rejected` | Rule `technique_id` violates the ATT&CK id pattern | `rejected` at rule load |
| `case08b-malformed-rule-id-rejected` | Rule `id` violates the identifier pattern | `rejected` at rule load |
| `case08c-duplicate-rule-ids-rejected` | Duplicate rule ids | `rejected` at rule load |
| `case08d-malformed-telemetry-signature-id-rejected` | Telemetry alert with negative `signature_id` | `rejected` at telemetry load |

## Adversarial fixture notes

Each negative case exists to prove a specific undue attribution **cannot**
happen:

- `case03` uses a look-alike signature *and* twin-declared endpoints on
  purpose: if the engine ever matched on similarity, or let twin IP proximity
  invent attribution, linked-asset counts would move and the case would fail.
- `case04` uses legitimate reads (`function_code` 3/4) and connections to the
  declared PLC and historian on their real ports: traffic and ports alone must
  never become a detection.
- `case05` points an unrelated alert at the declared HMI IP: an observed but
  unmatched alert must surface as `unmatched`, never as an attribution.
- `case02` keeps a true signature match but removes declared IPs: the result
  must degrade to `partial`, never to `confirmed`.
- `case06b` feeds telemetry containing a rule-matching alert *without* rules:
  the engine must stay `inconclusive` and evaluate zero rules.
- `case08a`–`case08d` prove malformed identifiers fail closed: the runner
  records `rejected`, `attribution_attempted: false`, and no correlation
  output is produced at all.

## Adding or changing cases

1. Add/adjust the fixture files under `benchmarks/fixtures/`.
2. Register the case in `fixtures/expectations.json` with its expected status,
   per-rule statuses and alert-count expectations.
3. Add a focused test in `tests/test_detection_benchmarks.py` if the case
   demonstrates a new behavioural boundary.
4. Re-run the three validation commands above. All cases must pass before the
   change is committed.

## Defect policy

If a benchmark case exposes an engine defect: **do not change the engine rules
or the correlation code to make the benchmark pass**. Document the defect,
then add a regression case that reproduces it, and let the normal review
process drive the fix. The harness intentionally fails closed: any drift
between recorded expectations and engine behaviour produces a failed case.
