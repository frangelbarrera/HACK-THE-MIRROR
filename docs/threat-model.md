# Threat Model (of the tool itself)

Modeling framework: STRIDE-lite + abuse-case analysis. The asset we protect
is **trust**: users must be able to trust that the tool cannot become an
offensive weapon and that reports faithfully reflect runs.

## 1. What we protect

1. The safety contract (twin-only operation, no egress, allowlist).
2. The integrity of assessments (audit chain, deterministic core).
3. The knowledge base (must remain non-operational).
4. The user's environment (the tool must not leak data or make calls).

## 2. Abuse cases and mitigations

| # | Abuse case | Mitigation | Residual risk |
|---|---|---|---|
| A1 | Operator points the tool at a production network | Tool never opens sockets (net guard); operates only on in-memory model; twin must declare `simulation: true` | A "twin" that mirrors production 1:1 is still just data; the tool cannot reach the real system |
| A2 | Contributor adds exploit code to the KB | Review rules (`CONTRIBUTING.md`), schema constrains fields to descriptions; CI loads KB with strict validation | Social engineering in review - mitigated by requiring citations |
| A3 | LLM hijack: prompt injection makes the planner act out of scope | LLM can only reorder an existing plan; output validated against the exact step set; execution gated by SafetyGate | None material: worst case is a bad order |
| A4 | Attacker tampers with a report | Hash-chained audit log; head hash embedded in report; `verify_audit_log` detects edits | Low: chain assumes log file integrity is checkable by the reader. Documented limits: the chain is keyless, so an attacker with write access to *all* run artifacts could regenerate a consistent set; and tail truncation of the log alone is not detected - cross-check the report's embedded head hash and record count, or run the verifier against the report-integrity digests |
| A5 | Kill-switch bypassed by attacker to exfiltrate via engine | Egress guard is the enforcement point, not the kill-switch; engine has no HTTP client in execution path | A malicious plugin could attempt sockets - guard blocks; plugin review required |
| A6 | Malicious twin YAML (code execution) | `yaml.safe_load` only; no templating, no eval; strict vocabulary | Low |
| A7 | Tool used to fingerprint real defenses from lab data | Reports describe the model; no network interaction occurs | N/A by construction |
| A8 | Supply chain: dependency compromise | Dependencies: PyYAML only (runtime). Pin via lockfile in deployments; CI runs from source | Standard dependency risk |
| A9 | Safety layer removed by fork | MIT license permits forks; README/SECURITY make the contract explicit; forks are visible | Reputational/structural - cannot be solved in code |
| A10 | Optional LLM transfer exposes OT identifiers or secrets | Shared redaction policy removes credential fields and common OT identifiers; metadata-only local audit is written before transfer; missing/unwritable audit blocks request; remote endpoints require HTTPS | Free-text and proprietary identifiers may evade pattern-based redaction; endpoint retention remains provider-dependent |
| A11 | Malformed or adversarial LLM response alters plans or injects report content | Complete JSON objects with exact schemas; strict ID allowlists; bounded parsing; plain-text rationale sanitization; markdown metacharacters escaped in rendered reports; deterministic fallback | Syntactically valid but misleading rationales remain possible; model output is advisory, not factual evidence |
| A12 | Prompt injection authored into telemetry or scenario YAML steers LLM branch selection | Untrusted facts/descriptions are fenced behind explicit UNTRUSTED DATA markers and the system prompt declares them data, never instructions; selection is restricted to condition-matched transitions and re-validated against them; wire payload capped at 8 KiB | A crafted telemetry feed can still bias *which read-only checks run* (assessment distortion), never the effect set; the channel requires the operator to supply the hostile telemetry |

## 3. STRIDE notes

- **Spoofing**: the twin model is data; there are no identities to spoof
  inside the engine. LLM endpoint authenticates via bearer token (env var,
  never committed).
- **Tampering**: audit chain detects; KB cross-validation detects edited
  references; CI re-runs tests.
- **Repudiation**: hash-chained audit log binds actions to runs; reports
  embed chain head + planner name.
- **Information disclosure**: no telemetry, no outbound calls during
  execution (guarded), no report upload anywhere.
- **Denial of service**: rate limits + action budget per run; kill-switch
  aborts; the tool itself is short-lived.
- **Elevation of privilege**: the engine never executes KB content; the
  LLM never executes anything; plugins do not exist in v0.3.

## 4. Explicit non-goals

- Protecting *against* an adversary with full control of the host running
  the tool (out of scope: they can patch the binary of any tool).
- Serving as a compliance certificate. Reports are model-level statements.

## 5. Future hardening (roadmap)

- Sign assessments (detached signature over report + audit head).
- Optional `--paranoid` mode: egress guard active for the whole process
  lifetime, including planning.
- KB entry signing / provenance metadata.


## External LLM transfer controls

Optional LLM calls are outbound data transfers. Both code paths minimize context and require a successful local metadata audit before making a request. The audit excludes prompt bodies and credentials. See [llm-data-governance.md](llm-data-governance.md) for scope and residual risks.


Remote LLM providers must use HTTPS; plaintext HTTP is limited to loopback development endpoints. Standard HTTPS certificate validation remains the responsibility of the runtime TLS stack.


## Untrusted LLM responses

Provider output is untrusted input. Exact response schemas and engine-owned
identifier allowlists prevent the model from introducing new candidate or
transition IDs. Malformed, oversized, duplicated-key, extra-field or
wrong-type responses trigger deterministic fallback. Display rationales are
bounded and stripped of control characters, ANSI escapes and HTML-like tags;
they remain advisory and are not treated as evidence or instructions.


## CVE evidence provenance limits

CVE assessment reports include hashes of the curated record and local source
registry plus resolved source IDs, organization, type, URL and product-row
scope. These hashes detect changes to the local catalog inputs when compared
with a trusted copy; they do not authenticate upstream websites or prove that
a remote page was captured. Unresolved source references remain explicit.
Applicability and source attribution remain separate claims.
