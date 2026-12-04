# Product scope and safety boundaries — HACK THE MIRROR

This document describes the product as implemented. It is not a roadmap, certification statement or authorization to test any system.

## Purpose

HACK THE MIRROR is a defensive OT/ICS assessment and intelligence project. It helps authorized users reason about declarative industrial twins, curated source-attributed knowledge and supported operator-supplied evidence. Reports distinguish modeled facts, imported data, deterministic results and human conclusions.

The project is not a general-purpose scanner, exploitation framework, autonomous OT operator, vendor engineering suite, safety-system verifier or certification product.

## Current capabilities

- **Deterministic twin assessment:** analyzes synthetic or operator-defined models that explicitly declare `simulation: true`. Findings describe the model, not a physical device or production environment.
- **Bounded scenarios:** scenario actions use registered read-only observation and check handlers. The CLI does not provide a general model-to-shell or arbitrary command bridge.
- **Offline evidence workflows:** reads only supported, operator-supplied local inventory, telemetry and advisory files. Importers are format-specific; they do not collect live data or establish the authenticity of a source.
- **Reports and verification:** produces structured assessment output, manifests and integrity digests. Hashes detect changes to specific bytes; they do not authenticate a publisher, collector or operator.
- **Optional LLM assistance:** disabled by default and bounded to advisory work. It cannot authorize targets, add tools or expand deterministic execution authority.

Consult the relevant technical guides for the exact inputs, formats and limitations of each workflow.

## Authorization and operating boundaries

Users and their organizations are responsible for establishing authority to handle supplied files and perform assessments. Possession of a file, address, model or connector does not establish authorization; the software does not independently verify ownership or legal authority.

The product must not perform or claim to authorize:

- production discovery, active scanning, unsolicited probing or live production-device connections;
- authentication attempts, password guessing, credential collection or credential testing;
- exploitation, weaponized payloads, malware deployment, persistence, stealth or propagation;
- production PLC/RTU/DCS/SCADA/HMI writes, logic or configuration changes, or interaction with protective functions;
- autonomous target selection, arbitrary shell execution or model-generated executable actions.

A declaration of `simulation: true` is a model property, not proof of host or network isolation. The in-process socket guard is best-effort defense in depth and is not a security boundary. Disposable lab environments require isolation enforced outside the application.

## Evidence language

| Term | Meaning | Does not establish |
|---|---|---|
| **Catalogued** | A knowledge record exists with stated provenance and scope. | That a product is installed, affected or tested. |
| **Modeled** | A property is declared in a twin or synthetic fixture. | Physical device state or engineering accuracy. |
| **Imported** | Data was read from an operator-supplied file and may have been normalized or projected. | Completeness, authenticity, freshness or correctness of the source. |
| **Observed** | A literal value or event exists in a named input. | Maliciousness, completeness, authenticity or independent confirmation. |
| **Matched** | A deterministic rule links supplied or modeled evidence to a bounded knowledge record. | A confirmed incident or exploitable physical device. |
| **Inferred** | A deterministic join or analyst conclusion goes beyond a literal input field. | Direct observation or certainty. |
| **Unknown / inconclusive** | Required identity, evidence or evaluation is absent, ambiguous or insufficient. | A clean result or permission to guess. |

Use language no stronger than the retained evidence. Unknown firmware is neither vulnerable nor fixed. Vendor and NVD scores remain attributed to their respective sources. Simulated results must not be presented as physical observations or proof that a real safety function was validated.

## Optional LLM data handling

Prefer local processing and send only the minimum authorized context needed for an explicitly supported advisory task. Disclose when a remote provider receives a request. Apply documented size and parsing limits, redact sensitive identifiers where supported, and write the required metadata-only transfer audit before an outbound request; block the request if that audit cannot be recorded. Never put credentials, authorization headers, full prompts or full model responses in the transfer audit. Redaction is not complete data-loss prevention, and provider-side handling remains outside the project's control.

## Product claims

Do not claim universal OT/ICS coverage, guaranteed vulnerability discovery, field detection accuracy from synthetic tests, production safety, certification, authenticated evidence provenance, complete or anonymous LLM transfer, or live production testing. Coverage statements must name their denominator and distinguish catalogued, loaded, consumed and tested data. Passing a test supports only the behavior exercised by that test.

For implementation details, see the [architecture](architecture.md), [threat model](threat-model.md), [LLM data governance](llm-data-governance.md), [coverage matrix](coverage-matrix.md) and [knowledge review process](knowledge-review-process.md).