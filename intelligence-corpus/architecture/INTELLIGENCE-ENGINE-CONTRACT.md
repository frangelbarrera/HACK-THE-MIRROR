# Centaurus Intelligence ↔ Engine Contract (v1)

## Purpose
Centaurus owns acquisition provenance, immutable dataset snapshots, canonical entities/claims, correlation edges, quality state and query-ready read models. The engine consumes an explicitly published, versioned read model; it does not crawl sources or interpret raw research files at request time.

## Pipeline
1. **Source registration** — publisher identity, source type, access method, domain scope, authority and license disposition.
2. **Dataset registration** — logical collection, native format, native ID/version, declared scope and expected cadence.
3. **Snapshot acquisition** — preserve exact bytes, publisher revision, retrieval time, byte length and SHA-256. Large raw snapshots belong in a separately versioned artifact store; Git holds curated data, manifests, schemas and reports.
4. **Validation/quarantine** — strict schema, hash, provenance, referential, license and duplicate gates. Missing or contradictory requirements cause `REVIEW_REQUIRED` or `QUARANTINED`, never silent acceptance.
5. **Normalization** — map source-native records into canonical entities, claims and relationships while retaining native IDs and source payload references.
6. **Correlation** — evidence-backed links across vulnerability, product, component, firmware, platform, technique, threat actor, campaign, malware, indicator, control, detection, methodology and asset domains.
7. **Publication** — deterministic, versioned, read-only query views with complete manifests and validation reports.
8. **Engine consumption** — query stable entity IDs/facets and return evidence, provenance, confidence, applicability state and snapshot version with each finding.

## Evidence semantics
- `OBSERVED`: directly present in a source or measurement.
- `MATCHED`: deterministic match under an explicit rule and known identity/version scope.
- `DERIVED`: reproducibly computed from identified inputs.
- `INFERRED`: reasoned conclusion; never represented as direct observation.
- `MODELED`: output of a declared simulation or analytical model.
- `UNKNOWN`: insufficient, conflicting, unsupported or incomplete evidence.
- `HUMAN_CONFIRMED`: human review with reviewer and timestamp.

Unknown is a valid query result, not a null to silently infer. Graph proximity is not proof. Contradictory claims remain separate until an explicit resolution decision is recorded.

## Record layers
- **Source**: publisher, source type, authority, access and license.
- **Dataset**: logical collection published by a Source.
- **Snapshot**: immutable acquisition/version of a Dataset, identified by SHA-256.
- **Claim**: atomic proposition with subject, predicate, object, scope, time, evidence and semantics.
- **Relationship**: typed, evidence-backed link between canonical entities or claims.

## Initial relationship predicates
`AFFECTS`, `EXPLOITS`, `USES`, `INDICATES`, `MITIGATES`, `DETECTS`, `IMPLEMENTS`, `OBSERVED_ON`, `CORRELATES_WITH`, `PART_OF`, `SUPERSEDES`, `DERIVED_FROM`, `SAME_AS`, `CONTRADICTS`.

Every edge carries evidence, source snapshot IDs, supporting claim IDs, confidence, validity time and review state.

## Engine boundary
The future adapter must answer which facts apply to an exact product/component/version; which vulnerabilities, advisories, techniques, threats, controls and detections relate to it; how each link was established; what evidence supports it; and what remains unknown, stale, conflicting or under review.

Product family alone is not enough to infer asset applicability. Missing version identity stays `UNKNOWN`.

## Not in this phase
No changes to `engine/`, `integrations/mcp_server.py`, SafetyGate, handlers, execution policy or runtime catalogues. No network acquisition jobs, auto-promotion or production actions. Those follow after canonical normalization, replayable validation, correlation fixtures and a separately reviewed read-only adapter.
