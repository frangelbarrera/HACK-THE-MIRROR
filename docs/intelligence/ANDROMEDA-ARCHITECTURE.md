# ANDROMEDA — Universal Cybersecurity Intelligence Architecture

> Archived foundation specification dated 2026-11-13. Retained as provenance for claims in the normalized Centaurus research records, including the primary references in Section 11. It is not the current product scope or an active roadmap; see [product scope and safety boundaries](../product-charter.md).

## 1. Purpose and boundaries

Andromeda is the data acquisition, normalization, correlation and distribution plane for public cybersecurity intelligence. It must support IT, OT, IoT, mobile, networking, telecommunications, embedded software, industrial automation, robotics, drones and consumer electronics.

It extends the knowledge corpus, not the assessment engine's authority. Imported records are not executable instructions, scan targets, proof of device presence or automatic vulnerability findings. The current passive/read-only production boundary and explicit clone/lab safety gates remain unchanged.

Reuse rather than replace:
- scripts/ingest_ot_intel.py: offline CVE JSON 5 and KEV normalization;
- scripts/import_csaf.py plus knowledge.csaf and knowledge.csaf_store: CSAF 2.0 parsing and immutable revision storage;
- engine/cve_matrix.py and engine/cve_intelligence.py: exact-identity/version matching semantics;
- knowledge/intelligence/sources.yaml: existing curated source registry.

The bulk intelligence plane needs its own schemas and storage. A later promotion bridge may create selected curated records after review.

## 2. Logical layers

### Source catalog
One entry per upstream feed/dataset/portal: stable source ID, publisher, domains, data format, acquisition method, canonical origin, update cadence, incremental strategy, license state, attribution obligations, redistribution decision and review date. The starter inventory is knowledge/intelligence/research-source-catalog.yaml.

### Raw source artifacts
Preserve original downloaded bytes as immutable artifacts outside application Git. Each artifact records source ID, canonical/final URL, UTC retrieval time, publisher dates/revision, HTTP validators or Git commit, SHA-256, byte length, media type, license reference, parser version and acquisition/validation status.

Do not rewrite a raw artifact in place. Corrections and retractions create new observations. If license terms forbid storing full source content, retain only permitted metadata, links and integrity details.

### Normalized source records
A normalized record is a source-preserving projection, not a replacement for the publisher's record. Retain original identifiers, title/description claims, affected product/version assertions, taxonomies, publisher-specific scoring observations, exploitation signals, source URLs, revision state and timestamps.

### Canonical vulnerability entity
Connect source records with explicit identifier and relationship edges. A CVE can link to GHSA, OSV, RHSA and vendor advisory records; one advisory can reference multiple CVEs; one CVE can appear in many advisories. Keep every source record queryable.

Deduplication is identity-first: exact shared identifier, explicit upstream alias, or reviewed relationship. Never automatically merge by title, fuzzy description or shared vendor/product.

### Product identity graph
Represent vendor/brand, product family/line, exact model, hardware revision, catalog/order/MLFB/part number, architecture, chipset, OS, package ecosystem, firmware/software/build and components. Support CPE, PURL and SWID where available, but do not replace vendor-native identifiers.

Relationships include vendor_of, family_of, model_of, component_of, firmware_for, runs_on, contains_package, derived_from and affected_by. Every edge needs evidence and confidence. A family label is not an exact model; a port/banner is not identity evidence.

### Exploitation reference graph
A separate object links exploit/PoC references to CVEs/products. Store reference ID, repository/publisher, URL/revision, claimed CVEs and versions, artifact type, author, file-level license, hash where lawful, safety classification and review state.

Default is metadata-only. Do not vendor exploit code, payloads or shellcode into the core corpus. Do not execute templates or modules during ingestion. Any future lab execution is separately approved and isolated.

## 3. Ingestion pipeline

The system is split into acquisition and normalization.

Acquisition adapter:
- accepts a registered source ID, not arbitrary URLs;
- enforces origin allow-list, TLS, timeout, response-size limit, content-type validation and bounded retries;
- respects source-specific rate limits and service terms;
- supports conditional HTTP, API date windows, Git deltas, release assets or full snapshots;
- records exact artifact hashes and retrieval metadata;
- never runs scripts, binaries, macros, templates or code contained in downloaded sources;
- never sends customer inventory or secrets to an upstream source.

Normalizer:
- validates upstream schema/version where available;
- preserves source-native fields and unknown fields as structured warnings;
- keeps source-specific scores/vectors and affected-version syntax;
- quarantines malformed, unsupported, oversized or license-blocked records;
- reports accepted, duplicate, rejected, skipped and updated counts;
- runs offline and deterministically over local captured artifacts.

Correlation/enrichment:
- connects identifiers with explicit relationships;
- retains conflicts in publisher-scoped assertions;
- adds KEV/EPSS/SSVC as dated observations;
- adds CPE/PURL/catalog/firmware mappings without turning them into asset facts;
- sends fuzzy duplicates to review, never auto-merges them.

Curated promotion:
- primary-source review;
- exact product/version interpretation;
- license approval;
- counter-evidence and revisions considered;
- deterministic knowledge review and tests;
- human approval.

Existing assessment gates remain the final authority for findings.

## 4. Synchronization model

A source declares one mode: full_snapshot, incremental_git, incremental_api, rolling_delta or manual_research.

Checkpoint advances only after an entire batch validates and the resulting snapshot is committed atomically. Re-running the same artifact must be idempotent. Handle deletions, withdrawals, upstream corrections, API pagination, date-window boundaries, time skew, schema evolution and missed-checkpoint recovery.

CVE List V5 uses Git-backed updates and daily baseline/hourly delta assets. NVD exposes API 2.0 and modified-date filters. EPSS publishes a daily full CSV and recommends the CSV/archive for bulk sync rather than per-CVE API calls. OSV provides GCS bulk data. These require distinct adapters.

## 5. Product and version matching

Preserve source-native version string, version scheme, introduced/fixed/last_affected/limit events, inclusive/exclusive boundaries, architecture/platform selectors, exact product variant and source status.

A comparator evaluates only schemes it explicitly supports. Unsupported scheme or incomplete identity yields UNKNOWN/NEEDS_REVIEW. SemVer, RPM/Debian epochs, Siemens dotted-hyphen firmware, vendor update strings and package-specific ranges need scheme-aware adapters and tests.

SBOM identities should link package-level PURL/CPE/SWID to component versions and parent products. A component match does not automatically prove the appliance is vulnerable in deployment context.

## 6. Scoring and exploitation signals

A score/signal is a publisher-attributed observation with timestamp:
- CVSS: system, version, score, vector, publisher;
- EPSS: model, score, percentile, scored date;
- KEV: catalog membership, date added, due date, catalog snapshot;
- SSVC: decision system/version, values, source and date;
- vendor exploitation claims: source, date, scope and confidence;
- PoC: link, revision, file-level license, claimed CVE and review state;
- in-the-wild report: publisher, observation window, product scope and confidence.

CVSS is not exploitation probability. EPSS is not confirmation of exploitation. KEV is time-sensitive. PoC availability is not proof of exploitation in the wild. Never average publisher CVSS scores.

## 7. Storage and packaging

Git stores code, schemas, source manifests, fixtures and curated examples. Large raw snapshots, deltas, normalized bulk records, indexes and historical score observations belong in a separate immutable data/artifact store.

Benchmark compressed JSONL, Parquet, SQLite and DuckDB for import speed, incremental updates, footprint, query latency, history, cross-platform support, offline packs and reproducibility before choosing.

A data release contains schema versions, source snapshot IDs/timestamps, licensing report, accepted/rejected/review-needed counts, indexes, checksums, build commit/tool versions and no secrets or forbidden payloads. Support small core and optional domain packs; offline assessment must work after pack installation.

## 8. Licensing findings

Software license and dataset/content license are separate.
- CVE Program Terms permit reuse subject to terms and MITRE copyright/license reproduction.
- CISA KEV GitHub mirror states CC0-1.0.
- OSV aggregates ecosystems with different licenses; preserve per-source/per-record rights.
- GitHub Advisory Database is CC-BY-4.0.
- Red Hat Security Data is CC-BY-4.0 with attribution.
- FIRST EPSS is freely downloadable; confirm redistribution terms before mirroring.
- Debian Security Tracker needs explicit redistribution-license review.
- Microsoft MSRC and Apple advisories are authoritative references; review data/API terms before bulk redistribution.
- Vendor PSIRT terms vary; preserve attribution and prefer links/factual metadata until cleared.
- Exploit-DB is GPL-2.0; Metasploit core is BSD-3-Clause with third-party/file-level exceptions; Nuclei templates are MIT as a repository but some templates are active probes.

Public availability or a free API is not blanket redistribution permission.

## 9. Operational safeguards

Origin allow-list; no arbitrary URL/command/script execution; no exploit execution; no customer inventory upload; strict archive/JSON nesting/size limits; path traversal/symlink-safe storage; hash/schema validation; dependency pinning; license gates; quarantine; privacy-reviewed logs; offline normalizers; immutable snapshots; signed release manifests in a later lane.

## 10. First implementation sequence

1. Validate schemas and manifest against representative CVE JSON 5, OSV, NVD and CSAF fixtures.
2. Add source-manifest validator and adapter protocol; keep normalizers network-free.
3. Implement CVE List V5 baseline/delta ingestion with hashes and count reconciliation.
4. Add NVD as separate publisher assertions and CPE relations.
5. Add KEV and FIRST EPSS daily observations.
6. Create local queryable index and first metrics report.
7. Add OSV and CSAF/vendor adapters.

Do not begin with a full vendor web crawler or mass PoC download. Prove licensing, provenance, versioning, reconciliation and deduplication first.

## 11. Primary references

Global: https://github.com/CVEProject/cvelistV5 ; https://www.cve.org/Legal/TermsOfUse ; https://github.com/CVEProject/cve-schema ; https://nvd.nist.gov/developers ; https://services.nvd.nist.gov/rest/json/cves/2.0 ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; https://github.com/cisagov/kev-data ; https://www.first.org/epss/data ; https://api.first.org/epss ; https://euvd.enisa.europa.eu/

Ecosystems and OS: https://google.github.io/osv.dev/data/ ; https://google.github.io/osv.dev/api/ ; https://github.com/google/osv.dev ; https://github.com/github/advisory-database ; https://access.redhat.com/security/data ; https://www.debian.org/security/index.html ; https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API ; https://source.android.com/docs/security/bulletin ; https://support.apple.com/100100

Industrial: https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html ; https://github.com/cisagov/CSAF ; https://www.cisa.gov/news-events/ics-advisories ; https://cert-portal.siemens.com/productcert/ ; https://www.rockwellautomation.com/en-us/trust-center/security-advisories.html ; https://www.se.com/ww/en/work/support/cybersecurity/ ; https://global.abb/group/en/technology/cyber-security ; https://developer.cisco.com/docs/psirt/ ; https://help.axis.com/en-us/security-advisories ; https://security.dji.com/en/guidelines

Identity and references: https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe ; https://github.com/package-url/purl-spec ; https://spdx.dev/ ; https://cyclonedx.org/ ; https://github.com/asymmetric-effort/exploit-database ; https://github.com/rapid7/metasploit-framework ; https://github.com/projectdiscovery/nuclei-templates ; https://github.com/mitre-attack/attack-stix-data

This is an initial research map, not an assertion that every source is approved for bulk redistribution or has an available stable API. Verify each feed's current documentation and terms before implementation.
