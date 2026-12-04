# intelligence-corpus — curated intelligence data layer

The intelligence corpus is the curated intelligence data layer between the
research streams under `research/` (notably `research/cti/`) and the engine.
It holds normalized, schema-typed datasets, the record/claim vocabulary that
defines them, review records, and the architecture contract that governs how
the engine may consume them. Everything here is read-only from the engine's
point of view: records are published for review and query, never silently
promoted into runtime knowledge.

## Current contents

- `architecture/INTELLIGENCE-ENGINE-CONTRACT.md` — the v1 contract: pipeline
  stages, evidence semantics (`OBSERVED`, `MATCHED`, `DERIVED`, `INFERRED`,
  `MODELED`, `UNKNOWN`, `HUMAN_CONFIRMED`), record layers (Source, Dataset,
  Snapshot, Claim, Relationship), relationship predicates and the engine
  boundary.
- `normalized/` — four normalized packs. Each pack is a set of JSONL record
  files plus a `normalization-report.json` that records the integrity, license
  and promotion state at generation time:
  - `andromeda/` — cross-domain research dossier pack: 13 sources, 28
    datasets, 11 dossier reports, 4 malware profiles, 10 overlap assessments,
    18 snapshots and 10 claims.
  - `andromeda-evolution/` — OT/ICS lifecycle and vulnerability evidence pack:
    190 sources, 90 datasets, 123 claims, 109 relationships, 4 snapshots, 0
    quarantined relationships, plus a `source-reference-crosswalk.json` and a
    `quarantined_relationships.jsonl` that is currently empty.
  - `firmware-corpora/` — 6 firmware-corpus records (public research corpora
    inventory; no firmware images are acquired or executed).
  - `os-lifecycle/` — 41 OS/RTOS lifecycle records, 18 NVD count metrics, 4
    coverage records, 5 datasets, 9 snapshots and 6 sources.
- `registry/` — `claim-semantics.yaml` and `domain-taxonomy.yaml`, the shared
  vocabulary that claim records use.
- `reviews/` — `andromeda-evolution-block14.json`, a review record for the
  block-14 lifecycle expansion.
- `schemas/` — 9 JSON Schemas (claim, dataset, source, snapshot, relationship,
  firmware-corpus, os-lifecycle record, os-lifecycle coverage,
  os-lifecycle vulnerability metric).

## Promotion and runtime boundary

No automatic promotion. The normalization reports in each pack record a
conservative license policy (`REVIEW_REQUIRED` unless the captured terms
explicitly support more) and `runtime_activation: false`: no record in these
packs becomes engine-accepted query knowledge by itself. Claims keep their
evidence class and source references so every fact can be traced back to its
origin.

## Engine boundary

`engine/intelligence_corpus_reader.py` is the read-only adapter over
`intelligence-corpus/normalized/<pack>/`. It enforces workspace confinement,
a catalog allowlist, projected and sanitized record reads, review-state
gating, pagination and output caps, and it tags every finding with provenance
and an explicit evidence class. Its behavior is pinned by
`tests/test_centaurus_reader.py`; the os-lifecycle normalizer is pinned by
`tests/test_centaurus_os_lifecycle.py`.

## Normalizer tooling

The pack generators live in `scripts/intelligence_corpus/`. The raw intake
mirror that previously lived under `centaurus/raw/` (before the corpus root
was renamed to `intelligence-corpus/`) is no longer part of the repository,
so the committed normalized packs and their `normalization-report.json` files
are the authoritative artifacts; the normalizers describe how those packs
were derived from their original public sources.
