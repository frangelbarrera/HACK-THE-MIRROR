# Knowledge review process

This process applies to changes in curated OT/ICS knowledge. Deterministic checks validate repository consistency; independent human review evaluates source meaning and safety. Neither provides mathematical certainty or guarantees that an external advisory has not changed.

## 1. Deterministic repository checks

Run locally:

```bash
python -m scripts.review_knowledge --format text
python -m scripts.review_knowledge --format json
```

The reviewer checks repository-internal consistency, including:

- source registry IDs, publishers, types and HTTPS references;
- record naming, required fields, review dates and source IDs;
- product/model/version evidence and explicit unknowns;
- source-attributed scores and valid ranges;
- review status, confidence and caveats;
- CVE-to-posture links, predicate syntax, asset types and known twin attributes;
- technique and playbook references, vocabulary and closed execution boundaries;
- derived invariants for technique chain roles and protocol default-port indexes.

These checks do not fetch every source, establish the truth of a vendor statement, prove version applicability or replace human review.

## 2. Independent evidence review

A maintainer independent of the change must review material factual and applicability claims. Use the criteria relevant to the record:

1. Open authoritative sources directly. Prefer the vendor advisory for affected products and mitigations, the CVE Program for CNA metadata, NVD for NVD-specific enrichment, CISA for KEV/ICS advisories, MITRE for ATT&CK identifiers and the relevant standards body for protocol facts.
2. Verify each claim against the exact passage, table, advisory revision and publication/update date. Do not rely on a search snippet or a secondary source as sole evidence.
3. Check exact vendor, product family, model/catalog number, hardware revision and firmware/software branch. Preserve product-specific differences and do not infer applicability from a port, banner or family name.
4. Keep publisher-specific CVSS values separate. Distinguish affected, fixed, not affected, no fix available, no fix planned and unknown.
5. Check schemas, ATT&CK IDs, asset fields, predicate semantics, cross-references and playbook/technique links against the implementation.
6. Review the operational boundary: commands and tool metadata remain inert unless a reviewed typed handler implements them; scenario behavior must remain within the authorized, bounded, read-only surface.
7. Look for contradictory evidence, overstatement, stale claims and assumptions. Record what remains unknown instead of resolving uncertainty by majority opinion or inference.

Record the sources and revisions checked, reviewer, date, claim-level outcome, caveats and required corrections in the change description or the repository's applicable review record.

## 3. Evidence and confidence policy

A reviewed intelligence record should include, where applicable:

- source IDs and direct HTTPS references;
- publication, update and review dates;
- exact product/version applicability or a clear caveat;
- scores attributed to their publishers;
- links to relevant posture, technique and other knowledge records;
- review status, confidence and caveats;
- an execution policy excluding exploit payloads and automatic device actions.

Confidence is about the evidence, not a promise of correctness:

- **high:** a primary source clearly supports the transcribed fields and exact applicability is mapped;
- **medium:** the source supports the core claim but a product matrix, branch mapping or configuration detail is incomplete; state the gap and do not use the record to automatically confirm an asset vulnerability;
- **low:** evidence is incomplete or conflicting; keep it out of automatic applicability decisions until resolved;
- **needs_review:** there is no release-ready conclusion.

Unknown version is neither vulnerable nor fixed. KEV absence is not evidence that a CVE has never been exploited. Vendor and NVD assessments may differ and must remain separate.

## 4. Review outcome

A knowledge change is ready only when the deterministic reviewer exits successfully, the relevant lint/safety/tests pass, source and applicability claims have independent review, and no blocking evidence or safety issue remains. Every medium- or low-confidence claim must be caveated and must not create a false confirmed finding.

Otherwise, block the change or preserve the claim as an explicitly caveated `UNKNOWN`/`needs_review`. Do not claim “zero hallucinations”; state what evidence was checked, which controls passed and what remains uncertain.