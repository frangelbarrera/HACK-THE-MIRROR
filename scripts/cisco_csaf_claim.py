#!/usr/bin/env python3
"""Append the Cisco CSAF 2025 ingestion claim, link it to CISCO-PSIRT, and
add an ingestion_report note to the catalogue entry. Text-preserving."""
import json
import re
from pathlib import Path

EV = Path(__file__).resolve().parents[1] / "research/cti"
CAT = EV / "master_dataset_catalogue.yaml"
LED = EV / "evidence_ledger.jsonl"

claim = {
    "claim_id": "CL-CISCO-CSAF-INGESTION-2025",
    "claim_type": "dataset_count",
    "entity": "CISCO-PSIRT",
    "claim_text": "Cisco CSAF 2025 corpus ingestion (181 advisories, full year, anonymous): 233 CVEs (180/181 carry >=1 CVE; 28 multi-CVE); CVSS max/adv critical=11 high=53 medium=114 low=0 unknown=3; 0/181 carry cpe:2.3 (ALL use Cisco-internal CSAFPID-NNNNNN handles; 23421 product entries, 4294 distinct CSAFPIDs, 3974/4294=93% appear in >=2 distinct advisories -> stable cross-doc Cisco handle, NOT CPE/SKU); 69484 known_affected refs. product-tree->CPE mapping NOT possible from CSAF alone (requires OAuth openVuln or NVD CPE cross-link).",
    "primary_source": {
        "name": "Cisco CSAF 2025 directory (full corpus fetched anonymously)",
        "url": "https://www.cisco.com/.well-known/csaf/2025/",
        "publisher": "Cisco PSIRT",
        "evidence_text": "181/181 advisories fetched (curl default UA, xargs -P 8, 3 retries, 27.8 MB); parsed with python3 -I (json stdlib). Stats: 233 CVEs, 0/181 CPE, 4294 distinct CSAFPIDs (93% cross-doc-reused), 23421 product entries, 69484 known_affected. Parsed records: research/cti/ingestions/cisco_csaf_2025_parsed.jsonl. Report: ingestions/cisco_csaf_2025_summary.md."
    },
    "retrieval_date": "2026-11-16",
    "value_kind": "measured",
    "review_result": "MEASURED first-hand (full 2025 corpus fetch + parse). Confirms CL-CISCO-PSIRT-CSAF-COUNT (584 across 2023-2025) with the 2025 subset (181) fully ingested. DEFINITIVE answer to the product-tree->CPE question: 0/181 CPE coverage + 93% CSAFPID cross-doc reuse -> CSAFPID is a stable Cisco-internal handle but there is NO public CSAFPID->CPE/SKU dictionary; CPE enrichment requires the OAuth openVuln API or NVD CPE matching by normalized product name.",
    "state": "MEASURED",
    "reasoning": "Turns the CSAF discovery into a measured ingestion with product-tree depth, CVSS distribution, and the definitive product-tree->CPE answer (not possible from CSAF alone). Metadata-only; anonymous; safe."
}

existing = {json.loads(line)["claim_id"] for line in LED.read_text().splitlines() if line.strip()}
if claim["claim_id"] not in existing:
    with LED.open("a", encoding="utf-8") as f:
        f.write(json.dumps(claim, ensure_ascii=False) + "\n")
    print("Appended CL-CISCO-CSAF-INGESTION-2025")
else:
    print("Claim already present")

# link into CISCO-PSIRT evidence_refs
text = CAT.read_text(encoding="utf-8")
m = re.search(r"(  - id: CISCO-PSIRT\n.*?)(\n  - id: |\Z)", text, re.DOTALL)
assert m, "CISCO-PSIRT block not found"  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
block = m.group(1)
cid = "CL-CISCO-CSAF-INGESTION-2025"
if cid in block:
    print("already linked")
else:
    erefs = re.search(r"(    evidence_refs: \[)([^\]]*)(\])", block)
    if erefs:
        new_refs = erefs.group(2).rstrip() + (", " if erefs.group(2).strip() else "") + cid
        block = block.replace(erefs.group(0), erefs.group(1) + new_refs + erefs.group(3), 1)
    # add a notes line pointing to the ingestion report
    if "ingestions/cisco_csaf_2025_summary.md" not in block:
        block = block.rstrip() + "\n    ingestion_report: research/cti/ingestions/cisco_csaf_2025_summary.md (181 advisories, 233 CVEs, 0/181 CPE, product-tree->CPE needs openVuln OAuth or NVD cross-link).\n"
    text = text[:m.start(1)] + block + text[m.end(1):]
    CAT.write_text(text, encoding="utf-8")
    print("Linked + ingestion_report note added to CISCO-PSIRT")
