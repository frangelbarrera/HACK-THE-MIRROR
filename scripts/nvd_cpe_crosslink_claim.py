#!/usr/bin/env python3
"""Append the Tier 3 NVD CPE cross-link claim, link to NVD-CPE-MATCH, and
update CISCO-PSIRT notes with the CPE-recovery result. Text-preserving."""
import json
import re
from pathlib import Path

EV = Path(__file__).resolve().parents[1] / "research/cti"
CAT = EV / "master_dataset_catalogue.yaml"
LED = EV / "evidence_ledger.jsonl"

claim = {
    "claim_id": "CL-CISCO-CSAF-CPE-CROSSLINK-2025",
    "claim_type": "dataset_count",
    "entity": "NVD-CPE-MATCH",
    "claim_text": "Tier 3 NVD cross-link recovers CPE coverage for 177/233 (76.0%) of the Cisco CSAF 2025 CVEs (vs 0/181=0% from Cisco CSAF product_tree alone). 233/233 (100%) Cisco CSAF CVEs are in NVD. 27,598 CPE mentions across the 233 CVEs: 27,512 (99.7%) Cisco-vendor (top products: ios 12049, ios_xe 8924, catalyst_sd-wan_manager 1513, unified_contact_center_express 602, ios_xr 530, apic 512, secure_firewall_management_center 482, asa_software 416, ise 326, prime_infrastructure 301), 86 (0.3%) third-party (vercel/facebook/microsoft/clamav/apple/amazon/oracle/erlang/debian). 56 CVEs in NVD but no CPE (Awaiting Analysis/reserved). CPEs/CVE mean=118.4 median=6 max=3396 (CVE-2025-20169). Anonymous NVD 2.0 API (no OAuth, no key).",
    "primary_source": {
        "name": "NVD 2.0 REST API (services.nvd.nist.gov) — anonymous, no API key",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "publisher": "NIST NVD",
        "evidence_text": "Fetched 28 pages (4 quarterly date-ranges 2025, resultsPerPage=2000, 7s spacing, 5 req/30s rolling limit), 49,972 NVD CVEs indexed locally. Cross-linked the 233 Cisco CSAF CVEs (from CL-CISCO-CSAF-INGESTION-2025): 233/233 in NVD, 177/233 (76%) with >=1 CPE. CPEs from cve.configurations[].nodes[].cpeMatch[].criteria. Parsed records: research/cti/ingestions/cisco_csaf_2025_cpe_crosslink.jsonl (233 records). Report: cisco_csaf_2025_cpe_crosslink_summary.md."
    },
    "retrieval_date": "2026-11-16",
    "value_kind": "measured",
    "review_result": "MEASURED first-hand (full NVD 2025 fetch + local cross-link of the 233 Cisco CSAF CVEs). Answers the Tier 3 question: anonymous NVD cross-link recovers 76% CPE coverage for Cisco CSAF CVEs without OAuth, vs 0% from CSAF alone (Tier 1). Combined with CL-CISCO-CSAF-INGESTION-2025, this gives the complete Cisco CPE-recovery picture: Tier 1 (CSAF) 0% -> Tier 3 (NVD) 76% -> Tier 2 (OAuth openVuln) expected ~100%. 100% NVD coverage of Cisco CVEs confirms no Cisco-only CVEs in the corpus. 99.7% Cisco-vendor CPEs confirms the advisories are Cisco-product vulnerabilities (not bundled 3rd-party).",
    "state": "MEASURED",
    "reasoning": "Closes the CPE-coverage gap left by the Tier 1 CSAF ingestion (0% CPE) by cross-linking to NVD anonymously. Metadata-only; anonymous; safe."
}

existing = {json.loads(line)["claim_id"] for line in LED.read_text().splitlines() if line.strip()}
if claim["claim_id"] not in existing:
    with LED.open("a", encoding="utf-8") as f:
        f.write(json.dumps(claim, ensure_ascii=False) + "\n")
    print("Appended CL-CISCO-CSAF-CPE-CROSSLINK-2025")
else:
    print("Claim already present")

text = CAT.read_text(encoding="utf-8")
cid = "CL-CISCO-CSAF-CPE-CROSSLINK-2025"

# link into NVD-CPE-MATCH evidence_refs + extend notes
def patch_block(text, entry_id, cid, notes_extra):
    m = re.search(r"(  - id: " + re.escape(entry_id) + r"\n)(.*?)(\n  - id: |\Z)", text, re.DOTALL)
    if not m:
        return text, False
    _head, block, _tail = m.group(1), m.group(2), m.group(3)
    changed = False
    if cid not in block:
        erefs = re.search(r"(    evidence_refs: \[)([^\]]*)(\])", block)
        if erefs:
            new_refs = erefs.group(2).rstrip() + (", " if erefs.group(2).strip() else "") + cid
            block = block.replace(erefs.group(0), erefs.group(1) + new_refs + erefs.group(3), 1)
            changed = True
    if notes_extra and notes_extra not in block:
        nl = re.search(r"(    notes: )(.*?)(\n(?=    \w)|\Z)", block, re.DOTALL)
        if nl:
            old_note = nl.group(2).rstrip().rstrip('"')
            # append to existing notes string (handle quoted)
            if old_note.startswith('"'):
                inner = old_note.strip('"')
                new_note = f'"{inner} {notes_extra}"'
            else:
                new_note = f'"{old_note} {notes_extra}"'
            block = block.replace(nl.group(0), nl.group(1) + new_note + nl.group(3), 1)
            changed = True
    return text[:m.start(2)] + block + text[m.end(2):], changed

text, c1 = patch_block(text, "NVD-CPE-MATCH", cid,
    "Tier 3 cross-link (2026-11-16): recovers CPE for 177/233 (76%) Cisco CSAF 2025 CVEs anonymously; 233/233 Cisco CVEs in NVD.")
text, c2 = patch_block(text, "CISCO-PSIRT", cid,
    "Tier 3 NVD cross-link recovers CPE for 76% of the 2025 CVEs (177/233) without OAuth; see ingestions/cisco_csaf_2025_cpe_crosslink_summary.md.")
CAT.write_text(text, encoding="utf-8")
print(f"NVD-CPE-MATCH linked+noted: {c1} | CISCO-PSIRT noted: {c2}")
