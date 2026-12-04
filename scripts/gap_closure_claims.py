#!/usr/bin/env python3
"""Gap-closure: append 2 measured claims + link to existing evidence_refs."""
import json
from pathlib import Path

EV = Path(__file__).resolve().parents[1] / "research/cti"
CAT = EV / "master_dataset_catalogue.yaml"
LED = EV / "evidence_ledger.jsonl"

claims = [
    {
        "claim_id": "CL-SURICATA-VERIFY-FIXTURES",
        "claim_type": "dataset_count",
        "entity": "SURICATA-VERIFY",
        "claim_text": "suricata-verify contains 1,874 pcap/pcapng fixture files totaling 539,171,171 bytes (~514 MB); repo 724 MB.",
        "primary_source": {"name": "OISF/suricata-verify (git clone --depth 1)", "url": "https://github.com/OISF/suricata-verify", "publisher": "OISF", "evidence_text": "find -iname '*.pcap*' | wc -l = 1874; total pcap bytes 539,171,171; du -sh = 724M. Directories tests/ pcaps/ replay/ eve-validator/."},
        "retrieval_date": "2026-11-16",
        "value_kind": "measured",
        "review_result": "MEASURED first-hand via shallow git clone + find/awk/du. MIT license (previously verified).",
        "state": "MEASURED",
        "reasoning": "Reproducible: git clone --depth 1 https://github.com/OISF/suricata-verify then count pcap files. Turns the prior UNKNOWN fixture count into a measured value.",
    },
    {
        "claim_id": "CL-SWAT-FIGURES-CORROBORATED",
        "claim_type": "dataset_count",
        "entity": "SWAT-WADI-DATASET",
        "claim_text": "SWaT testbed = 51 sensors+actuators (25 sensor + 26 actuator), 6 stages, 36 attacks, 11 days (7 normal + 4 attack), 1 txn/sec; normal 410,400 txns; attack 449,919 txns (53,900 anomalous).",
        "primary_source": {"name": "arXiv:2505.03120v1 (citing Mathur & Tippenhauer 2016 + iTrust)", "url": "https://arxiv.org/html/2505.03120v1", "publisher": "arXiv (independent academic)", "evidence_text": "Sec III-A: 'Each stage comprises a group of sensors and actuators, totaling 51 sensors and actuators.'; 'six stages'. Sec III-B: '36 different attacks', 'eleven days' (7 normal + 4 attack). Sec V-B: normal 410,400 transactions; attack 449,919 transactions (53,900 anomalous + 396,019 normal); 1 transaction/sec."},
        "retrieval_date": "2026-11-16",
        "value_kind": "publisher_reported",
        "review_result": "CORROBORATED via an independent academic source (arXiv:2505.03120v1) that cites the original Mathur & Tippenhauer 2016 paper and the iTrust dataset. The iTrust data files remain EULA-gated (WAF-blocked to anonymous fetch), so these are testbed-characteristic figures corroborated second-hand, NOT measured from the data files. Original paper PDF (research.scy-phy.net/swat.pdf) was ECONNREFUSED from this egress.",
        "state": "SOURCE_VERIFIED",
        "reasoning": "Independent academic corroboration of the widely-cited SWaT figures; upgrades SWAT-WADI-DATASET from DISCOVERED (WAF-blocked) to SOURCE_VERIFIED for testbed characteristics. Data-file access still EULA-gated.",
    },
]

# append claims
existing = {json.loads(line)["claim_id"] for line in LED.read_text().splitlines() if line.strip()}
with LED.open("a", encoding="utf-8") as f:
    for c in claims:
        if c["claim_id"] not in existing:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

# link to existing evidence_refs (text op)
text = CAT.read_text(encoding="utf-8")
links = {
    "SURICATA-VERIFY": "CL-SURICATA-VERIFY-FIXTURES",
    "SWAT-WADI-DATASET": "CL-SWAT-FIGURES-CORROBORATED",
}
for sid, cid in links.items():
    # find the evidence_refs line within this entry's block
    import re
    # match the entry block starting at "  - id: <sid>" up to next "  - id:"
    m = re.search(r"(  - id: " + re.escape(sid) + r"\n.*?)(\n  - id: |\Z)", text, re.DOTALL)
    if not m:
        print(f"WARN: {sid} block not found")
        continue
    block = m.group(1)
    erefs = re.search(r"(    evidence_refs: \[)([^\]]*)(\])", block)
    if not erefs:
        print(f"WARN: {sid} has no evidence_refs field")
        continue
    current = erefs.group(2)
    if cid in current:
        print(f"{sid}: {cid} already linked")
        continue
    new = current.rstrip()
    new = new + (", " if new else "") + cid
    new_block = block.replace(erefs.group(0), erefs.group(1) + new + erefs.group(3), 1)
    text = text[:m.start(1)] + new_block + text[m.end(1):]
    print(f"{sid}: linked {cid}")
CAT.write_text(text, encoding="utf-8")
print("Appended claims:", [c["claim_id"] for c in claims])
