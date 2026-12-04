#!/usr/bin/env python3
"""Verify every PROTO enables: technique ID resolves to a real T*.yaml file."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / "htm-wt-centaurus"
PROTO_DIR = REPO / "intelligence-corpus/raw/andromeda-evolution/knowledge/protocols"
TECH_DIR = REPO / "knowledge/attack-techniques"

protos = ["PROTO-CAN", "PROTO-DOIP", "PROTO-IEC-61400-25",
          "PROTO-LONWORKS", "PROTO-SOMEIP", "PROTO-UDS"]

# Build set of available technique IDs from filenames.
available = {}
for p in TECH_DIR.glob("T*.yaml"):
    m = re.match(r"(T\d{4})", p.name)
    if m:
        available[m.group(1)] = p.name

enables_re = re.compile(r"^\s*enables:\s*\[([^\]]+)\]", re.MULTILINE)
all_ids = []
per_proto = {}
for proto in protos:
    f = PROTO_DIR / f"{proto}.yaml"
    text = f.read_text(encoding="utf-8")
    ids_raw = enables_re.findall(text)
    ids = []
    for grp in ids_raw:
        for tok in grp.split(","):
            tok = tok.strip()
            if tok:
                ids.append(tok)
    per_proto[proto] = ids
    all_ids.extend(ids)

unique = sorted(set(all_ids))
print(f"Total enables IDs across 6 PROTO (with dupes): {len(all_ids)}")
print(f"Unique enables IDs: {len(unique)}")
print()
missing = []
for tid in unique:
    if tid in available:
        print(f"  OK   {tid} -> {available[tid]}")
    else:
        print(f"  MISS {tid} (no T*.yaml)")
        missing.append(tid)
print()
print("Per-proto detail:")
for proto, ids in per_proto.items():
    print(f"  {proto}: {ids}")
print()
print(f"Missing IDs: {missing}")
print(f"All resolve: {len(missing) == 0}")
