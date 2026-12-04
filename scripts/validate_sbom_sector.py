#!/usr/bin/env python3
"""Validate the cross-sector SBOM catalogue + evidence ledger against the
existing ANDROMEDA Evolution schemas (research/cti/schemas/).

This mirrors what research/cti/validate/gates.py does for the
master paths, but scoped to the cross-sector/sbom/ files which the master
gates.py does not touch.
"""
from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

import yaml

try:
    import jsonschema
except ImportError:
    print("jsonschema not installed", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "research" / "cti"
SBOM = EV / "cross-sector" / "sbom"

CAT_SCHEMA_PATH = EV / "schemas" / "dataset-catalogue.schema.json"
EV_SCHEMA_PATH = EV / "schemas" / "evidence-claim.schema.json"

cat_schema = json.loads(CAT_SCHEMA_PATH.read_text(encoding="utf-8"))
ev_schema = json.loads(EV_SCHEMA_PATH.read_text(encoding="utf-8"))


def coerce_dates(obj):
    if isinstance(obj, datetime.date) and not isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: coerce_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [coerce_dates(v) for v in obj]
    return obj


errors: list[str] = []
warnings: list[str] = []

# Catalogue
cat_path = SBOM / "catalogue.yaml"
catalogue = coerce_dates(yaml.safe_load(cat_path.read_text(encoding="utf-8")))
sources = catalogue.get("sources", [])
print(f"Catalogue entries: {len(sources)}")
for entry in sources:
    sid = entry.get("id", "?")
    try:
        jsonschema.validate(instance=entry, schema=cat_schema)
    except jsonschema.ValidationError as exc:
        errors.append(f"catalogue[{sid}]: {exc.message} (at {list(exc.path)})")

# Evidence ledger
ledger_path = SBOM / "evidence_ledger.jsonl"
claims = []
for ln, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), 1):
    line = line.strip()
    if not line:
        continue
    try:
        c = json.loads(line)
        claims.append(c)
    except json.JSONDecodeError as exc:
        errors.append(f"ledger line {ln}: invalid JSON: {exc}")
        continue
    cid = c.get("claim_id", f"line-{ln}")
    try:
        jsonschema.validate(instance=c, schema=ev_schema)
    except jsonschema.ValidationError as exc:
        errors.append(f"ledger[{cid}]: {exc.message} (at {list(exc.path)})")
print(f"Evidence claims:   {len(claims)}")

# Cross-check: every evidence_ref in the catalogue resolves to a claim_id in the ledger
claim_ids = {c.get("claim_id") for c in claims}
print(f"Unique claim_ids:  {len(claim_ids)}")
unresolved = []
for entry in sources:
    sid = entry.get("id", "?")
    for ref in entry.get("evidence_refs", []) or []:
        if ref not in claim_ids:
            unresolved.append(f"{sid} -> {ref}")
if unresolved:
    for u in unresolved:
        warnings.append(f"evidence_ref unresolved: {u}")

# Cross-check: no duplicate catalogue ids
ids = [e.get("id") for e in sources]
dupes = [i for i in ids if ids.count(i) > 1]
if dupes:
    errors.append(f"duplicate catalogue ids: {sorted(set(dupes))}")

print(f"\nErrors:   {len(errors)}")
for m in errors:
    print(f"  ERROR  {m}")
print(f"Warnings: {len(warnings)}")
for m in warnings:
    print(f"  WARN   {m}")
sys.exit(1 if errors else 0)
