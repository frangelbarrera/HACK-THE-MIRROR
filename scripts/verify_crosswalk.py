#!/usr/bin/env python3
"""Cross-pack consistency: source-reference-crosswalk vs ledger, and claims/relationships referential integrity."""
import json
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / 'htm-wt-centaurus'
PACK = REPO / 'intelligence-corpus/normalized/andromeda-evolution'

# Load normalization-report.json (crosswalk lives here or alongside)
report = json.loads((PACK / 'normalization-report.json').read_text())
print('report top keys:', list(report.keys()))
# Find crosswalk-like fields
for k, v in report.items():
    if isinstance(v, list):
        print(f'  {k}: list len={len(v)}; sample={v[0] if v else None}')
    elif isinstance(v, dict):
        print(f'  {k}: dict keys={list(v.keys())[:10]}')
    else:
        print(f'  {k}: {v}')

# Load each catalog
def load_jsonl(name):
    p = PACK / name
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]

claims = load_jsonl('claims.jsonl')
rels = load_jsonl('relationships.jsonl')
sources = load_jsonl('sources.jsonl')
datasets = load_jsonl('datasets.jsonl')
snapshots = load_jsonl('snapshots.jsonl')
print(f'\nclaims={len(claims)} rels={len(rels)} sources={len(sources)} datasets={len(datasets)} snapshots={len(snapshots)}')

# 1) claim_id uniqueness
cids = [c.get('claim_id') for c in claims]
dup_cids = [k for k,v in Counter(cids).items() if v>1]
print('duplicate claim_ids:', dup_cids)
# 2) relationship_id uniqueness
rids = [r.get('relationship_id') for r in rels]
dup_rids = [k for k,v in Counter(rids).items() if v>1]
print('duplicate relationship_ids:', dup_rids)
# 3) source_id uniqueness
sids = [s.get('source_id') for s in sources]
dup_sids = [k for k,v in Counter(sids).items() if v>1]
print('duplicate source_ids:', dup_sids)
# 4) dataset_id uniqueness
dids = [d.get('dataset_id') for d in datasets]
dup_dids = [k for k,v in Counter(dids).items() if v>1]
print('duplicate dataset_ids:', dup_dids)
# 5) snapshot_id uniqueness
snap_ids = [s.get('snapshot_id') for s in snapshots]
dup_snaps = [k for k,v in Counter(snap_ids).items() if v>1]
print('duplicate snapshot_ids:', dup_snaps)

# Referential integrity: claims.source_id -> sources
sid_set = set(sids)
claims_src_missing = [c.get('claim_id') for c in claims if c.get('source_id') and c.get('source_id') not in sid_set]
print(f'\nclaims with source_id not in sources: {len(claims_src_missing)} -> {claims_src_missing[:5]}')
# claims.dataset_id -> datasets (optional)
did_set = set(dids)
claims_ds_missing = [c.get('claim_id') for c in claims if c.get('dataset_id') and c.get('dataset_id') not in did_set]
print(f'claims with dataset_id not in datasets: {len(claims_ds_missing)} -> {claims_ds_missing[:5]}')
# claims.snapshot_id -> snapshots (optional)
snap_set = set(snap_ids)
claims_sn_missing = [c.get('claim_id') for c in claims if c.get('snapshot_id') and c.get('snapshot_id') not in snap_set]
print(f'claims with snapshot_id not in snapshots: {len(claims_sn_missing)} -> {claims_sn_missing[:5]}')

# relationships.supporting_claim_ids -> claims
cid_set = set(cids)
rel_unresolved = []
for r in rels:
    sup = r.get('supporting_claim_ids') or []
    miss = [c for c in sup if c not in cid_set]
    if miss:
        rel_unresolved.append((r.get('relationship_id'), miss))
print(f'\nrelationships with unresolved supporting_claim_ids: {len(rel_unresolved)}')
for x in rel_unresolved[:5]:
    print('  ', x)
# relationships.source_snapshot_ids -> snapshots
rel_snap_missing = []
for r in rels:
    ss = r.get('source_snapshot_ids') or []
    miss = [s for s in ss if s not in snap_set]
    if miss:
        rel_snap_missing.append((r.get('relationship_id'), miss))
print(f'relationships with unresolved source_snapshot_ids: {len(rel_snap_missing)}')
for x in rel_snap_missing[:5]:
    print('  ', x)

# Crosswalk vs ledger: does the report's source_files / crosswalk reference the same
# commits and paths as the migration ledger baseline_import rows for andromeda-evolution?
ledger = json.loads((REPO/'intelligence-corpus/migrations/ledger.json').read_text())
evo_baseline = [r for r in ledger['imported_files']
                if r.get('source_branch')=='andromeda-evolution'
                and str(r.get('disposition','')).startswith('baseline_import')]
print(f'\nledger andromeda-evolution baseline_import rows: {len(evo_baseline)}')
# Crosswalk expected: source_path -> source_blob_sha
ledger_xwalk = {r['source_path']: r['source_blob_sha'] for r in evo_baseline}
# Find a crosswalk in report
xwalk = None
for k in ('source_files','source_reference_crosswalk','crosswalk','sources_crosswalk'):
    if isinstance(report.get(k), list):
        xwalk = report[k]
        xwalk_key = k
        break
if xwalk:
    print(f'crosswalk key = {xwalk_key}, entries = {len(xwalk)}')
    print('sample crosswalk entry:', xwalk[0] if xwalk else None)
    # Verify each crosswalk entry's path+sha exists in ledger (or vice versa)
    cw_paths = set()
    cw_mismatched = []
    for entry in xwalk:
        # Try to find a path-like and sha-like field
        path = entry.get('source_path') or entry.get('path') or entry.get('relative_path')
        sha = entry.get('source_blob_sha') or entry.get('blob_sha') or entry.get('sha')
        if path:
            cw_paths.add(path)
            if path in ledger_xwalk and sha and ledger_xwalk[path] != sha:
                cw_mismatched.append((path, ledger_xwalk[path], sha))
    print(f'crosswalk paths with sha mismatch vs ledger baseline: {len(cw_mismatched)}')
    for m in cw_mismatched[:5]:
        print('  ', m)
else:
    print('no list-typed crosswalk found in report')

print('\nDONE')
