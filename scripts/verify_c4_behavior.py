#!/usr/bin/env python3
"""Independently exercise the C4 adapter on the real andromeda-evolution pack."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ''))
from engine.intelligence_corpus_reader import (
    _ACCEPTED_REVIEW_STATES,
    _EVIDENCE_CLASS,
    _PROJECTIONS,
    CentaurusReader,
    CentaurusReadError,
)

REPO = Path(__file__).resolve().parents[1] / 'htm-wt-centaurus'
PACK = REPO / 'intelligence-corpus/normalized/andromeda-evolution'
r = CentaurusReader.open(PACK, workspace_root=REPO)
print('catalogs:', r.catalogs())
print('stats:', r.stats())

# 1) list_records summary-only check
out = r.list_records('claims', limit=3, include_review_required=True)
print('\nlist_records sample record keys:', set(out['records'][0].keys()) if out['records'] else 'EMPTY')
assert set(out['records'][0].keys()) == {'id','label','review_state','source_file_line'}, 'list not summary-only'  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
print('evidence_class tag:', out['evidence_class'])
assert out['evidence_class'] == _EVIDENCE_CLASS  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
assert out['pack']['runtime_activation'] is False  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data

# 2) default review-state gating (only accepted)
def_list = r.list_records('claims', limit=50, include_review_required=False)
print(f'\ndefault list matched_count={def_list["matched_count"]} (only accepted states)')
for rec in def_list['records']:
    assert rec['review_state'] in _ACCEPTED_REVIEW_STATES, f'leak: {rec}'  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
inc = r.list_records('claims', limit=50, include_review_required=True)
print(f'inclusive list matched_count={inc["matched_count"]} (all states)')
assert inc['matched_count'] >= def_list['matched_count']  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data

# 3) get_record projection + sanitization
rid = inc['records'][0]['id']
g = r.get_record('claims', rid, include_review_required=True)
print(f'\nget_record fields for {rid}:', sorted(g.keys()))
proj_fields = set(_PROJECTIONS['claims'])
extra = {'review_state','qualifiers_present','provenance','evidence_class'}
expected = proj_fields | extra
actual = set(g.keys())
print('expected projection fields:', sorted(expected))
print('actual fields:', sorted(actual))
missing = expected - actual
extra_only = actual - expected
print('MISSING expected:', missing)
print('EXTRA (not in projection):', extra_only)
# qualifiers and notes should be dropped
assert 'qualifiers' not in g, 'qualifiers leaked'  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
assert 'notes' not in g, 'notes leaked'  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data

# 4) review-state gating on get_record
non_accepted = [rr for rr in inc['records'] if rr['review_state'] not in _ACCEPTED_REVIEW_STATES]
if non_accepted:
    bad_id = non_accepted[0]['id']
    try:
        r.get_record('claims', bad_id)
        print(f'\nGATING FAIL: get_record returned non-accepted {bad_id} without opt-in')
        sys.exit(1)
    except CentaurusReadError as e:
        print(f'\nGATING OK: get_record refused non-accepted {bad_id}: {e}')
else:
    print('\nno non-accepted claims to test gating')

# 5) unknown id raises
try:
    r.get_record('claims', 'CL-NOPE-99999', include_review_required=True)
    print('unknown-id FAIL: no error')
    sys.exit(1)
except CentaurusReadError as e:
    print(f'unknown-id OK: {e}')

# 6) duplicate-key rejection on a tampered file

with tempfile.TemporaryDirectory() as td:
    p = Path(td)/'pack'
    p.mkdir()
    (p/'normalization-report.json').write_text(json.dumps({'runtime_activation':False,'source_snapshot_commit':'x'}))
    (p/'claims.jsonl').write_text('{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED","a":1,"a":2}\n')
    r2 = CentaurusReader.open(p, workspace_root=Path(td))
    try:
        r2.list_records('claims', include_review_required=True)
        print('dup-key FAIL: no error')
        sys.exit(1)
    except CentaurusReadError as e:
        print(f'dup-key OK: {e}')

# 7) relationships_for referential integrity
eid = None
for _, rec in r._iter_records('relationships'):
    s = rec.get('subject', {})
    if isinstance(s, dict) and s.get('entity_id'):
        eid = s['entity_id']
        break
if eid:
    rel_out = r.relationships_for(eid)
    print(f'\nrelationships_for({eid}): count={rel_out["count"]}, unresolved={len(rel_out["unresolved_supporting_claim_ids"])}')
    for rel in rel_out['relationships']:
        assert 'unresolved_supporting' in rel  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data

print('\nALL BEHAVIORAL CHECKS PASS')
