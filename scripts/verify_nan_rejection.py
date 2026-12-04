#!/usr/bin/env python3
"""Verify NaN/Infinity JSON constant rejection in C4 adapter (not covered by tests)."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ''))
from engine.intelligence_corpus_reader import CentaurusReader, CentaurusReadError

with tempfile.TemporaryDirectory() as td:
    pack = Path(td) / "pack"
    pack.mkdir()
    (pack / "normalization-report.json").write_text(
        json.dumps({"runtime_activation": False, "source_snapshot_commit": "x"}), encoding="utf-8")
    # NaN literal (valid JSON5/Python, invalid strict JSON, json.loads allows by default!)
    (pack / "claims.jsonl").write_text(
        '{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED","nan_val":NaN}\n', encoding="utf-8")
    r = CentaurusReader.open(pack, workspace_root=Path(td))
    try:
        r.list_records("claims", include_review_required=True)
        print("NaN rejection: FAIL (no error raised)")
        sys.exit(1)
    except CentaurusReadError as e:
        if "NaN" in str(e) or "constant" in str(e):
            print("NaN rejection: PASS ->", e)
        else:
            print("NaN rejection: FAIL (wrong error):", e)
            sys.exit(1)
    # Infinity
    (pack / "claims.jsonl").write_text(
        '{"claim_id":"CL-1","review_state":"SOURCE_VERIFIED","inf":Infinity}\n', encoding="utf-8")
    try:
        r.list_records("claims", include_review_required=True)
        print("Infinity rejection: FAIL")
        sys.exit(1)
    except CentaurusReadError as e:
        print("Infinity rejection: PASS ->", e)
print("ALL PASS")
