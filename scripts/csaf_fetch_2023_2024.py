#!/usr/bin/env python3
"""Fetch Cisco CSAF advisory JSONs in parallel (metadata-only, anonymous).
Reads tmp-clones/cisco-csaf-<year>/urls.txt, writes to .../advisories/<name>.
Robust: retries, per-request timeout, concurrent.futures."""
import concurrent.futures
import json
import urllib.request
from pathlib import Path

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

YEARS = ["2023", "2024"]
BASE = Path(__file__).resolve().parents[1] / "tmp-clones"
UA = "curl/8.0"   # Block 4 found Akamai blocks Mozilla UA, allows curl default

def fetch(url, out):
    if out.exists() and out.stat().st_size > 100:
        return ("skip", url)
    for _a in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=25) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                data = r.read(_MAX_DOWNLOAD_BYTES + 1)
                if len(data) > _MAX_DOWNLOAD_BYTES:
                    raise SystemExit(
                        f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
            if len(data) < 50:
                raise ValueError(f"tiny {len(data)}")
            out.write_bytes(data)
            return ("ok", url)
        except Exception as e:
            last = str(e)
    return ("fail", f"{url} :: {last}")

jobs = []
for y in YEARS:
    adv_dir = BASE / f"cisco-csaf-{y}" / "advisories"
    adv_dir.mkdir(parents=True, exist_ok=True)
    urls = (BASE / f"cisco-csaf-{y}" / "urls.txt").read_text().splitlines()
    for u in urls:
        u = u.strip()
        if not u:
            continue
        out = adv_dir / u.rsplit("/", 1)[-1]
        jobs.append((u, out))

print(f"jobs: {len(jobs)}")
results = {"ok": 0, "skip": 0, "fail": 0}
fails = []
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for status, info in ex.map(lambda j: fetch(*j), jobs):
        results[status] = results.get(status, 0) + 1
        if status == "fail":
            fails.append(info)
print(f"ok={results['ok']} skip={results['skip']} fail={results['fail']}")
for f in fails[:6]:
    print("  FAIL:", f)
# valid JSON check
for y in YEARS:
    import glob
    files = glob.glob(str(BASE / f"cisco-csaf-{y}" / "advisories" / "*.json"))
    ok = 0
    for fp in files:
        try:
            json.load(open(fp))
            ok += 1
        except Exception:  # noqa: S110  # best-effort probe; individual failures are deliberately ignored while aggregating curated inputs
            pass
    print(f"{y}: {ok}/{len(files)} valid JSON, {len(files)-ok} bad")
