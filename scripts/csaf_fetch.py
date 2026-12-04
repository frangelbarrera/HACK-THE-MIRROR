#!/usr/bin/env python3
"""Fetch Cisco CSAF advisory JSONs in parallel (metadata-only, anonymous).
Generalized: years from argv (default 2017-2022). Resumable (skip existing).
Reads tmp-clones/cisco-csaf-<year>/urls.txt (or builds from advisories.txt)."""
import concurrent.futures
import glob
import json
import sys
import urllib.request
from pathlib import Path

YEARS = sys.argv[1:] if len(sys.argv) > 1 else ["2017","2018","2019","2020","2021","2022"]
BASE = Path(__file__).resolve().parents[1] / "tmp-clones"
UA = "curl/8.0"   # Akamai blocks Mozilla UA, allows curl default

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
    # build urls.txt from advisories.txt if missing
    urls_file = BASE / f"cisco-csaf-{y}" / "urls.txt"
    adv_file = BASE / f"cisco-csaf-{y}" / "advisories.txt"
    if not urls_file.exists() and adv_file.exists():
        urls_file.write_text("\n".join(f"https://www.cisco.com/.well-known/csaf/{y}/{n}" for n in adv_file.read_text().splitlines() if n.strip()))
    if not urls_file.exists():
        print(f"no urls for {y}")
        continue
    for u in urls_file.read_text().splitlines():
        u = u.strip()
        if not u:
            continue
        out = adv_dir / u.rsplit("/", 1)[-1]
        jobs.append((u, out))

print(f"jobs: {len(jobs)} ({' '.join(YEARS)})")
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

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

for y in YEARS:
    files = glob.glob(str(BASE / f"cisco-csaf-{y}" / "advisories" / "*.json"))
    vok = 0
    for fp in files:
        try:
            json.load(open(fp))
            vok += 1
        except Exception:  # noqa: S110 -- best-effort probe; individual failures are deliberately ignored while aggregating curated inputs
            pass
    print(f"{y}: {vok}/{len(files)} valid JSON")
