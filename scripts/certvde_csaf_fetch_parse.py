#!/usr/bin/env python3
"""Block 13: CERT-VDE csaf-tp hosting — discover + fetch CSAF for 7+ ICS partner vendors.
Each partner: https://<vendor>.csaf-tp.certvde.com/.well-known/csaf/white/csaf-feed-tlp-white.json (ROLIE feed)
+ per-year autoindex directories. Bypasses the WAF/bot-blocks on individual vendor sites
(Beckhoff 404, CODESYS 429/Vercel, WAGO DNS-fail) because CSAF is on a clean certvde.com subdomain.
Slow pacing (1.5s/file) to avoid 429 (Siemens lesson)."""
import json
import time
import urllib.request
from pathlib import Path

_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # bounded download guard (bytes)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
SCRATCH = Path(__file__).resolve().parents[1] / "tmp-clones/certvde-csaf"
SCRATCH.mkdir(parents=True, exist_ok=True)
EV = Path(__file__).resolve().parents[1] / "research/cti/ingestions"

PARTNERS = ["pilz", "beckhoff", "codesys", "wago", "welotec", "durag", "festo"]
def feed_url(v): return f"https://{v}.csaf-tp.certvde.com/.well-known/csaf/white/csaf-feed-tlp-white.json"

def fetch(url, retries=3):
    for a in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # urlopen on a fixed https endpoint of a curated public source in an offline research script; no untrusted URL input
                payload = r.read(_MAX_DOWNLOAD_BYTES + 1)
                if len(payload) > _MAX_DOWNLOAD_BYTES:
                    raise SystemExit(
                        f"download exceeded {_MAX_DOWNLOAD_BYTES} bytes; refusing to persist a truncated artifact")
                return payload
        except Exception:
            if a == retries - 1:
                    return None
            time.sleep(5)

# Phase 1: fetch + parse each partner ROLIE feed
print("=== Phase 1: fetch partner ROLIE feeds ===", flush=True)
partner_urls = {}  # vendor -> [(adv_id, json_url)]
for v in PARTNERS:
    fu = feed_url(v)
    data = fetch(fu)
    if not data:
        print(f"  {v}: feed FAIL", flush=True)
        continue
    (SCRATCH / f"{v}_feed.json").write_bytes(data)
    try:
        feed = json.loads(data.decode("utf-8"))
        entries = feed.get("feed", {}).get("entry", [])
        urls = []
        for e in entries:
            eid = e.get("id", "?")
            for link in e.get("link", []) or []:
                h = link.get("href", "") if isinstance(link, dict) else str(link)
                if h.endswith(".json") and "sha512" not in h and ".asc" not in h and "feed" not in h:
                    urls.append((eid, h))
                    break
        partner_urls[v] = urls
        print(f"  {v}: {len(entries)} feed entries -> {len(urls)} CSAF URLs ({len(data):,}B)", flush=True)
    except Exception as e:
        print(f"  {v}: parse FAIL {e}", flush=True)
    time.sleep(1.5)

total_adv = sum(len(u) for u in partner_urls.values())
print(f"\nTotal CERT-VDE partner advisories to fetch: {total_adv} across {len(partner_urls)} vendors", flush=True)

# Phase 2: fetch each advisory (slow pacing 1.5s)
print("=== Phase 2: fetch advisories (1.5s pacing) ===", flush=True)
def fetch_one(vendor, adv_id, url):
    fn = SCRATCH / f"{vendor}__{adv_id}.json"
    if fn.exists() and fn.stat().st_size > 50:
        return True, "cached"
    data = fetch(url)
    if data and len(data) > 50:
        fn.write_bytes(data)
        return True, "fetched"
    return False, "fail"

t0 = time.time()
ok = 0
fail = 0
for v, urls in partner_urls.items():
    for adv_id, url in urls:
        o, st = fetch_one(v, adv_id, url)
        if o:
                ok += 1
        else:
                fail += 1
                print(f"  FAIL {v}/{adv_id}", flush=True)
        time.sleep(1.5)
    print(f"  {v}: done ({time.time()-t0:.0f}s, ok={ok} fail={fail})", flush=True)
print(f"Phase 2: ok={ok} fail={fail} ({time.time()-t0:.0f}s)", flush=True)

# Phase 3: parse Tier 1 per vendor + aggregate
def extract_cpes(obj):
    cpes = []
    def walk(o):
        if isinstance(o, dict):
            h = o.get("product_identification_helper")
            if h and h.get("cpe"):
                    cpes.append(h["cpe"])
            for x in o.values():
                    walk(x)
        elif isinstance(o, list):
            for x in o:
                    walk(x)
    walk(obj)
    return cpes
def extract_cves(vs):
    cves = set()
    for v in vs or []:
        if v.get("cve"):
                cves.add(v["cve"])
        for i in (v.get("ids") or []):
            t = i.get("text") or ""
            if t.startswith("CVE"):
                    cves.add(t)
    return sorted(cves)

all_records = []
all_cves = set()
per_vendor = {}
agg_n = 0
agg_cpe = 0
agg_total_cpe = 0
cpe_set = set()
for v in partner_urls:
    vn = 0
    vc = 0
    v_cves = set()
    v_total_cpe = 0
    v_cpe_set = set()
    for adv_id, _ in partner_urls[v]:
        pf = SCRATCH / f"{v}__{adv_id}.json"
        if not pf.exists() or pf.stat().st_size < 50:
                continue
        try:
                d = json.loads(pf.read_text())
        except Exception:  # noqa: S112 -- malformed rows are deliberately skipped while aggregating curated inputs
                continue
        doc = d.get("document", {})
        cves = extract_cves(d.get("vulnerabilities", []))
        cpes = extract_cpes(d.get("product_tree", {}))
        for c in cves:
                v_cves.add(c)
                all_cves.add(c)
        v_total_cpe += len(cpes)
        agg_total_cpe += len(cpes)
        for c in cpes:
                v_cpe_set.add(c)
                cpe_set.add(c)
        if cpes:
                vc += 1
                agg_cpe += 1
        vn += 1
        agg_n += 1
        all_records.append({"vendor": v, "adv_id": adv_id, "title": (doc.get("title") or "")[:100],
                            "cves": cves, "n_cves": len(cves), "cpes": cpes, "n_cpes": len(cpes)})
    per_vendor[v] = {"n": vn, "with_cpe": vc, "pct": (100*vc/vn) if vn else 0,
                     "distinct_cves": len(v_cves), "total_cpe": v_total_cpe, "distinct_cpes": len(v_cpe_set)}

OUT = EV / "certvde_csaf_parsed.jsonl"
with OUT.open("w", encoding="utf-8") as f:
    for r in all_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
CVE_OUT = EV / "certvde_csaf_cves.txt"
CVE_OUT.write_text("\n".join(sorted(all_cves)) + "\n", encoding="utf-8")

print("\n=== CERT-VDE csaf-tp Tier 1 measurement (aggregate + per-vendor) ===", flush=True)
print(f"Aggregate: {agg_n} advisories across {len(partner_urls)} vendors | {len(all_cves)} distinct CVEs", flush=True)
print(f"Tier 1 (CSAF CPE field): {agg_cpe}/{agg_n} ({100*agg_cpe/agg_n:.1f}%) advisories with >=1 CPE", flush=True)
print(f"CPE mentions: {agg_total_cpe:,} | distinct CPEs: {len(cpe_set)}", flush=True)
print("\nPer-vendor:", flush=True)
for v in PARTNERS:
    if v in per_vendor:
        p = per_vendor[v]
        print(f"  {v:10s}: {p['n']:3d} adv | T1 {p['with_cpe']}/{p['n']} ({p['pct']:.1f}%) | {p['distinct_cves']} CVEs | {p['distinct_cpes']} distinct CPEs | {p['total_cpe']} CPE mentions", flush=True)
print(f"\nSample CPEs: {sorted(cpe_set)[:5]}", flush=True)
print(f"\nWROTE {OUT} ({len(all_records)} records) + {CVE_OUT} ({len(all_cves)} CVEs)", flush=True)
