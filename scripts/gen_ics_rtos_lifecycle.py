#!/usr/bin/env python3
"""Block 16: consolidated ICS/embedded-RTOS lifecycle deliverable.
Parses knowledge/os_lifecycle/{vxworks,qnx,zephyr,freertos}.v1.yaml (gate-validated batches)
and builds:
  - download/ICS_RTOS_LIFECYCLE_CORPUS.xlsx (summary + per-RTOS detail + gaps + methodology)
  - download/ICS_RTOS_LIFECYCLE_REPORT.docx (+ .pdf via soffice)
Covers VxWorks (2) + QNX (8) + Zephyr (3) + FreeRTOS (4) = 17 ICS/embedded-RTOS lifecycle records.
Metadata-only: vendor/project-published maintenance dates, no exploit code, no host-fingerprinting."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import yaml
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

ROOT = Path(__file__).resolve().parents[1]
KB = ROOT / "knowledge/os_lifecycle"
DL = ROOT / "download"
DL.mkdir(parents=True, exist_ok=True)

def load(p):
    return yaml.safe_load(p.read_text(encoding="utf-8"))

BATCHES = [
    ("VxWorks", "vxworks.v1.yaml", "vxworks_coverage.v1.yaml"),
    ("QNX", "qnx.v1.yaml", "qnx_coverage.v1.yaml"),
    ("Zephyr", "zephyr.v1.yaml", "zephyr_coverage.v1.yaml"),
    ("FreeRTOS", "freertos.v1.yaml", "freertos_coverage.v1.yaml"),
]
loaded = [(name, load(KB / lf), load(KB / cf)) for name, lf, cf in BATCHES]

def row(rec, rtos):
    prod = rec["product"]
    std = rec.get("standard_support", {}) or {}
    ext = rec.get("extended_support", {}) or {}
    sources = rec.get("source_evidence", []) or []
    return {
        "record_id": rec["id"],
        "rtos": rtos,
        "vendor": prod.get("vendor",""),
        "name": prod.get("name",""),
        "version": prod.get("version",""),
        "edition": prod.get("edition",""),
        "lifecycle_policy": rec.get("lifecycle_policy",""),
        "status_at_review": rec.get("lifecycle_status_at_review",""),
        "ga_date": std.get("start_date", "UNKNOWN"),
        "eos_date": std.get("end_date", "NEEDS_REVIEW"),
        "eol_date": ext.get("end_date", "NEEDS_REVIEW") if ext.get("status") != "not_offered" else std.get("end_date","NEEDS_REVIEW"),
        "extended_status": ext.get("status",""),
        "reviewed_at": rec.get("reviewed_at",""),
        "primary_source": "; ".join(s.get("url","") for s in sources),
    }

rows = []
for name, data, _cov in loaded:
    for r in data["records"]:
        rows.append(row(r, name))

# ---------------- xlsx ----------------

wb = Workbook()
HDR = Font(bold=True, color="FFFFFF", size=11)
HFILL = PatternFill("solid", fgColor="1F4E79")
EOLFILL = PatternFill("solid", fgColor="FCE4D6")
MAIN = PatternFill("solid", fgColor="E2EFDA")
EXT = PatternFill("solid", fgColor="DDEBF7")
NR = PatternFill("solid", fgColor="FFF2CC")
thin = Side(style="thin", color="BFBFBF")
BORD = Border(left=thin, right=thin, top=thin, bottom=thin)
WRAP = Alignment(wrap_text=True, vertical="top")

def style_header(ws, ncols):
    for c in range(1, ncols+1):
        cell = ws.cell(row=1, column=c)
        cell.font = HDR
        cell.fill = HFILL
        cell.alignment = Alignment(vertical="center", wrap_text=True)
        cell.border = BORD
    ws.row_dimensions[1].height = 30

def status_fill(status):
    if status == "end_of_support":
        return EOLFILL
    if status == "mainstream_support":
        return MAIN
    if status == "extended_support":
        return EXT
    if status == "needs_review":
        return NR
    return None

# Sheet 1: summary
ws = wb.active
ws.title = "ICS-RTOS Lifecycle"
cols = ["record_id","rtos","vendor","name","version","edition","lifecycle_policy",
        "status_at_review","ga_date","eos_date","eol_date","extended_status","reviewed_at","primary_source"]
ws.append(cols)
style_header(ws, len(cols))
for r in rows:
    ws.append([r[c] for c in cols])
for ri in range(2, len(rows)+2):
    f = status_fill(ws.cell(row=ri, column=8).value)
    if f:
        for c in range(1, len(cols)+1):
            ws.cell(row=ri, column=c).fill = f
    for c in range(1, len(cols)+1):
        ws.cell(row=ri, column=c).border = BORD
        ws.cell(row=ri, column=c).alignment = WRAP
widths = [28,10,14,32,10,40,16,18,12,12,12,16,12,50]
for i,w in enumerate(widths,1):
    ws.column_dimensions[get_column_letter(i)].width = w
ws.freeze_panes = "A2"

# per-RTOS detail sheets
dcols = ["record_id","name","version","edition","policy","status_at_review","ga","eos","eol","extended_status","sources","caveats"]
for name, data, _cov in loaded:
    ws_d = wb.create_sheet(f"{name} detail")
    ws_d.append(dcols)
    style_header(ws_d, len(dcols))
    for rec in data["records"]:
        std = rec.get("standard_support",{})
        ext = rec.get("extended_support",{})
        srcs = "; ".join(s.get("url","") for s in rec.get("source_evidence",[]))
        caves = " | ".join(rec.get("caveats",[]))[:600]
        eol = ext.get("end_date","NEEDS_REVIEW") if ext.get("status") != "not_offered" else std.get("end_date","NEEDS_REVIEW")
        ws_d.append([rec["id"], rec["product"]["name"], rec["product"]["version"], rec["product"]["edition"],
                     rec.get("lifecycle_policy",""), rec.get("lifecycle_status_at_review",""),
                     std.get("start_date","UNKNOWN"), std.get("end_date","NEEDS_REVIEW"),
                     eol, ext.get("status",""), srcs, caves])
    for ri in range(2, len(data["records"])+2):
        f = status_fill(ws_d.cell(row=ri, column=6).value)
        if f:
            for c in range(1, len(dcols)+1):
                ws_d.cell(row=ri, column=c).fill = f
        for c in range(1, len(dcols)+1):
            ws_d.cell(row=ri, column=c).border = BORD
            ws_d.cell(row=ri, column=c).alignment = WRAP
    for i,w in enumerate([28,34,10,50,16,18,12,12,12,16,50,55],1):
        ws_d.column_dimensions[get_column_letter(i)].width = w
    ws_d.freeze_panes = "A2"

# gaps sheet (aggregate all 4 coverages)
ws4 = wb.create_sheet("Gaps (not_yet_represented)")
ws4.append(["rtos","gap"])
style_header(ws4, 2)
for name, _data, cov in loaded:
    for g in cov.get("not_yet_represented",[]):
        ws4.append([name, g])
for ri in range(2, ws4.max_row+1):
    for c in range(1,3):
        ws4.cell(row=ri, column=c).border = BORD
        ws4.cell(row=ri, column=c).alignment = WRAP
ws4.column_dimensions["A"].width = 12
ws4.column_dimensions["B"].width = 95
ws4.freeze_panes = "A2"

# methodology sheet
ws5 = wb.create_sheet("Methodology")
ws5.append(["field","value"])
style_header(ws5, 2)
meth = [
    ("axis","OS-lifecycle (ICS/embedded-RTOS extension)"),
    ("batches_total", "9 OS-lifecycle batches (5 general-purpose + 4 ICS/embedded-RTOS: VxWorks + QNX + Zephyr + FreeRTOS)"),
    ("ics_rtos_records", f"{len(rows)} (VxWorks {len(loaded[0][1]['records'])} + QNX {len(loaded[1][1]['records'])} + Zephyr {len(loaded[2][1]['records'])} + FreeRTOS {len(loaded[3][1]['records'])})"),
    ("gate","deterministic os_lifecycle gate (scripts/os_lifecycle.py)"),
    ("enforces","schema, fixed vocabulary (policy/status/extended-status), status derivation from source dates, publisher + URL-prefix, coverage-exactness, exhaustive_claim false, not_yet_represented non-empty, separation-of-concerns (independent_assessments all UNKNOWN)"),
    ("gate_result","VxWorks 0 errors (2 iterations); QNX 0 errors first run; Zephyr 0 errors first run; FreeRTOS 0 errors first run; all 9 batches clean; status derivation 0 mismatches across 33 records"),
    ("publisher_vxworks","Wind River, url_prefix https://www.windriver.com/"),
    ("publisher_qnx","BlackBerry, url_prefixes https://lifecycle.qnx.com/ + https://www.qnx.com/"),
    ("publisher_zephyr","Zephyr Project, url_prefix https://docs.zephyrproject.org/"),
    ("publisher_freertos","FreeRTOS, url_prefix https://github.com/FreeRTOS/"),
    ("not_tractable", "VxWorks 6.x (Wind River Cloudflare+login-gated, no public EOL dates), INTEGRITY/Green Hills (no public lifecycle), PikeOS/SYSGO (no public lifecycle page) — all documented as gaps"),
    ("safety_class","data_only / metadata-only (vendor/project maintenance dates, no exploit code, no host-fingerprinting)"),
    ("review_date","2026-11-18"),
]
for k,v in meth:
    ws5.append([k,v])
for ri in range(2, ws5.max_row+1):
    ws5.cell(row=ri,column=1).font = Font(bold=True)
    for c in range(1,3):
        ws5.cell(row=ri,column=c).border=BORD
        ws5.cell(row=ri,column=c).alignment=WRAP
ws5.column_dimensions["A"].width=22
ws5.column_dimensions["B"].width=95

xlsx_path = DL / "ICS_RTOS_LIFECYCLE_CORPUS.xlsx"
wb.save(xlsx_path)
print(f"WROTE {xlsx_path} ({xlsx_path.stat().st_size} bytes)")
print(f"Sheets: {len(wb.sheetnames)} -> {wb.sheetnames}")

# ---------------- docx ----------------

doc = Document()
st = doc.styles["Normal"]
st.font.name = "Calibri"
st.font.size = Pt(10.5)

t = doc.add_paragraph()
t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("ICS/embedded-RTOS OS-Lifecycle Corpus")
r.bold=True
r.font.size=Pt(22)
r.font.color.rgb=RGBColor(0x1F,0x4E,0x79)
s = doc.add_paragraph()
s.alignment = WD_ALIGN_PARAGRAPH.CENTER
r2 = s.add_run("VxWorks (Wind River) + QNX (BlackBerry) + Zephyr (Project) + FreeRTOS\nGate-validated deterministic lifecycle batches")
r2.font.size=Pt(12)
r2.font.color.rgb=RGBColor(0x40,0x40,0x40)
m = doc.add_paragraph()
m.alignment = WD_ALIGN_PARAGRAPH.CENTER
m.add_run(f"\nResearch axis: OS-lifecycle (ICS/embedded-RTOS extension)\nBlock 14 (VxWorks) + Block 15 (QNX) + Block 16 (QNX ext + Zephyr + FreeRTOS)\nReview date: 2026-11-18\nRecords: {len(rows)} ICS/embedded-RTOS lifecycle (VxWorks {len(loaded[0][1]['records'])} + QNX {len(loaded[1][1]['records'])} + Zephyr {len(loaded[2][1]['records'])} + FreeRTOS {len(loaded[3][1]['records'])})\nSafety class: data_only (metadata-only, no exploit code)").font.size=Pt(11)
doc.add_paragraph()

def H(text, level=1): doc.add_heading(text, level=level)
def P(text):
    p = doc.add_paragraph(text)
    p.paragraph_format.space_after = Pt(6)
    return p

H("1. Executive summary", 1)
P(f"This corpus consolidates the ICS/embedded-RTOS extension of the OS-lifecycle research axis: "
  f"{len(rows)} product-specific lifecycle records across four real-time operating systems — VxWorks "
  f"(Wind River), QNX (BlackBerry), Zephyr (Zephyr Project), and FreeRTOS. Each record is grounded "
  f"in vendor- or project-published primary sources and validated by the repository's deterministic "
  f"os_lifecycle gate, which enforces publisher identity, URL-prefix provenance, a fixed lifecycle "
  f"vocabulary, status derivation from the source dates, coverage-exactness, and a strict "
  f"separation-of-concerns rule (all independent assessments remain UNKNOWN — the records are "
  f"vendor maintenance facts, not host-fingerprint, vulnerability, or exploitation claims). The "
  f"corpus extends the OS-lifecycle axis from five general-purpose operating-system batches into the "
  f"OT/ICS RTOS domain, now covering four RTOS product lines: two commercial (VxWorks for "
  f"HMI/SCADA/aerospace, QNX for automotive/medical/industrial) and two open-source (Zephyr for "
  f"IoT/industrial sensors, FreeRTOS for the broadest embedded deployment base). Two further "
  f"candidates — INTEGRITY (Green Hills) and PikeOS (SYSGO) — were evaluated and rejected because "
  f"they publish no public version-level lifecycle dates.")

H("2. Methodology and gate validation", 1)
P("Every record is validated by scripts/os_lifecycle.py, a deterministic gate that registers each "
  "lifecycle batch with a single publisher and one or more URL prefixes, then checks that every "
  "source_evidence URL is published by that vendor or project under a registered prefix. The gate "
  "enforces a fixed vocabulary — lifecycle_policy in {fixed_lifecycle, modern_lifecycle, "
  "continuous_lifecycle, unknown}; lifecycle_status_at_review in {mainstream_support, "
  "extended_support, end_of_support, unknown, needs_review}; extended_support.status in {scheduled, "
  "available, not_offered, unknown, needs_review} — and a derivation function recomputes the status "
  "from the source dates at the review date, rejecting any record whose declared status does not "
  "match the derived one. The coverage partner file must set exhaustive_claim: false, name exactly "
  "the lifecycle records, and enumerate the remaining unrepresented scopes in not_yet_represented. "
  "The separation-of-concerns rule keeps installed_host_fact, vulnerability_applicability, "
  "exploitation_status, repository_tested_platform_support, and package_set all UNKNOWN. All nine "
  "OS-lifecycle batches pass with zero errors; the status derivation was verified to produce zero "
  "mismatches across all 33 lifecycle records in the repository. The four ICS/embedded-RTOS batches "
  "are grounded in four distinct primary-source surfaces: a Wind River blog (VxWorks), the "
  "lifecycle.qnx.com structured GA/EOS/EOL table (QNX), the docs.zephyrproject.org LTS release "
  "table (Zephyr), and the github.com/FreeRTOS/FreeRTOS-LTS per-tag READMEs (FreeRTOS).")

def rtos_section(title, name, data, cov, intro):
    H(title, 1)
    P(intro)
    tbl = doc.add_table(rows=1, cols=5)
    tbl.style="Light Grid Accent 1"
    tbl.alignment=WD_TABLE_ALIGNMENT.CENTER
    hdr = tbl.rows[0].cells
    for i,h in enumerate(["Record","Version","Status","End date","Primary source"]):
        hdr[i].paragraphs[0].add_run(h).bold=True
    for rec in data["records"]:
        std=rec.get("standard_support",{})
        ext=rec.get("extended_support",{})
        if ext.get("status") == "not_offered":
            end = std.get("end_date","NEEDS_REVIEW")
        else:
            end = ext.get("end_date","NEEDS_REVIEW") if ext.get("end_date") not in (None,"NEEDS_REVIEW","UNKNOWN") else std.get("end_date","NEEDS_REVIEW")
        src = rec.get("source_evidence",[{}])[0].get("url","")
        cells = tbl.add_row().cells
        cells[0].paragraphs[0].add_run(rec["id"])
        cells[1].paragraphs[0].add_run(rec["product"]["version"])
        cells[2].paragraphs[0].add_run(rec.get("lifecycle_status_at_review",""))
        cells[3].paragraphs[0].add_run(end)
        cells[4].paragraphs[0].add_run(src)

rtos_section("3. VxWorks (Wind River) findings", "VxWorks", loaded[0][1], loaded[0][2],
    "VxWorks is the dominant OT/ICS RTOS for HMI/SCADA and aerospace/defense (Siemens, ABB, "
    "Schneider human-machine interfaces; the Mars rovers, F-35, Boeing 789, Airbus A350). The Wind "
    "River Product Lifecycle policy page returns 404, so the two VxWorks records are grounded in a "
    "Wind River blog post + a Support Terms PDF. VxWorks 5.5 reached End-of-Support on 2018-07-01 "
    "(past EOL at review); VxWorks 7 is the current mainline with no published end date "
    "(needs_review). A Block 16 research sweep confirmed Wind River does NOT publish VxWorks 6.x "
    "lifecycle dates on any public non-login surface: www.windriver.com is behind a Cloudflare bot "
    "challenge, the support2.windriver.com Product Lifecycle page is login-gated, and the public "
    "Discontinued Products page lists only Linux/Pulsar/Device Cloud (not VxWorks). VxWorks 6.x "
    "(6.7/6.8/6.9/6.9.4/6.9.4.12) — the most-deployed VxWorks family in ICS/SCADA/HMI — is "
    "documented as the operationally most significant lifecycle gap, not_yet_represented because no "
    "gate-compliant primary source is tractable.")

rtos_section("4. QNX (BlackBerry) findings", "QNX", loaded[1][1], loaded[1][2],
    "QNX is the dominant automotive, medical, and industrial RTOS, certified to ISO 26262 ASIL-D, "
    "DO-178C Level A, and IEC 62304 (BMW/Mercedes/Tesla infotainment and ADAS, medical devices, "
    "industrial controllers). QNX publishes a structured public lifecycle table at lifecycle.qnx.com "
    "with three columns — Initial Availability (GA), End of Sale and Standard Support (EOS), and End "
    "of Life (EOL) — making it a richer primary source than the VxWorks blog. Eight QNX SDP releases "
    "are recorded, spanning the full mainline history from 2003 to present: SDP 8.0.x (current "
    "mainline, mainstream), 7.1.x (mainstream), 7.0.x (extended — past EOS 2025-03-31, before EOL "
    "2027-03-31, the first extended_support record in the corpus), 6.6.x (end_of_support, EOL "
    "2024-02-29 corroborated by two independent QNX sources), and 6.5.x/6.4.x/6.3.x/6.2.x (all "
    "end_of_support, EOL 2022-12-31, EOS 'N/A - moving directly to EOL'). Five of eight QNX SDP "
    "releases are past EOL — the operationally significant finding for automotive/medical/industrial "
    "QNX deployments. GA dates are month-level only, so standard_support.start_date remains UNKNOWN "
    "and the derivation relies on the EOS/EOL boundaries.")

rtos_section("5. Zephyr (Zephyr Project) findings", "Zephyr", loaded[2][1], loaded[2][2],
    "Zephyr is the dominant open-source RTOS for IoT and industrial sensors (ARM Cortex-M, RISC-V), "
    "governed by the Zephyr Project under the Linux Foundation. The Zephyr Project publishes a "
    "structured LTS release table at docs.zephyrproject.org with day-level EOL dates, plus a "
    "dedicated EOL-releases page and an LTS policy page. Three Zephyr LTS releases are recorded: "
    "3.7.0 LTS3 (GA 2024-07-26 day-level, EOL 2029-07-27, mainstream_support — currently supported), "
    "2.7.6 LTS2 (EOL 2025-01-26, end_of_support), and 1.14.1 LTS1 (EOL 2022-01-01, end_of_support). "
    "The Zephyr LTS model maintains each release for approximately five years with no separate EOS "
    "milestone (GA to EOL directly), so extended_support.status is not_offered — a distinct model "
    "from the commercial RTOS (QNX, VxWorks) which have EOS-to-EOL extended windows. The "
    "EOL-releases page explicitly states 'End-of-life releases are no longer maintained and do not "
    "receive security fixes', strengthening the end_of_support determination for the two past-EOL "
    "records. This is the first open-source embedded RTOS lifecycle batch in the corpus.")

rtos_section("6. FreeRTOS (FreeRTOS/AWS) findings", "FreeRTOS", loaded[3][1], loaded[3][2],
    "FreeRTOS is the most widely deployed embedded RTOS globally (40+ architecture ports, IoT "
    "endpoints, some ICS sensors), maintained by AWS for the FreeRTOS community. The official "
    "github.com/FreeRTOS/FreeRTOS-LTS repository publishes a per-tag README for each LTS release "
    "stating the 'LTS Until' date — the public maintenance-end/EOL. Four FreeRTOS LTS releases are "
    "recorded: 202604.00-LTS (LTS Until 2028-04-30, mainstream_support), 202406.00-LTS (LTS Until "
    "2026-06-30, end_of_support — past LTS Until only ~5 months before the review), 202210.00-LTS "
    "(LTS Until 2024-10-31, end_of_support), and 202012.00-LTS (LTS Until 2022-12-31, end_of_support). "
    "The FreeRTOS LTS model provides a two-year security-update window with no separate EOS, so "
    "extended_support.status is not_offered. FreeRTOS uses date-based versioning (YYYYMM). AWS "
    "offers a paid Extended Maintenance Plan (EMP) for up to 10 additional years, which is a "
    "commercial add-on and is NOT modeled as the public-LTS EOL. Three of four FreeRTOS LTS "
    "releases are past EOL, reflecting the high EOL churn of the two-year LTS cadence (versus "
    "Zephyr's five-year and QNX's ~ten-year windows).")

H("7. Cross-RTOS analysis", 1)

status_counts = Counter(r["status_at_review"] for r in rows)
eol_count = status_counts.get("end_of_support", 0)
main_count = status_counts.get("mainstream_support", 0)
ext_count = status_counts.get("extended_support", 0)
nr_count = status_counts.get("needs_review", 0)
P(f"Across the {len(rows)} ICS/embedded-RTOS lifecycle records, {eol_count} are end_of_support "
  f"(past EOL at the 2026-11-18 review), {main_count} are in mainstream_support, {ext_count} are in "
  f"extended_support, and {nr_count} are needs_review. The end_of_support concentration is the "
  f"operationally significant finding: all four RTOS vendors/projects have shipping product lines "
  f"whose older releases are past vendor end-of-support, yet these releases remain deployed in "
  f"long-life industrial, automotive, aerospace, medical, and IoT systems where field replacement "
  f"cycles exceed vendor maintenance windows. The four RTOS exhibit distinct lifecycle models that "
  f"the gate captures faithfully: QNX uses a GA-to-EOS-to-EOL model with an extended-support window "
  f"(and an 'EOS = N/A, moving directly to EOL' variant for legacy releases); VxWorks has an EOL "
  f"policy defined in a Support Terms PDF but publishes no structured table; Zephyr uses a "
  f"five-year LTS window with no EOS; FreeRTOS uses a two-year LTS window with no EOS. The EOL "
  f"churn rate differs sharply — FreeRTOS's two-year window produces the highest churn (3 of 4 "
  f"records past EOL, including one only five months past), while QNX's ~ten-year windows produce "
  f"the lowest relative churn. QNX SDP 6.6.x is the only record in the corpus with two-source "
  f"corroboration of its EOL date. The derivation function makes every status determination "
  f"mechanical and auditable: any reviewer can recompute the status from the source dates and the "
  f"review date without trusting a declared label, and the verification confirmed zero mismatches "
  f"across all 33 lifecycle records in the repository.")

H("8. Limitations and next steps", 1)
P("The corpus is deliberately bounded and honest. The VxWorks batch carries no VxWorks 6.x records "
  "because Wind River does not publish them publicly (Cloudflare bot challenge + login-gated Product "
  "Lifecycle page + Discontinued Products page that excludes VxWorks); this is the operationally "
  "most significant gap, documented formally in the coverage not_yet_represented. The QNX batch "
  "covers eight SDP mainline releases but not the QNX Hypervisor, QNX OS for Safety/Medical/"
  "Automotive, QNX Platform for ADAS/Instrument Clusters, or the legacy QNX 4/2 (all named on the "
  "lifecycle table with complete dates, awaiting future records). Day-level GA dates are "
  "unavailable for most records (month-level only in the sources), with the exception of Zephyr "
  "3.7.0 (day-level GA 2024-07-26). INTEGRITY (Green Hills Software) and PikeOS (SYSGO) were "
  "evaluated and rejected: neither publishes public version-level lifecycle dates. The next steps "
  "are to pursue Wind River primary sources for the VxWorks 6.x window via archived documentation "
  "or a human-browser gate-review pass, to extend the QNX batch to the Hypervisor and OS for Safety "
  "rows, to add the future Zephyr LTS4/LTS5 once their GA dates publish, and to evaluate additional "
  "embedded RTOS (micro-ROS, RIOT, Mbed OS) for lifecycle-batch tractability. All records remain "
  "metadata-only vendor/project maintenance facts; no host-fingerprinting, vulnerability-matching, "
  "or exploitation is claimed or implied.")

docx_path = DL / "ICS_RTOS_LIFECYCLE_REPORT.docx"
doc.save(docx_path)
print(f"WROTE {docx_path} ({docx_path.stat().st_size} bytes)")
print("Sections: 8 + cover | Tables: 4 (VxWorks/QNX/Zephyr/FreeRTOS detail)")
