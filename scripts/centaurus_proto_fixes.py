#!/usr/bin/env python3
"""Apply the 4 remaining PROTO judge-2 fixes (Edit failed for lack of prior Read)."""
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / "htm-wt-centaurus/knowledge/protocols"

# PROTO-IEC-61400-25: add MMS scope + candidate-mapping caveat to PW-61400-25-REACHABLE-ACROSS-TRUST.
p = REPO / "PROTO-IEC-61400-25.yaml"
t = p.read_text(encoding="utf-8")
old = ("      IEC 61400-25 (MMS mapping) reachability across trust boundaries enables\n"
       "      mediation, control-point manipulation and rogue-station sessions against\n"
       "      the turbine controller.\n")
new = ("      IEC 61400-25 (MMS mapping) reachability across trust boundaries enables\n"
       "      mediation, control-point manipulation and rogue-station sessions against\n"
       "      the turbine controller. This warning assumes the IEC 61850-8-1 MMS mapping\n"
       "      (the default 61400-25 mapping); for the SOAP, OPC/XML-DA, IEC 60870-5-104\n"
       "      or DNP3 mappings the exposed artifacts differ \u2014 do not infer MMS-specific\n"
       "      exposure from protocol presence alone. This is a candidate mapping derived\n"
       "      from the protocol's trust model, not an observation that any specific\n"
       "      turbine controller accepts these actions.\n")
assert old in t, "IEC-61400-25 anchor not found"  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
p.write_text(t.replace(old, new, 1), encoding="utf-8")
print("  PROTO-IEC-61400-25: second-warning caveat applied")

# PROTO-LONWORKS: fix typos + add caveat to PW-LONWORKS-IP-REACHABLE.
p = REPO / "PROTO-LONWORKS.yaml"
t = p.read_text(encoding="utf-8")
old_typo = ("and of view) without credentials This is a candidate mapping derived from the protocol's trust model, not an observation that any specific device accepts these actions; do not infer reachability or exploitability from protocol presence alone..")
new_typo = ("and of view) without credentials. This is a candidate mapping derived from the protocol's trust model, not an observation that any specific device accepts these actions; do not infer reachability or exploitability from protocol presence alone.")
assert old_typo in t, "LONWORKS typo anchor not found"  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
t = t.replace(old_typo, new_typo, 1)
old2 = ("      IP-tunneled LonWorks (ISO/IEC 14908-4) reachable across trust boundaries:\n"
        "      loss-of-control and theft-of-operational-information postures are enabled,\n"
        "      and LonTalk blends with standard building-automation traffic (standard\n"
        "      application layer protocol).\n")
new2 = ("      IP-tunneled LonWorks (ISO/IEC 14908-4) reachable across trust boundaries:\n"
        "      loss-of-control and theft-of-operational-information postures are enabled,\n"
        "      and LonTalk blends with standard building-automation traffic (standard\n"
        "      application layer protocol). These are candidate technique mappings, not\n"
        "      proof of impact; do not infer reachability or exploitability from protocol\n"
        "      presence alone.\n")
assert old2 in t, "LONWORKS second-warning anchor not found"  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
t = t.replace(old2, new2, 1)
p.write_text(t, encoding="utf-8")
print("  PROTO-LONWORKS: typos fixed + second-warning caveat applied")

# PROTO-UDS: add REVIEW_REQUIRED caveat to csnumber 87962.
p = REPO / "PROTO-UDS.yaml"
t = p.read_text(encoding="utf-8")
old = '  - "https://www.iso.org/standard/87962.html"'
new = '  - "https://www.iso.org/standard/87962.html"  # ISO 14229-1:2026 edition. REVIEW_REQUIRED: the widely-cited established current edition is ISO 14229-1:2020 (csnumber 72439); the 2026 edition URL resolves but the edition choice should be confirmed against iso.org directly (Cloudflare blocks automated access).'
assert old in t, "UDS 87962 anchor not found"  # noqa: S101  # assert is the invariant primitive of this offline analysis script over curated local data
p.write_text(t.replace(old, new, 1), encoding="utf-8")
print("  PROTO-UDS: REVIEW_REQUIRED caveat applied")
print("done")
