# OT/ICS intelligence sources

## Reference sources

| Source | Use | Ingestion rule |
|---|---|---|
| MITRE ATT&CK ICS STIX | Techniques, tactics, groups, software and relationships | Pin the release, bundle hash and date; apply a diff |
| CISA ICS Advisories | OT vulnerabilities and mitigations | Extract product, versions, CVE, conditions and mitigations |
| NVD CVE/CPE | Identifiers, metrics and configurations | Preserve CPE criteria/version ranges; distinguish NVD from vendor data |
| Vendor advisories | Confirm affected and fixed versions | Primary source wins; record the advisory and its date |
| CISA OT Asset Inventory | Taxonomy, criticality, zones and conduits | Inventory guidance, not a vulnerability list |

## Verified research (2026-10-30)

- MITRE publishes ATT&CK as versioned, automatable STIX data.
- The official mitre-attack/attack-stix-data repository contains the ICS
  ATT&CK bundle v20.0 (2026-10-13).
- NVD documents CPE criteria with inclusive and exclusive version bounds.
- On 2026-09-15 CISA published advisories covering Schneider Electric
  SCADAPack x70 and Siemens Reyrolle 7SR5, among others.
- The joint CISA OT inventory guidance recommends categorizing assets, zones
  and communication paths.

## Limits

CVEs are never imported by textual vendor matching. No binary malware samples
or payloads are stored. Indicators require a source, date, context, confidence
and - where applicable - an expiry. Unverified data stays a candidate and
never triggers confirmed findings.

## Added protocol coverage

Initial profiles were added for PROFINET RT/DCP, EtherCAT and the IEC 61850
MMS, GOOSE and Sampled Values profiles. TCP ports are deliberately not
assigned to Layer-2 profiles. For IEC 61850, MMS is recorded separately
(TCP/102) while the GOOSE/SV profiles are documented without a TCP/UDP port.

Primary sources reviewed:
- PI publishes the PROFINET Specification 2026.07 and Security Guideline
  2025.11: https://www.profibus.com/download/specifications-standards
- The PROFINET FAQ confirms EtherType 0x8892 for RT/DCP:
  https://www.profinet.com/community/faq
- ETG documents EtherType 0x88A4 and cybersecurity notes:
  https://www.ethercat.org/en/technology.html
- IEC 62351-6 covers security of IEC 61850 profiles:
  https://webstore.iec.ch/en/publication/63742
- IEC explains the relationship between IEC 62351 and MMS/GOOSE/SV:
  https://iec61850.dvl.iec.ch/what-is-61850/technical-principles/61850-cybersecurity/

## New industrial products in the identity inventory

Added as families to identify (not as confirmed CVE findings): Rockwell
RSLinx Classic, Redundancy Module Configuration Tool, FactoryTalk Activation
Manager, Historian ME and Logix Platform; Schneider Modicon M340; Mitsubishi
GX Works3; Hitachi Energy FACTS Control Platform; and ABB Ability Edgenius.
The selection is based on the CISA bulletins of 2026-09-01 and 2026-09-17.
Version ranges and applicability conditions must be extracted from the
individual advisory and the vendor before any finding is issued:
https://content.govdelivery.com/accounts/USDHSCISA/bulletins/427ed05
https://content.govdelivery.com/accounts/USDHSCISA/bulletins/42b3c27

## Offline analysis tooling

Offline analysis profiles were added for Suricata (PCAP), Sigma (rule
conversion) and YARA (local artifacts). They are reference entries only and
are not executable from the agent runtime. Active-mode profiles (Nmap,
Greenbone/OpenVAS) exist only as disabled, future reference entries with
typed-handler prerequisites; nothing in the catalog is executable as shipped.

## ATT&CK ICS synchronization

The script `python -m scripts.sync_attack_ics --version 20.0` downloads the
versioned MITRE STIX 2.1 bundle, computes its SHA-256 and compares active,
retired and local IDs. The tool is deliberately read-only: it reports
differences but never creates, deletes or modifies techniques automatically.
The exact bundle can be kept with `--snapshot-dir` for reproducibility. The
download URL is built from the official versioned path in the MITRE
repository; arbitrary URLs are not accepted.

Synchronization is a drift review, not an automatic approval. Every
difference must be evaluated to preserve local history, source references
and meaning changes before the KB is updated.

## CISA advisories recorded as candidates

References were recorded for ICSA-26-244-01..06 (Rockwell Automation) and
ICSA-26-260-02/03/04/06 (Mitsubishi Electric, Hitachi Energy, Schneider
Electric and ABB). The source material consulted for this first pass is the
CISA publication summaries, which identify products but do not by themselves
constitute an affected-versions matrix. Each entry is therefore stored with
`applicability_status: UNKNOWN`, `version_matrix_status:
PENDING_VENDOR_VALIDATION` and `automatic_applicability: false`. The
knowledge review refuses to let these records trigger automatic
applicability until the exact matrix is verified in the individual advisory
and the vendor notice.

## Siemens Industrial Edge Device Kit CVEs

CVE-2026-44414 (CVSS v3.1 6.8; CWE-35) and CVE-2026-44415 (CVSS v3.1 9.1;
CWE-35) were incorporated from Siemens ProductCERT SSA-377139 V1.0,
published 2026-10-13 and republished by CISA as ICSA-26-295-09 on
2026-10-22. The advisory identifies access to internal APIs/paths by
authenticated users; the second CVE adds possible data deletion.

The vendor matrix distinguishes arm64 and x86-64:
- V1.5 to V1.25: all versions affected; Siemens states no fix is planned in
  SSA-377139 V1.0.
- V1.26: versions prior to V1.26.2-1.
- V1.27: versions prior to V1.27.1-1.
- V1.28: versions prior to V1.28.0-6.

The applicability engine incorporates Siemens dotted-hyphen comparison and
product-prefix matching for this matrix. An unknown version yields
POTENTIALLY_AFFECTED, never a confirmed positive. CVE posture records do not
use generic predicates to fire findings: evaluation requires exact identity
and version. Downstream devices built on the kit must additionally be
reviewed against SSA-832641; the advisory is not extrapolated to the entire
Siemens Industrial Edge family.

Primary sources:
- Siemens SSA-377139: https://cert-portal.siemens.com/productcert/html/ssa-377139.html
- Siemens SSA-832641 (downstream devices): https://cert-portal.siemens.com/productcert/html/ssa-832641.html
- CISA ICSA-26-295-09: https://www.cisa.gov/news-events/ics-advisories/icsa-26-295-09

## Siemens SIMATIC WinCC CVE

CVE-2026-59241 was incorporated from Siemens SSA-550198 V1.0 (2026-10-13),
republished by CISA as ICSA-26-295-13. Siemens documents an incorrect
database role permission assignment (CWE-266): a remote authenticated
attacker with database access can escalate privileges and execute commands
on the host. CVSS v3.1 8.8 and v4.0 8.7.

- SIMATIC WinCC V7.5: all versions affected; no fix available in SSA-550198
  V1.0.
- SIMATIC WinCC V8.0: update to V8.0 Update 11 or later.
- SIMATIC WinCC V8.1: update to V8.1 Update 7 or later.

The version comparator incorporates the Siemens "Vx.y Update n" scheme. The
record does not fire a generic finding: it requires identifying the exact
WinCC line and Update. The permitted validation is inventory and role
review; no escalation attempts or command execution are automated.
Primary source: https://cert-portal.siemens.com/productcert/html/ssa-550198.html

## BlackEnergy and the historical Ukraine campaign

The defensive profile `MP-BLACKENERGY` and the historical summary
`MITRE-C0028-UKRAINE-POWER-2015` were added, with references to MITRE
ATT&CK and CISA. The profile records BlackEnergy2/3 and the associated
KillDisk behavior while keeping attribution caution explicit: the presence
of the malware in an environment does not by itself prove it caused every
power outage. No samples, unverified hashes, payloads or exploit code are
included; observables are limited to defensive telemetry and evidence.
