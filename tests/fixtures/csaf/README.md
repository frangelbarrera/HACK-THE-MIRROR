# Primary-source CSAF test extracts

These small fixtures are **selected structural extracts**, not complete copies of
the vendor advisories. They retain the original advisory identifiers, source
metadata, selected product definitions, product-status IDs, remediation links,
and CVSS records needed to exercise the importer against real-world CSAF patterns.

Sources reviewed on 2026-10-31:

- Siemens SSA-377139, Industrial Edge Device Kit:
  https://cert-portal.siemens.com/productcert/csaf/ssa-377139.json
- Siemens SSA-591731, SIMATIC S7 PLC Web Server:
  https://cert-portal.siemens.com/productcert/csaf/ssa-591731.json
- Siemens ProductCERT CSAF feed:
  https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json

Only selected Product IDs are included in each extract; therefore the fixtures
must not be used as complete product matrices or imported as operational
intelligence. The test assertions verify preservation/indexing of the selected
source facts, not the complete advisory contents. Fetch the linked primary
documents and their current revisions for production ingestion.


## OASIS JSON Schema validation

The official CSAF 2.0 JSON Schema is vendored at
`tests/fixtures/csaf/csaf_json_schema.json` for offline conformance tests.
The tests validate these extracts against that schema. OASIS's schema delegates
CVSS v2/v3 subdocuments to FIRST-hosted schemas; the test resolver supplies only
minimal local contracts for CVSS version, vector prefix and base score. It does
not claim full FIRST CVSS schema conformance. See
`tests/fixtures/csaf/OASIS-SCHEMA-NOTICE.md`.


## Complete CISA Rockwell CSAF documents

The following complete CSAF 2.0 documents are copied from the official CISA
CSAF repository at pinned commit
`3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06` (CISA is the publisher of these republications; they are not
presented as manufacturer-signed Rockwell source documents):

- ICSA-26-244-01 — RSLinx Classic:
  `https://github.com/cisagov/CSAF/blob/3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06/csaf_files/OT/white/2026/icsa-26-244-01.json`
- ICSA-26-244-03 — Logix Platform:
  `https://github.com/cisagov/CSAF/blob/3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06/csaf_files/OT/white/2026/icsa-26-244-03.json`
- ICSA-26-246-04 — ArmorStart LT:
  `https://github.com/cisagov/CSAF/blob/3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06/csaf_files/OT/white/2026/icsa-26-246-04.json`

These complete documents are used for importer lossless-preservation tests and
OASIS CSAF 2.0 JSON Schema validation. They remain test fixtures, not imported
production knowledge records. Product states remain vendor/CISA source data and
are never automatically converted to asset-level findings.


## Rockwell primary-source cross-check

For ICSA-26-244-03, the corresponding Rockwell Automation primary advisory
is SD1792 (HTML):
https://www.rockwellautomation.com/en-us/trust-center/security-advisories/advisory.SD1792.html

Rockwell's portal identifies the Logix Platform advisory and documents the same
CVE-2026-9637 product families and firmware ranges. This is a vendor HTML
cross-check only; the JSON fixture remains CISA's complete CSAF republication.
Rockwell confirms its advisory portal now provides CSAF 2.0 content, but a
direct manufacturer CSAF JSON URL for SD1792 was not established during this
review.


## Complete CISA HMS Networks CSAF document

- ICSA-26-293-01 — HMS Networks PEAK-System PCAN Windows drivers:
  `https://github.com/cisagov/CSAF/blob/3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06/csaf_files/OT/white/2026/icsa-26-293-01.json`

This is the complete CISA-published CSAF 2.0 document from the same pinned
repository revision used for the Rockwell republications. CISA is the publisher;
the file is not represented as a vendor-signed HMS Networks source document.
The test verifies all six CVEs, both product/version branches, product-status
references, remediations, lossless source preservation, and OASIS schema
conformance. It is a test fixture only and does not become production
vulnerability intelligence or automatic asset applicability.


## Complete CISA WAGO CSAF document

- ICSA-26-085-01 — WAGO GmbH & Co. KG Industrial Managed Switches:
  `https://github.com/cisagov/CSAF/blob/3c2594d3dfa2ae5e36146f934b5e231ffbdb3d06/csaf_files/OT/white/2026/icsa-26-085-01.json`

This complete CISA-published CSAF 2.0 republication contains 37 products in the
branch tree, 48 relationship-derived products, 48 `installed_on` relationships,
and two product groups (32 affected and 16 fixed products). CISA is the
publisher; this is not represented as a vendor-signed WAGO source document.
Tests exercise lossless preservation, group membership, relationship indexing,
model-number identity, product status, remediation group references, and OASIS
schema conformance. It remains a test fixture and never creates automatic
asset-level applicability.
