# OASIS CSAF 2.0 JSON Schema

This file is the official CSAF 2.0 JSON Schema copied from the OASIS-maintained
CSAF repository for offline conformance tests.

- Official schema identifier:
  https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json
- OASIS repository source:
  https://github.com/oasis-tcs/csaf/blob/master/csaf_2.0/json_schema/csaf_json_schema.json
- JSON Schema draft: 2020-12
- Vendored copy reviewed: 2026-10-31

The vendored JSON file is kept unmodified. Its nested CVSS references point to
FIRST-hosted schemas. The test suite resolves those URIs locally using narrow
offline contracts for CVSS version, vector prefix and base score. Those contracts
are not full copies of FIRST's CVSS schemas and do not claim full CVSS schema
conformance. See the separate README and importer documentation for this boundary.

OASIS CSAF 2.0 copyright and permissions notices apply. The OASIS work product
allows copying and derivative implementation material subject to retaining the
copyright notice and applicable notice section. See the official specification:
https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html
