"""Focused loading tests for the Moxa product-family records.

Batch 2 created the MOXA-NPORT record scoped to the one-port 5100/5100A
series; the same-day enrichment added the manual and ICSA-17-320-01
sources; batch 3 expanded the record in place to the 5200/5200A, 5400,
5600, 5600-DT, 5000AI-M12 and P5150A series; batch 4 added the separate
MOXA-IA5000 family record for the NPort IA5000/IA5000A/IA5000-G2
industrial device-server series; batch 5 added the separate
MOXA-IA5000A-IAW5000A-IO family record for the phased-out NPort
IA5000A-I/O (combo) and IAW5000A-I/O (wireless) device-server series
with built-in digital I/O. The product-family registry is a
data-only catalog (it is not loaded by ``KnowledgeBase.load()`` as a
runtime lookup table), so these tests validate the records the same way
``tests/test_intelligence_catalog.py`` does: by reading the YAML directly
and asserting structure, source attribution and the non-authorizing
invariants.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INTEL = ROOT / "knowledge" / "intelligence"


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_moxa_nport_family_record_is_present_and_source_attributed():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-NPORT")
    assert record is not None
    assert record["vendor"] == "Moxa Inc."
    assert record["status"] == "documented"
    assert record["automatic_testing"] is False
    # Exact model inventory for the two cataloged series (no wildcards).
    assert (
        "NPort 5100 Series one-port models: NPort 5110, NPort 5110-T, "
        "NPort 5130, NPort 5150" in record["products"]
    )
    assert (
        "NPort 5100A Series one-port models: NPort 5110A, NPort 5110A-T, "
        "NPort 5130A, NPort 5130A-T, NPort 5150A, NPort 5150A-T"
        in record["products"]
    )
    assert {"exact_product_line", "model", "firmware_version"} <= set(
        record["identity_fields"]
    )
    # Every source id resolves to a registry record and each https URL matches.
    registry = {item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]}
    assert set(record["source_ids"]) <= set(registry)
    for source_id in record["source_ids"]:
        assert registry[source_id]["url"] in record["sources"]
    # This batch deliberately curates no CVE records for the family.
    assert "advisories" not in record


def test_moxa_vendor_coverage_record_is_source_attributed():
    catalog = _load(INTEL / "coverage.yaml")
    records = {record["id"]: record for record in catalog["domains"]}
    record = records.get("VENDOR-MOXA")
    assert record is not None
    assert record["category"] == "vendor_platform"
    assert record["automatic_testing"] is False
    assert record["status"] == "documented"
    registry = {item["id"] for item in _load(INTEL / "sources.yaml")["sources"]}
    assert set(record["source_ids"]) <= registry


BATCH3_SERIES_STRINGS = [
    "NPort 5200 Series two-port models: NPort 5210, NPort 5210-T, "
    "NPort 5230, NPort 5230-T, NPort 5232, NPort 5232-T, NPort 5232I, "
    "NPort 5232I-T",
    "NPort 5200A Series two-port models: NPort 5210A, NPort 5210A-T, "
    "NPort 5230A, NPort 5230A-T, NPort 5250A, NPort 5250A-T",
    "NPort 5400 Series four-port models: NPort 5410, NPort 5430, "
    "NPort 5430I, NPort 5450, NPort 5450-T, NPort 5450I, NPort 5450I-T",
    "NPort 5600 Series rackmount models: NPort 5610-8, NPort 5610-8-48V, "
    "NPort 5610-16, NPort 5610-16-48V, NPort 5630-8, NPort 5630-16, "
    "NPort 5650-8, NPort 5650-8-T, NPort 5650-8-M-SC, NPort 5650-8-S-SC, "
    "NPort 5650-8-HV-T, NPort 5650-16, NPort 5650-16-T, NPort 5650-16-M-SC, "
    "NPort 5650-16-S-SC, NPort 5650-16-HV-T",
    "NPort 5600-DT Series eight-port models: NPort 5610-8-DT, "
    "NPort 5610-8-DT-T, NPort 5610-8-DT-J, NPort 5650-8-DT, "
    "NPort 5650-8-DT-T, NPort 5650-8-DT-J, NPort 5650I-8-DT, "
    "NPort 5650I-8-DT-T",
    "NPort 5000AI-M12 Series M12-connector models: NPort 5150AI-M12, "
    "NPort 5150AI-M12-CT, NPort 5150AI-M12-T, NPort 5150AI-M12-CT-T, "
    "NPort 5250AI-M12, NPort 5250AI-M12-CT, NPort 5250AI-M12-T, "
    "NPort 5250AI-M12-CT-T, NPort 5450AI-M12, NPort 5450AI-M12-CT, "
    "NPort 5450AI-M12-T, NPort 5450AI-M12-CT-T",
    "NPort P5150A Series one-port PoE models: NPort P5150A, NPort P5150A-T",
]

BATCH3_SOURCE_IDS = [
    "MOXA-NPORT-5200-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-5200A-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-5400-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-5600-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-5600-DT-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-5000AI-M12-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-P5150A-SERIES-PRODUCT-PAGE",
    "CISA-ICSA-18-200-04",
    "MOXA-MPSA-257331",
]


def test_moxa_nport_family_covers_5200_5200a_5400_5600_series():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-NPORT")
    assert record is not None
    assert record["vendor"] == "Moxa Inc."
    assert record["status"] == "documented"
    assert record["automatic_testing"] is False
    # Exact series inventories added by the batch-3 expansion (no wildcards,
    # one bundled string per official Moxa series page).
    for series_string in BATCH3_SERIES_STRINGS:
        assert series_string in record["products"]
    # The original 5100/5100A entries remain in place after the expansion.
    assert (
        "NPort 5100 Series one-port models: NPort 5110, NPort 5110-T, "
        "NPort 5130, NPort 5150" in record["products"]
    )
    # A-series and non-A series strings stay distinct; no entry conflates
    # a 5200 model with a 5200A model.
    for series_string in BATCH3_SERIES_STRINGS:
        if "5200A Series" in series_string:
            assert "NPort 5210A" in series_string and "NPort 5210," not in series_string


def test_moxa_nport_new_sources_are_attributed_and_resolvable():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-NPORT")
    registry = {item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]}
    for source_id in BATCH3_SOURCE_IDS:
        assert source_id in record["source_ids"]
        assert source_id in registry
        source = registry[source_id]
        assert source["url"].startswith("https://")
        assert source["url"] in record["sources"]
        assert source["organization"]
        assert source["type"]
        notes = source.get("notes", "")
        # Batch-3 sources carry "Checked 2026-11-11"; the 5000AI-M12 page
        # note was re-fetched live and re-dated 2026-11-12 by the batch-4
        # round (its "are not cataloged" sentence was corrected when the
        # IA5000/IA5000A series became the separate MOXA-IA5000 record).
        expected_check = (
            "Checked 2026-11-12"
            if source_id == "MOXA-NPORT-5000AI-M12-SERIES-PRODUCT-PAGE"
            else "Checked 2026-11-11"
        )
        assert expected_check in notes
        # Non-authorizing provenance language on every new catalog source.
        if source_id.startswith("MOXA-NPORT-"):
            assert "not evidence of a deployed device" in notes


def test_moxa_nport_record_remains_non_authorizing():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-NPORT")
    assert record is not None
    # Catalog identity only: no curated CVE records for the family.
    assert "advisories" not in record
    assert record["automatic_testing"] is False
    assert record["status"] == "documented"
    # Excluded families must not leak into the model inventory: IA5000,
    # IAW5000, the W-series wireless servers, MGate gateways and EDS
    # switches are separate product families outside this record.
    joined = " ".join(record["products"])
    for excluded in ("IA5150", "IA5250", "IA5000", "IAW5000", "W2150A", "W2250A", "MGate", "EDS-"):
        assert excluded not in joined
    # Every product string is descriptive inventory, not a match key: none
    # carries a firmware version or CVE id.
    for product_string in record["products"]:
        assert "CVE-" not in product_string
        assert "firmware" not in product_string.lower()


def test_moxa_families_are_exactly_the_four_registered_records():
    catalog = _load(INTEL / "products.yaml")
    moxa_families = [
        family["id"]
        for family in catalog["families"]
        if family["vendor"] == "Moxa Inc."
    ]
    # Batch 7 deliberately adds the fourth Moxa family record
    # MOXA-MGATE-MB3170-MB3270 (the MGate MB3170/MB3270 advanced
    # Modbus-gateway lineage and its current MB3170-G2/MB3270-G2/
    # MB3470-G2 generation, reserved by the MOXA-NPORT, MOXA-IA5000 and
    # MOXA-IA5000A-IAW5000A-IO exclusion notes); docs/coverage-matrix.md
    # now lists "Moxa Inc. (4) | MOXA-NPORT, MOXA-IA5000,
    # MOXA-IA5000A-IAW5000A-IO, MOXA-MGATE-MB3170-MB3270" and 45
    # families across 21 known vendors. The exact-list assertion stays
    # strict so an accidental fifth Moxa family still fails.
    assert moxa_families == [
        "MOXA-NPORT",
        "MOXA-IA5000",
        "MOXA-IA5000A-IAW5000A-IO",
        "MOXA-MGATE-MB3170-MB3270",
    ]


IA5000_SERIES_STRINGS = [
    "NPort IA5000 Series one- and two-port models: NPort IA-5150, "
    "NPort IA-5150-T, NPort IA-5150I, NPort IA-5150I-T, NPort IA-5150-M-SC, "
    "NPort IA-5150-M-SC-T, NPort IA-5150I-M-SC, NPort IA-5150I-M-SC-T, "
    "NPort IA-5150-S-SC, NPort IA-5150-S-SC-T, NPort IA-5150I-S-SC, "
    "NPort IA-5150I-S-SC-T, NPort IA-5150-M-ST, NPort IA-5150-M-ST-T, "
    "NPort IA-5250, NPort IA-5250-T, NPort IA-5250I, NPort IA-5250I-T",
    "NPort IA5000A Series one-, two- and four-port models: NPort IA5150A, "
    "NPort IA5150A-T, NPort IA5150AI, NPort IA5150AI-T, NPort IA5150A-IEX, "
    "NPort IA5150A-T-IEX, NPort IA5150AI-IEX, NPort IA5150AI-T-IEX, "
    "NPort IA5250A, NPort IA5250A-T, NPort IA5250AI, NPort IA5250AI-T, "
    "NPort IA5250A-IEX, NPort IA5250A-T-IEX, NPort IA5250AI-IEX, "
    "NPort IA5250AI-T-IEX, NPort IA5450A, NPort IA5450A-T, NPort IA5450AI, "
    "NPort IA5450AI-T",
    "NPort IA5000-G2 Series models: NPort IA5150-G2, NPort IA5150-G2-T, "
    "NPort IA5150I-G2, NPort IA5150I-G2-T, NPort IA5150-M-SC-G2, "
    "NPort IA5150-M-SC-G2-T, NPort IA5150-S-SC-G2, NPort IA5150-S-SC-G2-T, "
    "NPort IA5150-SFP-G2, NPort IA5150-SFP-G2-T, NPort IA5250-G2, "
    "NPort IA5250-G2-T, NPort IA5250I-G2, NPort IA5250I-G2-T, "
    "NPort IA5250-TB-G2, NPort IA5250-TB-G2-T, NPort IA5250I-TB-G2, "
    "NPort IA5250I-TB-G2-T, NPort IA5450-G2, NPort IA5450-G2-T, "
    "NPort IA5450I-G2, NPort IA5450I-G2-T, NPort IA5450-TB-G2, "
    "NPort IA5450-TB-G2-T, NPort IA5450I-TB-G2, NPort IA5450I-TB-G2-T",
]

BATCH4_NEW_SOURCE_IDS = [
    "MOXA-NPORT-IA5000-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-IA5000A-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-IA5000-G2-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-IA5000-G2-SERIES-USERS-MANUAL",
    "MOXA-PDN-0000445507",
    "MOXA-MPSA-210401",
    "MOXA-MPSA-190703",
]

BATCH4_REUSED_SOURCE_IDS = [
    "MOXA-NPORT-5000-SERIES-USERS-MANUAL",
    "MOXA-MPSA-233328",
    "MOXA-MPSA-257331",
]


def test_moxa_ia5000_family_record_is_present_and_source_attributed():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-IA5000")
    assert record is not None
    assert record["vendor"] == "Moxa Inc."
    assert record["status"] == "documented"
    assert record["automatic_testing"] is False
    # Hardware version is a legitimate identity field for this family:
    # MPSA-233328 fences its IA5000 rows by hardware revision.
    assert {"exact_product_line", "model", "hardware_version",
            "firmware_version"} <= set(record["identity_fields"])
    # Every source id resolves to a registry record and each https URL
    # matches; the manual and both family-wide advisories are reused
    # registered sources, not re-registered duplicates.
    registry = {item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]}
    assert set(record["source_ids"]) <= set(registry)
    for source_id in record["source_ids"]:
        assert registry[source_id]["url"] in record["sources"]
    for reused in BATCH4_REUSED_SOURCE_IDS:
        assert reused in record["source_ids"]
    # This batch deliberately curates no CVE records for the family.
    assert "advisories" not in record


def test_moxa_ia5000_family_covers_exact_series_models():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-IA5000")
    assert record is not None
    # Exact series inventories from the official Moxa series pages
    # (18 + 20 + 26 = 64 models, no wildcards, one bundled string per
    # series; the hyphenated IA-5xxx, compact IA5xxxA and -G2 generation
    # forms stay distinct).
    for series_string in IA5000_SERIES_STRINGS:
        assert series_string in record["products"]
    total = sum(
        len(series_string.split(": ", 1)[1].split(","))
        for series_string in IA5000_SERIES_STRINGS
    )
    assert total == 64
    # IA5000 vs IA5000A naming must not be conflated.
    joined = " ".join(record["products"])
    assert "NPort IA-5150," in joined
    assert "NPort IA5150A," in joined
    assert "NPort IA5150-G2," in joined


def test_moxa_ia5000_new_sources_are_attributed_and_resolvable():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-IA5000")
    registry = {item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]}
    for source_id in BATCH4_NEW_SOURCE_IDS:
        assert source_id in record["source_ids"]
        assert source_id in registry
        source = registry[source_id]
        assert source["url"].startswith("https://")
        assert source["url"] in record["sources"]
        assert source["organization"]
        assert source["type"]
        notes = source.get("notes", "")
        assert "Checked 2026-11-12" in notes
    # Non-authorizing provenance language on the product and manual
    # sources; lifecycle and advisory sources carry their own fences.
    for source_id in BATCH4_NEW_SOURCE_IDS:
        if source_id.startswith("MOXA-NPORT-"):
            assert "not evidence of a deployed device" in registry[source_id]["notes"]
    assert "not evidence about any" in registry["MOXA-PDN-0000445507"]["notes"]
    for source_id in ("MOXA-MPSA-210401", "MOXA-MPSA-190703"):
        assert "no CVE record is curated" in registry[source_id]["notes"]


def test_moxa_ia5000_record_remains_non_authorizing():
    catalog = _load(INTEL / "products.yaml")
    families = {family["id"]: family for family in catalog["families"]}
    record = families.get("MOXA-IA5000")
    assert record is not None
    # Catalog identity only: no curated CVE records for the family.
    assert "advisories" not in record
    assert record["automatic_testing"] is False
    assert record["status"] == "documented"
    # Excluded families and label traps must not leak into the inventory:
    # the phased-out combo I/O series, the wireless IAW series, the W
    # series, MGate, EDS, the deferred 5600-DT-G2/Express/DTL series and
    # the certification-grouping labels are all outside this record.
    joined = " ".join(record["products"])
    for excluded in ("IAW5", "-6I/O", "-12I/O", "W2150A", "W2250A", "MGate",
                     "EDS-", "5600-DT-G2", "5600-DTL", "IA5100A", "IA5200A",
                     "IA5400A", "IA5000I", "Express", "6000", "S9000"):
        assert excluded not in joined
    # Every product string is descriptive inventory, not a match key:
    # none carries a firmware version or CVE id.
    for product_string in record["products"]:
        assert "CVE-" not in product_string
        assert "firmware" not in product_string.lower()


BATCH5_NEW_SOURCE_IDS = [
    "MOXA-NPORT-IA5000A-IO-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-IAW5000A-IO-SERIES-PRODUCT-PAGE",
    "MOXA-NPORT-IA5000A-IO-SERIES-DATASHEET",
    "MOXA-NPORT-IAW5000A-IO-SERIES-DATASHEET",
    "MOXA-NPORT-IA5000A-IO-IAW5000A-IO-SERIES-USERS-MANUAL",
    "MOXA-MPSA-200702",
    "MOXA-MPSA-210501",
    "MOXA-MPSA-211102",
    "MOXA-MPSA-230304",
    "MOXA-MCSA-171002",
    "CISA-ICSA-21-187-01",
    "CISA-ICSA-20-287-01",
]

BATCH5_REUSED_SOURCE_IDS = [
    "MOXA-MPSA-233328",
]

IA5000A_IO_SERIES_STRINGS = [
    "NPort IA5000A-I/O Series combo models (1 or 2 serial ports; 6 or 12 "
    "digital I/Os): NPort IA5150A-6I/O, NPort IA5150A-12I/O, "
    "NPort IA5250A-6I/O, NPort IA5250A-12I/O",
]

IAW5000A_IO_SERIES_STRINGS = [
    "NPort IAW5000A-I/O Series wireless regional models (1 or 2 serial "
    "ports; 6 or 12 digital I/Os; -CN/-EU/-JP/-US regional WLAN channel "
    "variants): NPort IAW5150A-6I/O-CN, NPort IAW5150A-6I/O-EU, "
    "NPort IAW5150A-6I/O-JP, NPort IAW5150A-6I/O-US, "
    "NPort IAW5150A-12I/O-CN, NPort IAW5150A-12I/O-EU, "
    "NPort IAW5150A-12I/O-JP, NPort IAW5150A-12I/O-US, "
    "NPort IAW5250A-6I/O-CN, NPort IAW5250A-6I/O-EU, "
    "NPort IAW5250A-6I/O-JP, NPort IAW5250A-6I/O-US, "
    "NPort IAW5250A-12I/O-CN, NPort IAW5250A-12I/O-EU, "
    "NPort IAW5250A-12I/O-JP, NPort IAW5250A-12I/O-US",
]


def _get_family(catalog, family_id):
    return next(
        (family for family in catalog["families"] if family["id"] == family_id),
        None,
    )


def test_moxa_ia5000a_iaw5000a_io_family_record_is_present_and_source_attributed():
    catalog = _load(INTEL / "products.yaml")
    registry = {
        item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]
    }
    record = _get_family(catalog, "MOXA-IA5000A-IAW5000A-IO")
    assert record is not None
    assert record["vendor"] == "Moxa Inc."
    assert record["status"] == "documented"
    assert record["automatic_testing"] is False
    # No advisory fences hardware revisions for the I/O series (MPSA-233328
    # partitions only its IA5000 rows by hardware version), so this record
    # deliberately omits hardware_version from its identity fields.
    assert {"exact_product_line", "model", "firmware_version"} <= set(
        record["identity_fields"]
    )
    assert "hardware_version" not in record["identity_fields"]
    # Every source id resolves to a registry record and each URL matches;
    # MPSA-233328 is a reused registered source cited by id, never
    # re-registered as a duplicate.
    assert set(record["source_ids"]) <= set(registry)
    for source_id in record["source_ids"]:
        assert registry[source_id]["url"] in record["sources"]
    for reused in BATCH5_REUSED_SOURCE_IDS:
        assert reused in record["source_ids"]
    # This batch deliberately curates no CVE records for the family.
    assert "advisories" not in record


def test_moxa_ia5000a_iaw5000a_io_family_covers_exact_series_models():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-IA5000A-IAW5000A-IO")
    assert record is not None
    # Exact series inventories from the official Moxa datasheet ordering
    # tables (4 combo + 16 regional wireless models = 20 identities, no
    # wildcards, one bundled string per series; the series pages publish
    # no model tables, so the datasheets are the sole enumerators).
    for series_string in IA5000A_IO_SERIES_STRINGS + IAW5000A_IO_SERIES_STRINGS:
        assert series_string in record["products"]
    total = sum(
        len(series_string.split(": ", 1)[1].split(","))
        for series_string in IA5000A_IO_SERIES_STRINGS + IAW5000A_IO_SERIES_STRINGS
    )
    assert total == 20
    joined = " ".join(record["products"])
    # The combo, industrial and wireless naming forms stay distinct:
    # IA5150A-6I/O (combo) vs IA5150A (industrial, MOXA-IA5000) vs
    # IAW5150A-6I/O (wireless), and the regional variants stay distinct.
    assert "NPort IA5150A-6I/O," in joined
    assert "NPort IAW5150A-6I/O-CN," in joined
    assert "NPort IAW5250A-12I/O-US" in joined
    for region in ("-CN", "-EU", "-JP", "-US"):
        assert "NPort IAW5150A-6I/O" + region in joined
        assert "NPort IAW5250A-12I/O" + region in joined
    # The no-slash CAD label trap and the manual's runtime server-name
    # trap must never leak into the inventory.
    assert "-6IO" not in joined
    assert "-12IO" not in joined
    assert "NPortIA5" not in joined


def test_moxa_ia5000a_iaw5000a_io_new_sources_are_attributed_and_resolvable():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-IA5000A-IAW5000A-IO")
    registry = {
        item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]
    }
    for source_id in BATCH5_NEW_SOURCE_IDS:
        assert source_id in record["source_ids"]
        assert source_id in registry
        source = registry[source_id]
        assert source["url"].startswith("https://")
        assert source["url"] in record["sources"]
        assert source["organization"]
        assert source["type"]
        notes = source.get("notes", "")
        assert "Checked 2026-11-12" in notes
    # Non-authorizing provenance language on the product, datasheet and
    # manual sources; the advisory sources carry their own fences.
    for source_id in BATCH5_NEW_SOURCE_IDS:
        if source_id.startswith("MOXA-NPORT-"):
            assert "not evidence of a deployed device" in registry[source_id]["notes"]
    for source_id in ("MOXA-MPSA-200702", "MOXA-MPSA-210501", "MOXA-MPSA-211102",
                      "MOXA-MPSA-230304", "MOXA-MCSA-171002",
                      "CISA-ICSA-21-187-01", "CISA-ICSA-20-287-01"):
        assert "no CVE record is curated" in registry[source_id]["notes"]


def test_moxa_ia5000a_iaw5000a_io_record_remains_non_authorizing():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-IA5000A-IAW5000A-IO")
    assert record is not None
    # Catalog identity only: no curated CVE records for the family.
    assert "advisories" not in record
    assert record["automatic_testing"] is False
    assert record["status"] == "documented"
    # Excluded families and label traps must not leak into the inventory:
    # the replacement products (the IA5150A/IA5250A industrial models,
    # W2150A-W4/W2250A-W4 and ioLogik E1200 named in the phase-out
    # banners), the W series, MGate, EDS, the deferred 5600-DT-G2 /
    # Express / DTL series, the 6000/S9000 terminal-server families and
    # the Z-series are all outside this record.
    joined = " ".join(record["products"])
    for excluded in ("ioLogik", "W2150A", "W2250A", "MGate", "EDS-",
                     "5600-DT-G2", "5600-DTL", "Z2150", "Z3150", "MiiNePort",
                     "Express", "6000", "S9000", "IA-5150", "-IEX", "-G2,"):
        assert excluded not in joined
    # Every product string is descriptive inventory, not a match key:
    # none carries a firmware version or CVE id.
    for product_string in record["products"]:
        assert "CVE-" not in product_string
        assert "firmware" not in product_string.lower()


MGATE_G1_SERIES_STRING = (
    "MGate MB3170/MB3270 Series one- and two-port models: MGate MB3170, "
    "MGate MB3170I, MGate MB3270, MGate MB3270I, MGate MB3170-T, "
    "MGate MB3170I-T, MGate MB3270-T, MGate MB3270I-T, MGate MB3170-M-SC, "
    "MGate MB3170-M-ST, MGate MB3170-S-SC, MGate MB3170I-M-SC, "
    "MGate MB3170I-S-SC, MGate MB3170-M-SC-T, MGate MB3170-M-ST-T, "
    "MGate MB3170-S-SC-T, MGate MB3170I-M-SC-T, MGate MB3170I-S-SC-T"
)
MGATE_G2_SERIES_STRING = (
    "MGate MB3170-G2/MB3270-G2/MB3470-G2 Series one-, two- and four-port "
    "models: MGate MB3170-G2, MGate MB3170-G2-T, MGate MB3170-M-SC-G2, "
    "MGate MB3170-M-SC-G2-T, MGate MB3170-M-ST-G2, MGate MB3170-M-ST-G2-T, "
    "MGate MB3170-S-SC-G2, MGate MB3170-S-SC-G2-T, MGate MB3170-SFP-G2, "
    "MGate MB3170-SFP-G2-T, MGate MB3170I-G2, MGate MB3170I-G2-T, "
    "MGate MB3270-G2, MGate MB3270-G2-T, MGate MB3270-TB-G2, "
    "MGate MB3270-TB-G2-T, MGate MB3270I-G2, MGate MB3270I-G2-T, "
    "MGate MB3270I-TB-G2, MGate MB3270I-TB-G2-T, MGate MB3470-G2, "
    "MGate MB3470-G2-T, MGate MB3470-TB-G2, MGate MB3470-TB-G2-T, "
    "MGate MB3470I-G2, MGate MB3470I-G2-T, MGate MB3470I-TB-G2, "
    "MGate MB3470I-TB-G2-T"
)

BATCH7_NEW_SOURCE_IDS = [
    "MOXA-MGATE-MB3170-MB3270-SERIES-PRODUCT-PAGE",
    "MOXA-MGATE-MB3170-G2-MB3270-G2-MB3470-G2-SERIES-PRODUCT-PAGE",
    "MOXA-MGATE-MB3170-MB3270-SERIES-DATASHEET",
    "MOXA-MGATE-MB3170-G2-MB3270-G2-MB3470-G2-SERIES-DATASHEET",
    "MOXA-MGATE-MB3000-SERIES-USERS-MANUAL",
    "MOXA-MGATE-MB3170-G2-MB3270-G2-MB3470-G2-SERIES-USERS-MANUAL",
    "MOXA-PDN-0000455295",
    "MOXA-MPSA-160601",
    "MOXA-MPSA-190902",
    "MOXA-MPSA-200202",
    "MOXA-MPSA-220203",
    "MOXA-MPSA-269540",
    "CISA-ICSA-20-056-01",
    "CISA-ICSA-16-196-02",
]


def test_moxa_mgate_mb3170_family_record_is_present_and_source_attributed():
    catalog = _load(INTEL / "products.yaml")
    registry = {
        item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]
    }
    record = _get_family(catalog, "MOXA-MGATE-MB3170-MB3270")
    assert record is not None
    assert record["vendor"] == "Moxa Inc."
    assert record["status"] == "documented"
    assert record["automatic_testing"] is False
    # Hardware version stays a legitimate identity field for this family
    # (the corpus identity policy requires it for vulnerability match);
    # no advisory currently fences an MGate MB3170/MB3270 row by hardware
    # revision, but the field remains part of the record's identity policy.
    assert {"exact_product_line", "model", "hardware_version",
            "firmware_version"} <= set(record["identity_fields"])
    # Every source id resolves to a registry record and each https URL
    # matches; all fourteen batch-7 sources are newly registered, none
    # re-registers an existing source id.
    assert set(record["source_ids"]) == set(BATCH7_NEW_SOURCE_IDS)
    for source_id in record["source_ids"]:
        assert registry[source_id]["url"] in record["sources"]
    # This batch deliberately curates no CVE records for the family.
    assert "advisories" not in record


def test_moxa_mgate_mb3170_family_covers_exact_series_models():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-MGATE-MB3170-MB3270")
    assert record is not None
    # Exact series inventories from the official Moxa series pages and
    # datasheet ordering tables (18 first-generation + 28 second-generation
    # models = 46 identities, no wildcards, one bundled string per series;
    # the lists are triple-verified against the per-model URLs in Moxa's
    # official sitemap).
    for series_string in (MGATE_G1_SERIES_STRING, MGATE_G2_SERIES_STRING):
        assert series_string in record["products"]
    total = sum(
        len(series_string.split(": ", 1)[1].split(","))
        for series_string in (MGATE_G1_SERIES_STRING, MGATE_G2_SERIES_STRING)
    )
    assert total == 46
    joined = " ".join(record["products"])
    # The first-generation, isolated and G2 naming forms stay distinct:
    # MGate MB3170 vs MGate MB3170I vs MGate MB3170-G2, and the G2
    # terminal-block and SFP variants are their own identities.
    assert "MGate MB3170," in joined
    assert "MGate MB3170I," in joined
    assert "MGate MB3170-G2," in joined
    assert "MGate MB3270I-TB-G2," in joined
    assert "MGate MB3470-G2," in joined


def test_moxa_mgate_mb3170_new_sources_are_attributed_and_resolvable():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-MGATE-MB3170-MB3270")
    registry = {
        item["id"]: item for item in _load(INTEL / "sources.yaml")["sources"]
    }
    for source_id in BATCH7_NEW_SOURCE_IDS:
        assert source_id in record["source_ids"]
        assert source_id in registry
        source = registry[source_id]
        assert source["url"].startswith("https://")
        assert source["url"] in record["sources"]
        assert source["organization"]
        assert source["type"]
        notes = source.get("notes", "")
        assert "Checked 2026-11-14" in notes
    # Non-authorizing provenance language on the product, datasheet and
    # manual sources; the PDN carries the lifecycle phrasing used by the
    # registered batch-4 PDN; the advisory and CISA sources carry their
    # own fences and the no-CVE-curation disclaimer.
    for source_id in BATCH7_NEW_SOURCE_IDS:
        if source_id.startswith("MOXA-MGATE-"):
            assert "not evidence of a deployed device" in registry[source_id]["notes"]
    assert "not evidence about any deployed unit's support or patch state" in (
        registry["MOXA-PDN-0000455295"]["notes"]
    )
    for source_id in ("MOXA-MPSA-160601", "MOXA-MPSA-190902",
                      "MOXA-MPSA-200202", "MOXA-MPSA-220203",
                      "MOXA-MPSA-269540",
                      "CISA-ICSA-20-056-01", "CISA-ICSA-16-196-02"):
        assert "no CVE record is curated" in registry[source_id]["notes"]


def test_moxa_mgate_mb3170_record_remains_non_authorizing():
    catalog = _load(INTEL / "products.yaml")
    record = _get_family(catalog, "MOXA-MGATE-MB3170-MB3270")
    assert record is not None
    # Catalog identity only: no curated CVE records for the family.
    assert "advisories" not in record
    assert record["automatic_testing"] is False
    assert record["status"] == "documented"
    # Excluded families and label traps must not leak into the inventory:
    # the basic MB3180/MB3280/MB3480 gateways, the multiport MB3660
    # series, the wireless W5108/W5208 series, the 5100-series gateways,
    # the fieldbus 4101-MB-PBS series and the ioLogik E2200 family are
    # all outside this record.
    joined = " ".join(record["products"])
    for excluded in ("MB3180", "MB3280", "MB3480", "MB3660", "W5108",
                     "W5208", "ioLogik", "E2200", "5101-PBM-MN",
                     "5102-PBM-PN", "5103", "5105", "5109", "5111",
                     "5114", "5118", "5119", "5121", "5122", "5123",
                     "5134", "5135", "5192", "5216", "5217", "4101-MB-PBS"):
        assert excluded not in joined
    # Every product string is descriptive inventory, not a match key:
    # none carries a firmware version or CVE id.
    for product_string in record["products"]:
        assert "CVE-" not in product_string
        assert "firmware" not in product_string.lower()
