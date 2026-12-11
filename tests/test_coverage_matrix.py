"""Coverage-matrix reconciliation tests.

``docs/coverage-matrix.md`` states concrete counts for the knowledge
inventory. These tests recompute every stated number from the checked-in
files and fail when the document drifts from the repository, so the matrix
stays a measured statement instead of prose.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC = (REPO_ROOT / "docs" / "coverage-matrix.md").read_text(encoding="utf-8")


def _doc_number(pattern: str) -> int:
    match = re.search(pattern, DOC)
    assert match, f"coverage-matrix.md no longer states the expected figure: {pattern!r}"
    return int(match.group(1))


def _count(glob: str) -> int:
    return len(sorted(REPO_ROOT.glob(glob)))


def _index_entries(relpath: str) -> int:
    data = yaml.safe_load((REPO_ROOT / relpath).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        for key in ("protocols", "products", "families", "entries"):
            if isinstance(data.get(key), list):
                return len(data[key])
        raise AssertionError(f"{relpath}: no recognizable list of entries")
    return len(data)


def test_document_technique_count_matches_files():
    assert _doc_number(r"(\d+) declarative technique YAML records") == _count(
        "knowledge/attack-techniques/*.yaml"
    )


def test_document_protocol_index_count_matches_files():
    assert _doc_number(
        r"(\d+) entries in `knowledge/intelligence/protocols.yaml`"
    ) == _index_entries("knowledge/intelligence/protocols.yaml")


def test_document_protocol_profile_count_matches_files():
    assert _doc_number(r"(\d+) dedicated YAML files in `knowledge/protocols/`") == _count(
        "knowledge/protocols/*.yaml"
    )


def test_document_product_family_count_matches_files():
    assert _doc_number(r"(\d+) product-family records") == _index_entries(
        "knowledge/intelligence/products.yaml"
    )


def test_document_taxonomy_counts_match_catalog_and_runtime():
    from engine.kb import KnowledgeBase

    taxonomy = yaml.safe_load(
        (REPO_ROOT / "knowledge/intelligence/technology-domains.yaml").read_text(
            encoding="utf-8"
        )
    )
    domains = taxonomy["domains"]
    family_links = sum(len(item["product_family_ids"]) for item in domains)
    assert _doc_number(r"\*\*(\d+) hierarchical domain records\*\*") == len(domains)
    assert _doc_number(r"\*\*(\d+) product-family links\*\*") == family_links
    kb = KnowledgeBase.load(REPO_ROOT / "knowledge")
    assert len(kb.technology_domains) == len(domains)
    assert len(kb.product_family_ids) == 76


def test_document_twin_manifest_count_matches_files():
    assert _doc_number(r"\| Example digital twins \| (\d+) manifests") == _count(
        "twin/labs/*.yaml"
    )


def test_document_cve_record_count_matches_files():
    assert _doc_number(r"(\d+) curated CVE records") == _count(
        "knowledge/intelligence/vulnerabilities/CVE-*.yaml"
    )


def test_document_vuln_record_count_matches_files():
    assert _doc_number(r"(\d+) vulnerability knowledge records") == _count(
        "knowledge/vulns/*.yaml"
    )


def test_document_lists_every_twin_manifest():
    for manifest in sorted(REPO_ROOT.glob("twin/labs/*.yaml")):
        assert f"`{manifest.relative_to(REPO_ROOT).as_posix()}`" in DOC, (
            f"{manifest.name} exists in the repo but is not listed in coverage-matrix.md"
        )


def test_document_contains_the_cataloged_loaded_consumed_reconciliation():
    # The coverage reconciliation must explain the three record states.
    assert "Cataloged, loaded, and behaviorally consumed" in DOC
    for tier in ("Cataloged and catalog-review validated only",
                 "Loaded into the runtime KnowledgeBase",
                 "Behaviorally consumed"):
        assert tier in DOC, f"missing reconciliation tier: {tier}"



def test_document_vendor_publisher_count_matches_product_registry():
    data = yaml.safe_load(
        (REPO_ROOT / "knowledge/intelligence/products.yaml").read_text(encoding="utf-8")
    )
    # UNKNOWN is an explicit absence-of-identity marker, not a vendor.
    vendors = {
        family["vendor"] for family in data["families"]
        if family["vendor"] != "UNKNOWN"
    }
    assert _doc_number(r"\| Vendors / publishers \| (\d+) represented") == len(vendors)


def test_document_detection_benchmark_case_count_matches_expectations():
    expectations = __import__("json").loads(
        (REPO_ROOT / "benchmarks/fixtures/expectations.json").read_text(encoding="utf-8")
    )
    assert _doc_number(r"\| Detection benchmark \| (\d+) synthetic cases") == len(
        expectations["cases"]
    )


def test_readme_twin_manifest_count_matches_files():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"\| Digital-twin examples \| \*\*(\d+) simulation manifests\*\*", readme)
    assert match, "README.md must state the simulation manifest count"
    assert int(match.group(1)) == _count("twin/labs/*.yaml")


def _os_lifecycle_record_count() -> int:
    """Count product-specific lifecycle records (excluding coverage manifests)."""
    total = 0
    for path in sorted((REPO_ROOT / "knowledge/os_lifecycle").glob("*.v1.yaml")):
        if "coverage" in path.name:
            continue
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            records = data.get("records") or data.get("os_records") or []
            total += len(records)
    return total


def test_readme_os_lifecycle_record_count_matches_files():
    """#161: README must state the actual bounded OS lifecycle record count."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(
        r"\| Host / engineering platform intelligence \| (\d+) bounded", readme
    )
    assert match, "README.md must state the bounded OS lifecycle record count"
    assert int(match.group(1)) == _os_lifecycle_record_count(), (
        f"README.md states {match.group(1)} bounded OS lifecycle records but "
        f"knowledge/os_lifecycle/ contains {_os_lifecycle_record_count()}."
    )


def test_getting_started_lists_every_twin_manifest():
    """#161: docs/getting-started.md must list every twin manifest."""
    getting_started = (REPO_ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    for manifest in sorted(REPO_ROOT.glob("twin/labs/*.yaml")):
        rel = manifest.relative_to(REPO_ROOT).as_posix()
        assert f"`{rel}`" in getting_started, (
            f"{manifest.name} exists in the repo but is not listed in "
            f"docs/getting-started.md"
        )


# ---------------------------------------------------------------------------
# Comprehensive prose-count reconciliation (audit Observation #4).
#
# The dedicated tests above each anchor a single regex on the Section 1
# summary table. Stale SECONDARY prose mentions -- the Section 2.1
# loader-boundary table, the Section 3 per-vendor table, the "Known coverage
# gaps" recap, and README body paragraphs -- survived CI because no test read
# them (e.g. "44 families" at L48, "Moxa Inc. (3)" at L99, "6 simulation
# twins" at L187, "six examples" at README L78). The parametrized test below
# walks the documented count mentions in docs/coverage-matrix.md and the
# compact README coverage snapshot, reconciling each against repository data.
# ---------------------------------------------------------------------------

_WORD_TO_NUM = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20,
}


def _products() -> dict:
    return yaml.safe_load(
        (REPO_ROOT / "knowledge/intelligence/products.yaml").read_text(encoding="utf-8")
    )


def _families_for_vendor(vendor: str) -> int:
    return sum(1 for family in _products()["families"] if family.get("vendor") == vendor)


def _actual_count(metric: str) -> int:
    """Recompute the repository count that a prose mention must match."""
    if metric == "attack_techniques":
        return _count("knowledge/attack-techniques/*.yaml")
    if metric == "protocol_profiles":
        return _count("knowledge/protocols/*.yaml")
    if metric == "protocol_index":
        return _index_entries("knowledge/intelligence/protocols.yaml")
    if metric == "product_families":
        return _index_entries("knowledge/intelligence/products.yaml")
    if metric == "vendors":
        data = _products()
        return len({f["vendor"] for f in data["families"] if f["vendor"] != "UNKNOWN"})
    if metric == "unknown_families":
        return sum(1 for f in _products()["families"] if f.get("vendor") == "UNKNOWN")
    if metric == "twins":
        return _count("twin/labs/*.yaml")
    if metric == "cves":
        return _count("knowledge/intelligence/vulnerabilities/CVE-*.yaml")
    if metric == "vulns":
        return _count("knowledge/vulns/*.yaml")
    if metric == "malware":
        return _count("knowledge/malware-pathology/*.yaml")
    if metric == "playbooks":
        return _count("knowledge/playbooks/*.yaml")
    if metric == "benchmark_cases":
        import json
        expectations = json.loads(
            (REPO_ROOT / "benchmarks/fixtures/expectations.json").read_text(encoding="utf-8")
        )
        return len(expectations["cases"])
    if metric == "os_lifecycle":
        return _os_lifecycle_record_count()
    if metric == "siemens_families":
        return _families_for_vendor("Siemens")
    if metric == "rockwell_families":
        return _families_for_vendor("Rockwell Automation")
    if metric == "schneider_families":
        return _families_for_vendor("Schneider Electric")
    if metric == "mitsubishi_families":
        return _families_for_vendor("Mitsubishi Electric")
    if metric == "abb_families":
        return _families_for_vendor("ABB")
    if metric == "emerson_families":
        return _families_for_vendor("Emerson")
    if metric == "openplc_families":
        return _families_for_vendor("OpenPLC")
    if metric == "wago_families":
        return _families_for_vendor("WAGO")
    if metric == "moxa_families":
        return _families_for_vendor("Moxa Inc.")
    raise KeyError(f"unknown metric: {metric!r}")


def _read_doc(relpath: str) -> str:
    return (REPO_ROOT / relpath).read_text(encoding="utf-8")


def _prose_count(text: str, pattern: str) -> int:
    """Extract a count from prose, accepting digits or English number words."""
    match = re.search(pattern, text, re.IGNORECASE)
    assert match, f"prose count pattern not found in document: {pattern!r}"
    token = match.group(1)
    if token.isdigit():
        return int(token)
    word = token.lower()
    assert word in _WORD_TO_NUM, f"unrecognized number word in prose: {token!r}"
    return _WORD_TO_NUM[word]


# Each tuple reconciles ONE prose count mention (anchored to its exact doc
# location) against the recomputed repository count for the named metric.
# Add a tuple here whenever a new count mention lands in either doc.
_PROSE_COUNT_CASES = [
    # --- docs/coverage-matrix.md: Section 1 summary table ---
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) declarative technique YAML records", "attack_techniques",
                 id="cm-L11-techniques"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) entries in `knowledge/intelligence/protocols\.yaml`", "protocol_index",
                 id="cm-L12-protocol-index"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) dedicated YAML files in `knowledge/protocols/`", "protocol_profiles",
                 id="cm-L13-protocol-profiles"),
    pytest.param("docs/coverage-matrix.md",
                 r"\*\*(\d+) product-family records\*\*", "product_families",
                 id="cm-L14-product-families"),
    pytest.param("docs/coverage-matrix.md",
                 r"\*\*(\d+) represented vendor/publisher values\*\*", "vendors",
                 id="cm-L14-vendors"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) represented distinct `vendor` values", "vendors",
                 id="cm-L15-vendors"),
    pytest.param("docs/coverage-matrix.md",
                 r"across the (\d+) product-family records", "product_families",
                 id="cm-L15-product-families"),
    pytest.param("docs/coverage-matrix.md",
                 r"\| Example digital twins \| (\d+) manifests", "twins",
                 id="cm-L16-twins"),
    pytest.param("docs/coverage-matrix.md",
                 r"\| Detection benchmark \| (\d+) synthetic cases", "benchmark_cases",
                 id="cm-L18-benchmark"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) curated CVE records", "cves",
                 id="cm-L19-cves"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) vulnerability knowledge records", "vulns",
                 id="cm-L19-vulns"),
    pytest.param("docs/coverage-matrix.md",
                 r"\*\*(\d+) profiles\*\* \(.*?malware-pathology", "malware",
                 id="cm-L20-malware"),
    # --- docs/coverage-matrix.md: Section 2 prose + 2.1 loader-boundary table ---
    pytest.param("docs/coverage-matrix.md",
                 r"separately contains (\d+)/\d+", "protocol_profiles",
                 id="cm-L38-protocol-profiles-prose"),
    pytest.param("docs/coverage-matrix.md",
                 r"bringing the loaded set to (\w+)\.", "playbooks",
                 id="cm-L59-playbooks-word"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/intelligence/products\.yaml` \((\d+) families", "product_families",
                 id="cm-L48-families"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+) known vendor values\)", "vendors",
                 id="cm-L48-vendors"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/attack-techniques/\*\.yaml` \((\d+) records\)", "attack_techniques",
                 id="cm-L49-techniques"),
    pytest.param("docs/coverage-matrix.md",
                 r"all (\d+) techniques have independent", "attack_techniques",
                 id="cm-L49-techniques-prose"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/playbooks/\*\.yaml` \((\d+) records", "playbooks",
                 id="cm-L50-playbooks"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/vulns/\*\.yaml` \((\d+) posture records\)", "vulns",
                 id="cm-L51-vulns"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/malware-pathology/\*\.yaml` \((\d+) profiles\)", "malware",
                 id="cm-L52-malware"),
    pytest.param("docs/coverage-matrix.md",
                 r"`knowledge/intelligence/vulnerabilities/CVE-\*\.yaml` \((\d+) advisories\)", "cves",
                 id="cm-L53-cves"),
    # --- docs/coverage-matrix.md: Section 3 vendor table (per-vendor rows) ---
    pytest.param("docs/coverage-matrix.md",
                 r"contains (\d+)/\d+ product-family records", "product_families",
                 id="cm-L75-families"),
    pytest.param("docs/coverage-matrix.md",
                 r"across (\d+)/\d+ known vendor values", "vendors",
                 id="cm-L75-vendors"),
    pytest.param("docs/coverage-matrix.md",
                 r"plus (\d+) family with `vendor: UNKNOWN`", "unknown_families",
                 id="cm-L75-unknown-family"),
    pytest.param("docs/coverage-matrix.md", r"Siemens \((\d+)\)", "siemens_families", id="cm-L79-siemens"),
    pytest.param("docs/coverage-matrix.md", r"Rockwell Automation \((\d+)\)", "rockwell_families", id="cm-L80-rockwell"),
    pytest.param("docs/coverage-matrix.md", r"Schneider Electric \((\d+)\)", "schneider_families", id="cm-L81-schneider"),
    pytest.param("docs/coverage-matrix.md", r"Mitsubishi Electric \((\d+)\)", "mitsubishi_families", id="cm-L82-mitsubishi"),
    pytest.param("docs/coverage-matrix.md", r"ABB \((\d+)\)", "abb_families", id="cm-L83-abb"),
    pytest.param("docs/coverage-matrix.md", r"Emerson \((\d+)\)", "emerson_families", id="cm-L84-emerson"),
    pytest.param("docs/coverage-matrix.md", r"OpenPLC \((\d+)\)", "openplc_families", id="cm-L85-openplc"),
    pytest.param("docs/coverage-matrix.md", r"WAGO \((\d+)\)", "wago_families", id="cm-L86-wago"),
    pytest.param("docs/coverage-matrix.md", r"Moxa Inc\. \((\d+)\)", "moxa_families", id="cm-L99-moxa"),
    # --- docs/coverage-matrix.md: Sections 5, 6, 9 (recap prose) ---
    pytest.param("docs/coverage-matrix.md",
                 r"All (\d+)/\d+ manifests declare", "twins",
                 id="cm-L128-twins"),
    pytest.param("docs/coverage-matrix.md",
                 r"the (\d+)/\d+ synthetic expectation cases", "benchmark_cases",
                 id="cm-L137-benchmark"),
    pytest.param("docs/coverage-matrix.md",
                 r"(\d+)/\d+ curated CVE advisories", "cves",
                 id="cm-L139-cves"),
    pytest.param("docs/coverage-matrix.md",
                 r"posture-vulnerability catalog of (\d+)/\d+ records", "vulns",
                 id="cm-L139-vulns"),
    pytest.param("docs/coverage-matrix.md",
                 r"The (\d+) simulation twins are synthetic", "twins",
                 id="cm-L187-twins"),
    pytest.param("docs/coverage-matrix.md",
                 r"The (\d+)-case detection benchmark", "benchmark_cases",
                 id="cm-L189-benchmark"),
    # --- README.md ---
    pytest.param("README.md", r"\*\*(\d+) declarative technique records\*\*", "attack_techniques",
                 id="readme-snapshot-techniques"),
    pytest.param("README.md", r"\*\*(\d+) source-attributed protocol entries\*\*", "protocol_index",
                 id="readme-snapshot-protocol-index"),
    pytest.param("README.md", r"\*\*(\d+) dedicated protocol YAML profiles\*\*", "protocol_profiles",
                 id="readme-snapshot-protocol-profiles"),
    pytest.param("README.md", r"\*\*(\d+) curated product-family records\*\*", "product_families",
                 id="readme-snapshot-families"),
    pytest.param("README.md", r"\*\*(\d+) known vendors/platform publishers\*\*", "vendors",
                 id="readme-snapshot-vendors"),
    pytest.param("README.md", r"\*\*(\d+) simulation manifests\*\*", "twins",
                 id="readme-snapshot-twins"),
    pytest.param("README.md", r"\*\*(\d+) deterministic synthetic cases\*\*", "benchmark_cases",
                 id="readme-snapshot-benchmark"),
    pytest.param("README.md", r"(\d+) bounded host/embedded-OS lifecycle records", "os_lifecycle",
                 id="readme-snapshot-os-lifecycle"),
]


@pytest.mark.parametrize("doc_relpath, pattern, metric", _PROSE_COUNT_CASES)
def test_prose_count_matches_repository(doc_relpath, pattern, metric):
    """Every numeric count mention in the docs must equal the recomputed count."""
    text = _read_doc(doc_relpath)
    stated = _prose_count(text, pattern)
    actual = _actual_count(metric)
    assert stated == actual, (
        f"{doc_relpath}: prose states {stated} for metric {metric!r} (pattern {pattern!r}) "
        f"but the repository contains {actual}. The doc text is stale."
    )


def test_coverage_matrix_vendor_table_reconciles_with_registry():
    """The Section 3 vendor table must state the real per-vendor counts and sum.

    Parses every ``| <Vendor> (<count>) |`` row, checks each count against
    ``products.yaml``, checks that every registry vendor (including UNKNOWN)
    is listed, and checks that the row counts sum to the total family count.
    This is the direct guard against the L99 ``Moxa Inc. (3)``->``(4)`` class
    of stale per-vendor drift for any vendor, not only the hard-coded ones.
    """
    from collections import Counter

    families = _products()["families"]
    actual = Counter(family.get("vendor") for family in families)

    lines = DOC.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.startswith("| Vendor / publisher | Family IDs in the registry |"):
            start = index + 2  # skip the header row and the ``|---|---|`` separator
            break
    assert start is not None, "vendor table header not found in coverage-matrix.md"

    documented: dict[str, int] = {}
    for line in lines[start:]:
        if not line.startswith("|"):
            break  # first non-table line ends the table
        row = re.match(r"\| ([^|]+?) \((\d+)[^)]*\) \|", line)
        if not row:
            continue
        documented[row.group(1).strip()] = int(row.group(2))

    assert documented, "no vendor rows parsed from the Section 3 table"

    # Every documented count must match the registry value.
    for vendor, count in documented.items():
        assert count == actual.get(vendor, 0), (
            f"vendor {vendor!r}: coverage-matrix.md states {count} families but "
            f"products.yaml has {actual.get(vendor, 0)}"
        )
    # Every registry vendor (including UNKNOWN) must appear in the table.
    for vendor, count in actual.items():
        assert vendor in documented, (
            f"vendor {vendor!r} has {count} families in products.yaml but is not "
            f"listed in the coverage-matrix vendor table"
        )
    # Known-vendor rows must sum to the known-vendor family total.
    known_sum = sum(c for v, c in documented.items() if v != "UNKNOWN")
    known_actual = sum(1 for f in families if f.get("vendor") != "UNKNOWN")
    assert known_sum == known_actual, (
        f"vendor table known-vendor rows sum to {known_sum} but products.yaml "
        f"has {known_actual} known-vendor families"
    )
    # Including UNKNOWN, the table must account for every family record.
    total_sum = sum(documented.values())
    assert total_sum == len(families), (
        f"vendor table rows sum to {total_sum} but products.yaml has "
        f"{len(families)} family records"
    )
