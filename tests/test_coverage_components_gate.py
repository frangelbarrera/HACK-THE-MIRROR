from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scripts.coverage_components_gate import (
    ALL_PACKAGES,
    PRODUCT_FLOORS,
    _load_policy,
    _package_for_filename,
    evaluate_coverage,
)


def _metrics(percentages: dict[str, float]) -> dict[str, tuple[int, int]]:
    result = {}
    for package in ALL_PACKAGES:
        percent = percentages.get(package, 100.0)
        result[package] = (int(percent), 100)
    return result


def test_product_package_floors_accept_current_expected_profile():
    metrics = {
        "engine": (895, 1000),
        "intel": (916, 1000),
        "twin": (920, 1000),
        "knowledge": (841, 1000),
        "integrations": (866, 1000),
        "scripts": (263, 1000),
        "ui": (145, 1000),
    }
    assert evaluate_coverage(metrics) == []


@pytest.mark.parametrize(
    ("package", "rate"),
    [("engine", 84.99), ("intel", 84.99), ("twin", 89.99),
     ("knowledge", 79.99), ("integrations", 77.99)],
)
def test_each_product_floor_fails_closed(package: str, rate: float):
    percentages = {name: 100.0 for name in ALL_PACKAGES}
    percentages[package] = rate
    metrics = {name: (int(percentages[name] * 100), 10000) for name in ALL_PACKAGES}
    # Use an exact integer fixture just below the declared floor.
    assert evaluate_coverage(metrics)


def test_product_aggregate_floor_is_enforced():
    metrics = {name: (80, 100) for name in ALL_PACKAGES}
    assert any("product aggregate" in error for error in evaluate_coverage(metrics))


def test_informational_scripts_and_ui_do_not_mask_product_regression():
    metrics = {
        "engine": (900, 1000),
        "intel": (900, 1000),
        "twin": (950, 1000),
        "knowledge": (850, 1000),
        "integrations": (850, 1000),
        "scripts": (0, 10000),
        "ui": (0, 1000),
    }
    assert evaluate_coverage(metrics) == []


def test_missing_product_measurement_fails_closed():
    metrics = _metrics({})
    metrics["intel"] = (0, 0)
    assert any("intel: no executable" in error for error in evaluate_coverage(metrics))


def test_paths_are_attributed_to_the_declared_package_only(tmp_path: Path):
    assert _package_for_filename("engine/execution/audit.py") == "engine"
    absolute = str(Path(__file__).resolve().parents[1] / "intel/nvd_index/remote.py")
    assert _package_for_filename(absolute) == "intel"
    outside_path = str(tmp_path / "research/scripts/not_repo.py")
    assert _package_for_filename(outside_path) is None
    assert _package_for_filename("scripts/validate_cloud_edge_ot.py") == "scripts"
    assert _package_for_filename("research/scripts/not_a_package.py") is None
    assert _package_for_filename("../engine/escape.py") is None


def test_product_floor_policy_is_explicit_and_fixed():
    assert PRODUCT_FLOORS == {
        "engine": 85.0,
        "intel": 85.0,
        "twin": 90.0,
        "knowledge": 80.0,
        "integrations": 78.0,
    }


def test_cobertura_xml_reader_aggregates_paths_from_declared_source_root(tmp_path, monkeypatch):
    from scripts.coverage_components_gate import _read_coverage

    repository = tmp_path / "repo"
    source_root = repository / "engine"
    source_root.mkdir(parents=True)
    (source_root / "module.py").write_text("value = 1\n", encoding="utf-8")
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)

    root = ET.Element("coverage")
    sources = ET.SubElement(root, "sources")
    ET.SubElement(sources, "source").text = str(source_root)
    packages = ET.SubElement(root, "packages")
    package = ET.SubElement(packages, "package", name="engine")
    classes = ET.SubElement(package, "classes")
    klass = ET.SubElement(classes, "class", name="module", filename="module.py")
    line_container = ET.SubElement(klass, "lines")
    ET.SubElement(line_container, "line", number="1", hits="1")
    ET.SubElement(line_container, "line", number="2", hits="0")

    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)

    assert _read_coverage(xml_path)["engine"] == (1, 2)



def test_cobertura_xml_reader_aggregates_by_repository_path(tmp_path):
    from scripts.coverage_components_gate import _read_coverage

    root = ET.Element("coverage")
    packages = ET.SubElement(root, "packages")
    for package in ALL_PACKAGES:
        package_el = ET.SubElement(packages, "package", name=package)
        classes = ET.SubElement(package_el, "classes")
        filename = f"{package}/module.py"
        klass = ET.SubElement(classes, "class", name="module", filename=filename)
        lines = ET.SubElement(klass, "lines")
        for line_number in range(1, 101):
            ET.SubElement(
                lines, "line",
                number=str(line_number),
                hits="1" if line_number <= 90 else "0",
            )
    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)
    metrics = _read_coverage(xml_path)
    assert metrics["engine"] == (90, 100)
    assert metrics["scripts"] == (90, 100)


def test_cobertura_xml_reader_rejects_duplicate_line_declarations(tmp_path, capsys):
    from scripts.coverage_components_gate import _read_coverage

    root = ET.Element("coverage")
    packages = ET.SubElement(root, "packages")
    package_el = ET.SubElement(packages, "package", name="engine")
    classes = ET.SubElement(package_el, "classes")
    for _ in range(2):
        klass = ET.SubElement(classes, "class", name="module", filename="engine/module.py")
        lines = ET.SubElement(klass, "lines")
        ET.SubElement(lines, "line", number="1", hits="1")
    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)
    with pytest.raises(SystemExit) as exc:
        _read_coverage(xml_path)
    assert exc.value.code == 1
    assert "repeats source line" in capsys.readouterr().err


def test_coverage_policy_file_is_the_gate_source_of_truth():
    floors, aggregate = _load_policy()
    assert floors == PRODUCT_FLOORS
    assert aggregate == 85.0


def test_coverage_policy_rejects_changed_package_set(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", tmp_path)
    policy = tmp_path / "policy.json"
    policy.write_text(
        '{"schema_version": 1, "line_coverage_floors_percent": {"engine": 1}, '
        '"product_aggregate_floor_percent": 1, '
        '"informational_only_packages": ["scripts", "ui"]}',
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc:
        _load_policy(policy)
    assert exc.value.code == 1
    assert "exactly the five product package floors" in capsys.readouterr().err


def test_cobertura_reader_ignores_non_executable_class_but_requires_package_data(tmp_path):
    from scripts.coverage_components_gate import _read_coverage, evaluate_coverage

    root = ET.Element("coverage")
    packages = ET.SubElement(root, "packages")
    for package in ALL_PACKAGES:
        package_el = ET.SubElement(packages, "package", name=package)
        classes = ET.SubElement(package_el, "classes")
        klass = ET.SubElement(classes, "class", name="empty", filename=f"{package}/empty.py")
        ET.SubElement(klass, "lines")
        if package == "engine":
            source = ET.SubElement(classes, "class", name="live", filename="engine/live.py")
            lines = ET.SubElement(source, "lines")
            for number in range(1, 101):
                ET.SubElement(lines, "line", number=str(number), hits="1")
    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)
    metrics = _read_coverage(xml_path)
    assert metrics["engine"] == (100, 100)
    assert any("intel: no executable" in error for error in evaluate_coverage(metrics))


def test_cobertura_reader_rejects_unparseable_line_counts(tmp_path, capsys):
    from scripts.coverage_components_gate import _read_coverage

    root = ET.Element("coverage")
    packages = ET.SubElement(root, "packages")
    package_el = ET.SubElement(packages, "package", name="engine")
    classes = ET.SubElement(package_el, "classes")
    klass = ET.SubElement(classes, "class", name="invalid", filename="engine/a.py")
    lines = ET.SubElement(klass, "lines")
    ET.SubElement(lines, "line", number="0", hits="1")
    for package in ALL_PACKAGES[1:]:
        package_el = ET.SubElement(packages, "package", name=package)
        classes = ET.SubElement(package_el, "classes")
        klass = ET.SubElement(classes, "class", name="a", filename=f"{package}/a.py")
        lines = ET.SubElement(klass, "lines")
        ET.SubElement(lines, "line", number="1", hits="1")
    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)
    with pytest.raises(SystemExit) as exc:
        _read_coverage(xml_path)
    assert exc.value.code == 1
    assert "invalid line number" in capsys.readouterr().err


def test_absolute_paths_with_parent_traversal_are_not_attributed_to_packages():
    assert _package_for_filename("/runner/work/repo/../repo/engine/a.py") is None



def test_coverage_policy_rejects_symlink_file(tmp_path, monkeypatch, capsys):
    repository = tmp_path / "repo"
    quality = repository / "quality"
    quality.mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text(
        '{"schema_version": 1, "line_coverage_floors_percent": {}}',
        encoding="utf-8",
    )
    link = quality / "coverage-components-policy.json"
    link.symlink_to(outside)
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)
    with pytest.raises(SystemExit) as exc:
        _load_policy(link)
    assert exc.value.code == 1
    assert "cannot read coverage policy" in capsys.readouterr().err


def test_coverage_policy_rejects_symlink_parent(tmp_path, monkeypatch, capsys):
    repository = tmp_path / "repo"
    repository.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "coverage-components-policy.json").write_text(
        '{"schema_version": 1}', encoding="utf-8"
    )
    (repository / "quality").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)
    with pytest.raises(SystemExit) as exc:
        _load_policy(repository / "quality/coverage-components-policy.json")
    assert exc.value.code == 1
    assert "cannot read coverage policy" in capsys.readouterr().err


def test_coverage_policy_rejects_duplicate_json_keys(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", tmp_path)
    policy = tmp_path / "policy.json"
    policy.write_text(
        '{"schema_version": 1, "schema_version": 1}',
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc:
        _load_policy(policy)
    assert exc.value.code == 1
    assert "duplicate coverage policy key" in capsys.readouterr().err


def test_coverage_policy_rejects_oversized_file(tmp_path, monkeypatch, capsys):
    repository = tmp_path / "repo"
    quality = repository / "quality"
    quality.mkdir(parents=True)
    policy = quality / "coverage-components-policy.json"
    policy.write_bytes(b" " * (64 * 1024 + 1))
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)
    with pytest.raises(SystemExit) as exc:
        _load_policy(policy)
    assert exc.value.code == 1
    assert "exceeds" in capsys.readouterr().err


def _write_cobertura_xml(
    tmp_path: Path,
    *,
    source_roots: list[Path],
    packages: list[tuple[str, str, list[tuple[int, str]]]],
) -> Path:
    root = ET.Element("coverage")
    sources = ET.SubElement(root, "sources")
    for source_root in source_roots:
        ET.SubElement(sources, "source").text = str(source_root)
    packages_el = ET.SubElement(root, "packages")
    for package_name, filename, raw_lines in packages:
        package_el = ET.SubElement(packages_el, "package", name=package_name)
        classes = ET.SubElement(package_el, "classes")
        klass = ET.SubElement(classes, "class", name=Path(filename).stem, filename=filename)
        lines = ET.SubElement(klass, "lines")
        for number, hits in raw_lines:
            ET.SubElement(lines, "line", number=str(number), hits=hits)
    xml_path = tmp_path / "coverage.xml"
    ET.ElementTree(root).write(xml_path, encoding="utf-8", xml_declaration=True)
    return xml_path


def test_cobertura_reader_skips_root_level_init_collapsed_across_roots(tmp_path, monkeypatch):
    """CI regression 2026-11-28: coverage.py emits one source root per
    measured top-level package and collapses every root-level ``__init__.py``
    into a single package "." class with the bare basename, which exists under
    every declared root. The collapsed class carries no executable lines and
    must be skipped instead of failing the gate as ambiguous."""
    from scripts.coverage_components_gate import _read_coverage

    repository = tmp_path / "repo"
    roots = []
    for package in ("engine", "twin", "ui"):
        package_root = repository / package
        package_root.mkdir(parents=True)
        (package_root / "__init__.py").write_text("value = 1\n", encoding="utf-8")
        roots.append(package_root)
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)

    xml_path = _write_cobertura_xml(tmp_path, source_roots=roots, packages=[
        (".", "__init__.py", []),
    ])

    metrics = _read_coverage(xml_path)
    assert metrics["engine"] == (0, 0)
    assert metrics["twin"] == (0, 0)
    assert metrics["ui"] == (0, 0)


def test_cobertura_reader_resolves_same_basename_by_line_bound(tmp_path, monkeypatch):
    """coverage.py keeps only one class element when two measured packages own
    the same basename at their root: ``engine/strict_yaml.py`` is an 11-line
    re-export shim while ``twin/strict_yaml.py`` is the 44-line
    implementation. The surviving class must be attributed to the only
    candidate physically long enough to contain its last executable line."""
    from scripts.coverage_components_gate import _read_coverage

    repository = tmp_path / "repo"
    engine = repository / "engine"
    twin = repository / "twin"
    engine.mkdir(parents=True)
    twin.mkdir(parents=True)
    (engine / "strict_yaml.py").write_text(
        "\n".join(f"# shim line {number}" for number in range(1, 12)) + "\n",
        encoding="utf-8",
    )
    (twin / "strict_yaml.py").write_text(
        "\n".join(f"# implementation line {number}" for number in range(1, 45)) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)

    xml_path = _write_cobertura_xml(
        tmp_path,
        source_roots=[engine, twin],
        packages=[(".", "strict_yaml.py", [(number, "1") for number in range(2, 45)])],
    )

    metrics = _read_coverage(xml_path)
    assert metrics["twin"] == (43, 43)
    assert metrics["engine"] == (0, 0)


def test_cobertura_reader_fails_closed_when_line_bound_cannot_disambiguate(
    tmp_path, monkeypatch, capsys
):
    """Two same-basename files that are both long enough to contain the
    class's last executable line leave the attribution genuinely ambiguous;
    the gate must keep failing closed instead of guessing."""
    from scripts.coverage_components_gate import _read_coverage

    repository = tmp_path / "repo"
    engine = repository / "engine"
    twin = repository / "twin"
    engine.mkdir(parents=True)
    twin.mkdir(parents=True)
    for package_root in (engine, twin):
        (package_root / "module.py").write_text(
            "\n".join(f"# line {number}" for number in range(1, 51)) + "\n",
            encoding="utf-8",
        )
    monkeypatch.setattr("scripts.coverage_components_gate.ROOT", repository)

    xml_path = _write_cobertura_xml(
        tmp_path,
        source_roots=[engine, twin],
        packages=[(".", "module.py", [(number, "1") for number in range(2, 45)])],
    )

    with pytest.raises(SystemExit) as exc:
        _read_coverage(xml_path)
    assert exc.value.code == 1
    assert "ambiguous across declared source roots" in capsys.readouterr().err
