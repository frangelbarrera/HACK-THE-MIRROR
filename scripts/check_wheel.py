#!/usr/bin/env python3
"""Check that a built wheel ships every file the declared packages own.

The required file set is derived from ``pyproject.toml`` instead of a
hand-maintained sample list, so a new package, module, or data file cannot
silently fall outside the sdist/wheel boundary again:

- every ``*.py`` module under each ``[tool.setuptools] packages`` entry;
- every repository file matched by that package's ``package-data`` globs;
- every ``[project] dependencies`` requirement appears as a ``Requires-Dist``
  entry in the wheel METADATA, so a clean ``pip install`` of the built wheel
  resolves its runtime dependencies instead of shipping a distribution that
  cannot import its own modules.

Exit 0 when the wheel contains the full derived set and declares its runtime
dependencies; exit 1 naming the missing files or requirements (fail
closed). Used by the ci.yml wheel leg and by the supply-chain conformance
tests. (#88, #93)
"""
from __future__ import annotations

import argparse
import re
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _declared_packages(text: str) -> list[str]:
    """Parse ``[tool.setuptools] packages`` (text-based, no tomllib)."""
    section = text.split("[tool.setuptools]", 1)[1]
    block = section.split("packages = [", 1)[1].split("]", 1)[0]
    packages = re.findall(r'"([A-Za-z0-9_.]+)"', block)
    if not packages:
        raise SystemExit("pyproject.toml: could not parse packages list")
    return packages


def _package_data_globs(text: str) -> list[tuple[str, list[str]]]:
    """Parse ``[tool.setuptools.package-data]`` entries (text-based)."""
    if "[tool.setuptools.package-data]" not in text:
        return []
    section = text.split("[tool.setuptools.package-data]", 1)[1]
    section = section.split("\n[", 1)[0]  # up to the next table header
    entries = []
    for match in re.finditer(r'([\w.-]+)\s*=\s*\[([^\]]*)\]', section):
        globs = re.findall(r'"([^"]+)"', match.group(2))
        if globs:
            entries.append((match.group(1), globs))
    return entries


def required_files() -> set[str]:
    """Derive the file set the distribution must ship, from pyproject.toml."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    required: set[str] = set()
    for package in _declared_packages(text):
        pkg_dir = REPO_ROOT / package.replace(".", "/")
        if not pkg_dir.is_dir():
            raise SystemExit(
                f"pyproject.toml declares missing package dir: {package}")
        for py in sorted(pkg_dir.rglob("*.py")):
            required.add(py.relative_to(REPO_ROOT).as_posix())
    for package, globs in _package_data_globs(text):
        base = REPO_ROOT / package.replace(".", "/")
        for pattern in globs:
            for path in sorted(base.glob(pattern)):
                if path.is_file():
                    required.add(path.relative_to(REPO_ROOT).as_posix())
    if not required:
        raise SystemExit("derived an empty required set; refusing to pass")
    return required


def check_wheel(wheel: Path) -> list[str]:
    names = set(zipfile.ZipFile(wheel).namelist())
    required = required_files()
    return sorted(required - names)


def _declared_dependencies(text: str) -> list[str]:
    """Parse ``[project] dependencies`` (text-based, no tomllib)."""
    section = text.split("[project]", 1)[1]
    block = section.split("dependencies = [", 1)[1].split("]", 1)[0]
    dependencies = re.findall(r'"([^"]+)"', block)
    if not dependencies:
        raise SystemExit("pyproject.toml: could not parse dependencies list")
    return dependencies


def _normalized_requirement(requirement: str) -> str:
    """Normalize harmless whitespace/casing changes in wheel metadata.

    Setuptools emits ``PyYAML >=6.0`` although the declaration may be written
    as ``PyYAML>=6.0``. Both spellings are the same PEP 508 requirement.
    """
    return re.sub(r"\s+", "", requirement).casefold()


def missing_dependencies(wheel: Path) -> list[str]:
    """Declared runtime requirements absent from the wheel's METADATA.

    A wheel whose METADATA drops a declared dependency installs cleanly
    but cannot import in a fresh environment; the metadata contract is
    what lets ``pip install <wheel>`` resolve the runtime dependency set.
    """
    declared = _declared_dependencies((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    with zipfile.ZipFile(wheel) as archive:
        metadata_names = [
            name for name in archive.namelist()
            if name.endswith(".dist-info/METADATA")
        ]
        if not metadata_names:
            return declared
        metadata = archive.read(metadata_names[0]).decode("utf-8")
    requires = {
        _normalized_requirement(line.split(":", 1)[1].strip())
        for line in metadata.splitlines()
        if line.startswith("Requires-Dist:")
    }
    return [dep for dep in declared if _normalized_requirement(dep) not in requires]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--wheel-dir", type=Path,
                       help="directory holding hack_the_mirror-*.whl")
    group.add_argument("--wheel", type=Path, help="wheel file to check")
    args = parser.parse_args(argv)

    if args.wheel:
        wheel = args.wheel
    else:
        candidates = sorted(args.wheel_dir.glob("hack_the_mirror-*.whl"))
        if not candidates:
            print("ERROR: no hack_the_mirror-*.whl in --wheel-dir",
                  file=sys.stderr)
            return 2
        wheel = candidates[0]

    missing = check_wheel(wheel)
    if missing:
        print(f"FAIL {wheel.name}: {len(missing)} declared files missing "
              f"from the wheel:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        return 1
    missing_deps = missing_dependencies(wheel)
    if missing_deps:
        print(f"FAIL {wheel.name}: declared runtime dependencies missing "
              f"from the wheel METADATA:", file=sys.stderr)
        for dep in missing_deps:
            print(f"  Requires-Dist: {dep}", file=sys.stderr)
        return 1
    total = len(required_files())
    print(f"OK {wheel.name}: all {total} declared files present "
          f"with declared runtime dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
