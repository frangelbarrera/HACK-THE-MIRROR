#!/usr/bin/env python3
"""Enforce line-coverage floors for shipped product packages.

The previous repository-wide 86.91% baseline was not reproducible even at the
commit that introduced it and was distorted by low-covered research tooling
under scripts/ and the CLI under ui/. This gate measures source lines from the
Cobertura XML report by package, applies explicit minimums to product packages,
and reports scripts/ui separately without letting them mask product coverage.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from typing import NoReturn

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import parse as safe_parse

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "quality/coverage-components-policy.json"
PRODUCT_FLOORS = {
    "engine": 85.0,
    "intel": 85.0,
    "twin": 90.0,
    "knowledge": 80.0,
    "integrations": 78.0,
}
INFORMATIONAL_PACKAGES = ("scripts", "ui")
ALL_PACKAGES = tuple(PRODUCT_FLOORS) + INFORMATIONAL_PACKAGES
PRODUCT_AGGREGATE_FLOOR = 85.0
MAX_POLICY_BYTES = 64 * 1024


def _reject_duplicate_policy_keys(pairs: list[tuple[str, object]]) -> dict:
    """Reject duplicate JSON keys in the coverage policy."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate coverage policy key {key!r}")
        result[key] = value
    return result


def _policy_path_parts(path: Path) -> tuple[str, ...]:
    """Require the coverage policy to be a normalized child of the checkout."""
    try:
        relative = path.relative_to(ROOT)
    except ValueError as exc:
        raise ValueError("coverage policy path is outside the repository root") from exc
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError("coverage policy path is not normalized")
    return parts


def _open_policy_parent(parts: tuple[str, ...]) -> tuple[int, str]:
    """Open a policy file parent chain with O_NOFOLLOW directory descriptors."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("safe policy reads require O_NOFOLLOW and O_DIRECTORY")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(ROOT, flags)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor, parts[-1]
    except BaseException:
        os.close(descriptor)
        raise


def _policy_file_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Capture inode and timestamps to detect policy file swaps."""
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _read_policy_bytes(path: Path) -> bytes:
    """Read a small, regular policy file without following any path symlink."""
    parts = _policy_path_parts(path)
    parent_fd, filename = _open_policy_parent(parts)
    file_fd = None
    try:
        parent_before = os.fstat(parent_fd)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        file_fd = os.open(filename, flags, dir_fd=parent_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("coverage policy must be a regular single-link file")
        if before.st_size > MAX_POLICY_BYTES:
            raise ValueError(f"coverage policy exceeds {MAX_POLICY_BYTES} bytes")
        with os.fdopen(file_fd, "rb") as stream:
            file_fd = None
            payload = stream.read(MAX_POLICY_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
        if (
            _policy_file_identity(before) != _policy_file_identity(after)
            or _policy_file_identity(after) != _policy_file_identity(named)
        ):
            raise ValueError("coverage policy changed while it was read")
        if len(payload) > MAX_POLICY_BYTES:
            raise ValueError(f"coverage policy exceeds {MAX_POLICY_BYTES} bytes")
        current_parent_fd, _ = _open_policy_parent(parts)
        try:
            parent_after = os.fstat(current_parent_fd)
            if (parent_before.st_dev, parent_before.st_ino) != (
                parent_after.st_dev, parent_after.st_ino
            ):
                raise ValueError("coverage policy parent changed while it was read")
        finally:
            os.close(current_parent_fd)
        return payload
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(parent_fd)


def _read_policy_document(path: Path) -> dict:
    """Read the policy document and require the supported schema version."""
    try:
        payload = _read_policy_bytes(path)
        data = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_policy_keys,
        )
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _fail(f"cannot read coverage policy {path}: {exc}")
    if (
        not isinstance(data, dict)
        or isinstance(data.get("schema_version"), bool)
        or data.get("schema_version") != 1
    ):
        _fail("coverage policy must be a schema_version 1 object")
    return data


def _parse_policy_floor(package: str, raw: object) -> float:
    """Convert one numeric package floor into a bounded percentage."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        _fail(f"coverage policy floor for {package} must be numeric")
    value = float(raw)
    if not math.isfinite(value) or value < 0 or value > 100:
        _fail(f"coverage policy floor for {package} must be finite and in [0, 100]")
    return value


def _parse_product_floors(raw_floors: object) -> dict[str, float]:
    """Require exactly one explicit threshold for each product package."""
    if not isinstance(raw_floors, dict) or set(raw_floors) != set(PRODUCT_FLOORS):
        _fail("coverage policy must define exactly the five product package floors")
    return {
        package: _parse_policy_floor(package, raw)
        for package, raw in raw_floors.items()
    }


def _parse_aggregate_floor(raw: object) -> float:
    """Validate the product aggregate threshold."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        _fail("coverage policy product aggregate floor must be numeric")
    value = float(raw)
    if not math.isfinite(value) or value < 0 or value > 100:
        _fail("coverage policy product aggregate floor must be finite and in [0, 100]")
    return value


def _load_policy(path: Path = POLICY_PATH) -> tuple[dict[str, float], float]:
    """Load and validate the reviewable line-coverage policy."""
    data = _read_policy_document(path)
    floors = _parse_product_floors(data.get("line_coverage_floors_percent"))
    if data.get("informational_only_packages") != list(INFORMATIONAL_PACKAGES):
        _fail("coverage policy informational_only_packages must remain ['scripts', 'ui']")
    aggregate = _parse_aggregate_floor(data.get("product_aggregate_floor_percent"))
    return floors, aggregate


def _fail(message: str, code: int = 1) -> NoReturn:
    print(f"coverage_components_gate: error: {message}", file=sys.stderr)
    raise SystemExit(code)


def _has_traversal_component(parts: tuple[str, ...]) -> bool:
    """Detect parent-directory traversal in a Cobertura source path."""
    return any(part in (".", "..") for part in parts)


def _repository_relative_parts(path: PurePosixPath) -> tuple[str, ...] | None:
    """Return only a path suffix that is rooted at the current checkout."""
    root = PurePosixPath(ROOT.as_posix())
    if len(path.parts) <= len(root.parts):
        return None
    if path.parts[:len(root.parts)] != root.parts:
        return None
    return path.parts[len(root.parts):]


def _package_for_filename(filename: str) -> str | None:
    normalized = filename.replace("\\", "/")
    path = PurePosixPath(normalized)
    parts = path.parts
    if _has_traversal_component(parts):
        return None
    if path.is_absolute():
        relative_parts = _repository_relative_parts(path)
        if relative_parts is None:
            return None
        parts = relative_parts
    if not parts:
        return None
    package = parts[0]
    if package in ALL_PACKAGES and len(parts) > 1 and parts[-1].endswith(".py"):
        return package
    return None


def _parse_cobertura_line(filename: str, line: ET.Element) -> tuple[int, int]:
    """Parse and validate one Cobertura line-number/hit-count pair."""
    raw_number, raw_hits = line.attrib.get("number"), line.attrib.get("hits")
    if raw_number is None or raw_hits is None:
        _fail(f"coverage XML class {filename!r} has an incomplete line entry")
    try:
        number, hits = int(raw_number), int(raw_hits)
    except (TypeError, ValueError):
        _fail(f"coverage XML class {filename!r} has an invalid line entry")
    if number <= 0 or hits < 0:
        _fail(f"coverage XML class {filename!r} has an invalid line number/hit count")
    return number, hits


def _add_cobertura_class(
    lines: dict[str, dict[str, int]],
    filename: str,
    package: str,
    entries: list[tuple[int, int]],
) -> None:
    """Add validated executable lines from one class to its package."""
    for number, hits in entries:
        file_key = f"{filename}::{number}"
        if file_key in lines[package]:
            _fail(f"coverage XML repeats source line {file_key}")
        lines[package][file_key] = hits


def _coverage_metrics(
    lines: dict[str, dict[str, int]]
) -> dict[str, tuple[int, int]]:
    """Aggregate covered and executable line counts by package."""
    metrics: dict[str, tuple[int, int]] = {}
    for package, package_lines in lines.items():
        total = len(package_lines)
        covered = sum(1 for hits in package_lines.values() if hits > 0)
        metrics[package] = (covered, total)
    return metrics


def _coverage_source_roots(root: ET.Element) -> tuple[Path, ...]:
    """Return Cobertura source roots that remain inside the repository."""
    repository = ROOT.resolve()
    roots: list[Path] = []
    for source in root.findall("./sources/source"):
        raw_source = (source.text or "").strip()
        if not raw_source:
            continue
        source_path = Path(raw_source)
        if not source_path.is_absolute():
            source_path = ROOT / source_path
        try:
            resolved = source_path.resolve()
            resolved.relative_to(repository)
        except (OSError, ValueError):
            continue
        if resolved not in roots:
            roots.append(resolved)
    if repository not in roots:
        roots.append(repository)
    return tuple(roots)


def _physical_line_count(path: Path) -> int | None:
    """Count the physical lines of a checkout file, or None if unreadable."""
    try:
        return len(path.read_bytes().splitlines())
    except OSError:
        return None


def _disambiguate_by_line_bound(
    matches: dict[str, str], max_line_number: int
) -> tuple[str, str] | None:
    """Pick the only candidate physically long enough to contain the class.

    Cobertura stores physical line numbers, so a candidate file with fewer
    than ``max_line_number`` lines cannot be the measured file (e.g. an
    11-line re-export shim versus a 44-line implementation sharing one
    basename). Returns the sole surviving candidate, or None — which keeps
    the gate fail-closed — when zero or several candidates survive.
    """
    survivors: list[str] = []
    for name in matches:
        line_count = _physical_line_count(ROOT / name)
        if line_count is not None and line_count >= max_line_number:
            survivors.append(name)
    if len(survivors) == 1:
        survivor = survivors[0]
        return survivor, matches[survivor]
    return None


def _resolve_cobertura_filename(
    filename: str,
    source_roots: tuple[Path, ...],
    *,
    require_existing_source: bool = False,
    max_line_number: int | None = None,
) -> tuple[str, str] | None:
    """Resolve Cobertura's source-relative filename to one checkout file.

    coverage.py emits one source root per measured top-level package and then
    stores only each class basename in Cobertura. Match those basenames to real
    files inside the declared roots; infer the product package from the final
    checkout-relative path, not from the basename alone.

    When one basename exists under several declared roots (coverage.py
    collapses every root-level ``__init__.py``, and any same-basename pair
    such as the ``engine``/``twin`` ``strict_yaml.py`` shim, into one
    package "." class), the class's highest executable line disambiguates:
    only a file physically long enough to contain that line can be the
    measured file. If the bound cannot isolate exactly one candidate, the
    resolution still fails closed with the ambiguity error.
    """
    normalized = filename.replace("\\", "/")
    raw_path = PurePosixPath(normalized)
    if not normalized or _has_traversal_component(raw_path.parts):
        return None

    matches: dict[str, str] = {}
    candidate_roots = source_roots if not Path(normalized).is_absolute() else (ROOT,)
    for source_root in candidate_roots:
        candidate = Path(normalized)
        if not candidate.is_absolute():
            candidate = source_root / Path(*raw_path.parts)
        try:
            if require_existing_source and (candidate.is_symlink() or not candidate.is_file()):
                continue
            resolved = candidate.resolve(strict=require_existing_source)
            repository_relative = resolved.relative_to(ROOT.resolve())
        except (OSError, ValueError):
            continue
        repository_name = repository_relative.as_posix()
        package = _package_for_filename(repository_name)
        if package is not None:
            matches[repository_name] = package

    if len(matches) > 1:
        survivor = (
            _disambiguate_by_line_bound(matches, max_line_number)
            if max_line_number is not None
            else None
        )
        if survivor is None:
            _fail(
                f"coverage XML class {filename!r} is ambiguous across declared source roots"
            )
        return survivor
    if matches:
        return next(iter(matches.items()))

    # Legacy fixtures and other Cobertura producers may omit <sources> and
    # provide checkout-relative or absolute checkout-rooted filenames.
    if require_existing_source:
        return None
    package = _package_for_filename(normalized)
    if package is None:
        return None
    try:
        relative = Path(normalized).resolve().relative_to(ROOT.resolve())
    except (OSError, ValueError):
        return None
    return relative.as_posix(), package


def _read_coverage(xml_path: Path) -> dict[str, tuple[int, int]]:
    if not xml_path.is_file():
        _fail(f"coverage XML not found: {xml_path}")
    try:
        root = safe_parse(xml_path).getroot()
    except (ET.ParseError, OSError, DefusedXmlException) as exc:
        _fail(f"cannot parse Cobertura XML {xml_path}: {exc}")
    if root.tag != "coverage":
        _fail(f"coverage XML root must be <coverage>, got <{root.tag}>")

    lines: dict[str, dict[str, int]] = {package: {} for package in ALL_PACKAGES}
    has_declared_sources = bool(root.findall("./sources/source"))
    source_roots = _coverage_source_roots(root)
    for klass in root.findall(".//class"):
        filename = klass.attrib.get("filename", "")
        entries = [
            _parse_cobertura_line(filename, line)
            for line in klass.findall("./lines/line")
        ]
        if not entries:
            # coverage.py collapses every measured root-level `__init__.py`
            # into a single package "." class carrying the bare basename,
            # which exists under every declared source root. Such a class has
            # no executable-line data and cannot be attributed to any single
            # file, so it is skipped: it contributes nothing to any package
            # metric and cannot mask a regression.
            continue
        max_line_number = max(number for number, _ in entries)
        resolved = _resolve_cobertura_filename(
            filename,
            source_roots,
            require_existing_source=has_declared_sources,
            max_line_number=max_line_number,
        )
        if resolved is None:
            continue
        repository_filename, package = resolved
        _add_cobertura_class(lines, repository_filename, package, entries)
    return _coverage_metrics(lines)


def evaluate_coverage(
    metrics: dict[str, tuple[int, int]],
    product_floors: dict[str, float] = PRODUCT_FLOORS,
    aggregate_floor: float = PRODUCT_AGGREGATE_FLOOR,
) -> list[str]:
    errors: list[str] = []
    for package in ALL_PACKAGES:
        covered, total = metrics.get(package, (0, 0))
        if total <= 0:
            errors.append(f"{package}: no executable source lines found in coverage XML")
            continue
        percent = covered * 100.0 / total
        if package in product_floors and percent + 1e-9 < product_floors[package]:
            errors.append(
                f"{package}: {percent:.2f}% is below {product_floors[package]:.2f}% floor"
            )
    product_covered = sum(metrics.get(name, (0, 0))[0] for name in product_floors)
    product_total = sum(metrics.get(name, (0, 0))[1] for name in product_floors)
    if product_total <= 0:
        errors.append("product aggregate: no executable source lines found")
    else:
        product_percent = product_covered * 100.0 / product_total
        if product_percent + 1e-9 < aggregate_floor:
            errors.append(
                f"product aggregate: {product_percent:.2f}% is below "
                f"{aggregate_floor:.2f}% floor"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="coverage_components_gate")
    parser.add_argument("--xml", type=Path, required=True)
    args = parser.parse_args(argv)
    metrics = _read_coverage(args.xml)
    product_floors, aggregate_floor = _load_policy()
    print("coverage_components_gate: product line coverage")
    for package in ALL_PACKAGES:
        covered, total = metrics[package]
        percent = covered * 100.0 / total if total else 0.0
        role = "gated" if package in product_floors else "informational"
        floor = f"floor={product_floors[package]:.2f}%" if package in product_floors else "no floor"
        print(f"  {package}: {percent:.2f}% ({covered}/{total}) — {role}, {floor}")
    product_covered = sum(metrics[name][0] for name in product_floors)
    product_total = sum(metrics[name][1] for name in product_floors)
    product_percent = product_covered * 100.0 / product_total if product_total else 0.0
    print(
        f"  product aggregate: {product_percent:.2f}% "
        f"({product_covered}/{product_total}) — floor={aggregate_floor:.2f}%"
    )
    errors = evaluate_coverage(metrics, product_floors, aggregate_floor)
    if errors:
        for error in errors:
            print(f"  FAIL: {error}", file=sys.stderr)
        return 1
    print("coverage_components_gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
