#!/usr/bin/env python3
"""Local CodeQL runner for the Python repository.

Creates a temporary CodeQL database for the Python sources, runs the
``security-extended`` query suite (the same suite the GitHub Actions
workflow uses), emits SARIF, and ratchets the result count against
``quality/codeql-baseline.txt`` via :mod:`scripts.sarif_baseline`.

The wrapper:

- Verifies the ``codeql`` CLI is on PATH (or pointed at by ``CODEQL_HOME``).
- Validates the CodeQL version is >= ``MIN_CODEQL_VERSION``.
- Resolves the qualified ``python-security-extended`` query suite from the
  bundled query packs and fails loudly if the bundle does not ship it.
- Creates a throwaway database under a tempfile directory.
- Runs ``codeql database analyze`` with the security-extended suite.
- Emits SARIF (``sarifv2.1.0`` — a fixed SARIF version, never ``sarif-latest``
  which can change format between CLI releases and break baseline parsing).
- Runs the SARIF baseline gate unless ``--no-baseline`` is passed.
- Cleans up the temporary database without touching the SARIF output or
  any user data.

Usage::

    python -m scripts.codeql_local \\
        --sarif codeql-results.sarif \\
        --baseline quality/codeql-baseline.txt

    python -m scripts.codeql_local --update --baseline quality/codeql-baseline.txt

Requisites:
- CodeQL CLI installed (>= 2.27.4 verified). Check with ``codeql --version``.
  Set ``CODEQL_HOME=/path/to/codeql`` if the binary is not on PATH.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
# The qualified query-suite specifier within the CodeQL Python query pack.
# The bare name ``python-security-extended`` resolves on the CLI, but the
# qualified form ``codeql/python-queries:codeql-suites/python-security-extended.qls``
# is the canonical, unambiguous reference verified against the installed bundle
# (see ``_resolve_suite`` which runs ``codeql resolve queries`` to confirm the
# suite resolves to real ``.ql`` paths before analysis).
QUERY_SUITE = "codeql/python-queries:codeql-suites/python-security-extended.qls"
CODEQL_BASELINE = REPO_ROOT / "quality" / "codeql-baseline.txt"
# Fixed SARIF version. ``sarif-latest`` is rejected because the CLI may pick a
# newer SARIF schema between releases, which could silently change the
# ``runs[].results[]`` structure the baseline gate walks.
SARIF_FORMAT = "sarifv2.1.0"
# CodeQL 2.27.4 is the bundle version verified against the v4.39.3 CodeQL
# Action. Older bundles may not ship ``python-security-extended`` or may emit
# a SARIF schema the baseline gate cannot parse.
MIN_CODEQL_VERSION = (2, 27, 4)


def _fail(msg: str, code: int = 2) -> None:
    print(f"codeql_local: error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _parse_version(text: str) -> tuple[int, int, int] | None:
    """Parse a ``codeql --version`` string into a ``(major, minor, patch)`` tuple.

    The CLI prints lines like ``CodeQL command-line toolchain release 2.27.4``
    or ``CodeQL version 2.27.4``. Returns ``None`` if no version is found.
    """
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None
    return (int(m[1]), int(m[2]), int(m[3]))


def _check_version(version_stdout: str) -> tuple[int, int, int]:
    parsed = _parse_version(version_stdout)
    if parsed is None:
        _fail(
            f"could not parse CodeQL version from {version_stdout!r}. "
            "Verify the install with `codeql --version`.",
            code=1,
        )
        # _fail raises SystemExit, but mypy cannot infer the NoReturn; this
        # assertion narrows parsed for the type checker and is unreachable at
        # runtime.
        raise AssertionError  # pragma: no cover
    if parsed < MIN_CODEQL_VERSION:
        _fail(
            f"CodeQL {parsed[0]}.{parsed[1]}.{parsed[2]} is below the required "
            f"minimum {MIN_CODEQL_VERSION[0]}.{MIN_CODEQL_VERSION[1]}."
            f"{MIN_CODEQL_VERSION[2]}. Install a current CodeQL bundle from "
            "https://github.com/github/codeql-action/releases and set "
            "CODEQL_HOME or add it to PATH.",
            code=1,
        )
        raise AssertionError  # pragma: no cover
    return parsed


def _find_codeql() -> str:
    candidate = os.environ.get("CODEQL_HOME")
    if candidate:
        path = Path(candidate) / "codeql"
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    found = shutil.which("codeql")
    if found:
        return found
    _fail(
        "CodeQL CLI not found on PATH. Install the CodeQL bundle "
        "(https://github.com/github/codeql-action/releases) "
        "and either add it to PATH or set CODEQL_HOME=/path/to/codeql. "
        "Verify with: codeql --version",
        code=127,
    )
    raise AssertionError  # unreachable


def _run(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    # ``text=True`` on both branches keeps the return type as
    # ``CompletedProcess[str]``; the non-capture branch still streams to the
    # terminal because capture_output is False.
    if capture:
        return subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603 - invokes the codeql CLI resolved from PATH/CODEQL_HOME; no shell, caller-controlled argv
    return subprocess.run(cmd, text=True, check=False)  # noqa: S603 - same codeql CLI invocation, streaming output to the terminal


def _resolve_suite(codeql: str, suite: str) -> str:
    """Verify the query suite resolves against the installed CodeQL bundle.

    Runs ``codeql resolve queries --format=json -- <suite>`` and confirms the
    response is a non-empty JSON array of real ``.ql`` query paths. The
    ``--format`` flag selects the OUTPUT format of ``resolve queries`` (one of
    ``text``, ``json``, ``bylanguage``, ``installedpacks``, ``startingpacks``)
    — it is NOT the suite name. The suite is passed as a positional after the
    ``--`` separator. If the bundle does not ship the suite (or the name is
    wrong), the resolve step fails and we surface a clear error instead of
    letting ``database analyze`` fail later with a less obvious message.
    Returns the suite specifier unchanged on success.
    """
    proc = _run(
        [codeql, "resolve", "queries", "--format=json", "--", suite],
        capture=True,
    )
    if proc.returncode != 0:
        _fail(
            f"CodeQL could not resolve query suite {suite!r} from the "
            f"installed bundle (exit {proc.returncode}). stderr: "
            f"{proc.stderr.strip()}",
            code=proc.returncode or 1,
        )
    # Confirm the resolve returned real queries, not an empty response. A bare
    # exit 0 with an empty array would silently pass an unresolvable suite.
    import json as _json

    try:
        resolved = _json.loads(proc.stdout)
    except _json.JSONDecodeError as exc:
        _fail(
            f"CodeQL resolve queries returned non-JSON output for {suite!r}: "
            f"{exc}. stdout: {proc.stdout[:200]!r}",
            code=1,
        )
    if not isinstance(resolved, list) or not resolved:
        _fail(
            f"CodeQL resolve queries for {suite!r} returned no queries "
            f"(got {resolved!r}); the suite exists but resolves to nothing, "
            "which is not a valid analysis target.",
            code=1,
        )
    return suite


def _build_analyze_cmd(
    codeql: str, db_path: Path, suite: str, sarif: Path
) -> list[str]:
    """Construct the exact ``codeql database analyze`` command.

    Per the CLI manual (``codeql database analyze --help``) the documented
    form is::

        codeql database analyze [OPTIONS] -- <database> [<query|dir|suite|pack>...]

    i.e. OPTIONS FIRST (``--format``, ``--output``), then the literal ``--``
    separator, then the database path, then the queries/suite. The SARIF
    format is pinned to ``sarifv2.1.0`` (never ``sarif-latest``, which can
    change schema between CLI releases and break baseline parsing).
    """
    return [
        codeql,
        "database",
        "analyze",
        f"--format={SARIF_FORMAT}",
        f"--output={sarif}",
        "--",
        str(db_path),
        suite,
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeql_local",
        description=(
            "Run CodeQL security-extended locally, emit SARIF, and ratchet "
            "against quality/codeql-baseline.txt."
        ),
    )
    parser.add_argument(
        "--sarif",
        type=Path,
        default=REPO_ROOT / "codeql-results.sarif",
        help="Where to write the SARIF output (default: ./codeql-results.sarif).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=CODEQL_BASELINE,
        help="Baseline file for the SARIF result count.",
    )
    parser.add_argument(
        "--no-baseline",
        action="store_true",
        help="Skip the baseline comparison after analysis.",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update the baseline with the measured result count and exit 0.",
    )
    parser.add_argument(
        "--language",
        default="python",
        help="CodeQL language (default: python).",
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=REPO_ROOT,
        help="Source root to build the database from (default: repo root).",
    )
    args = parser.parse_args(argv)

    codeql = _find_codeql()

    version = _run([codeql, "--version"], capture=True)
    if version.returncode != 0:
        _fail(
            f"`codeql --version` failed (exit {version.returncode}). stderr: "
            f"{version.stderr.strip()}",
            code=version.returncode or 1,
        )
    parsed = _check_version(version.stdout)
    print(
        f"codeql_local: using CodeQL {parsed[0]}.{parsed[1]}.{parsed[2]} "
        f"({version.stdout.strip()})",
        file=sys.stderr,
    )

    suite = _resolve_suite(codeql, QUERY_SUITE)

    tmpdir = Path(tempfile.mkdtemp(prefix="codeql-db-"))
    db_path = tmpdir / "db"
    try:
        print(
            f"codeql_local: creating {args.language} database at {db_path}",
            file=sys.stderr,
        )
        build = _run(
            [
                codeql,
                "database",
                "create",
                str(db_path),
                f"--language={args.language}",
                f"--source-root={args.source}",
                "--overwrite",
            ]
        )
        if build.returncode != 0:
            _fail(
                f"codeql database create failed (exit {build.returncode}).",
                code=build.returncode or 1,
            )

        analyze_cmd = _build_analyze_cmd(codeql, db_path, suite, args.sarif)
        print(
            f"codeql_local: analyzing with {suite} "
            f"({SARIF_FORMAT}) -> {args.sarif}",
            file=sys.stderr,
        )
        analyze = _run(analyze_cmd)
        if analyze.returncode != 0:
            _fail(
                f"codeql database analyze failed (exit {analyze.returncode}).",
                code=analyze.returncode or 1,
            )
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print(f"codeql_local: SARIF written to {args.sarif}", file=sys.stderr)

    if args.no_baseline:
        return 0

    # Defer to sarif_baseline for the ratcheting logic.
    import importlib

    mod = importlib.import_module("scripts.sarif_baseline")
    cmd = ["--sarif", str(args.sarif), "--baseline", str(args.baseline)]
    if args.update:
        cmd.insert(0, "--update")
    return mod.main(cmd)


if __name__ == "__main__":
    sys.exit(main())
