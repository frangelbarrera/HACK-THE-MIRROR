"""Unit tests for scripts/codeql_local.py.

These cover the wrapper's argument parsing, the CodeQL discovery logic
(CODEQL_HOME / PATH), version validation, query-suite resolution, the exact
``database analyze`` command (suite name, ``sarifv2.1.0`` format, ``--``
separator), and the baseline-deferral path — without invoking the real CodeQL
binary or touching the network.

The tests monkeypatch ``shutil.which``, ``subprocess.run`` and the
``scripts.sarif_baseline`` entry point so they run offline and fast.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts import codeql_local


def _make_fake_codeql(tmp_path: Path) -> Path:
    fake_bin = tmp_path / "codeql"
    fake_bin.write_text("#!/bin/sh\necho fake\n")
    fake_bin.chmod(0o755)
    return fake_bin


def _fake_proc(stdout: str = "", stderr: str = "", returncode: int = 0):
    class _P:
        pass
    p = _P()
    p.stdout = stdout
    p.stderr = stderr
    p.returncode = returncode
    return p


def test_find_codeql_from_codeql_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CODEQL_HOME pointing at a codeql binary takes precedence over PATH."""
    fake_codeql_dir = tmp_path / "codeql"
    fake_codeql_dir.mkdir()
    fake_bin = fake_codeql_dir / "codeql"
    fake_bin.write_text("#!/bin/sh\necho fake\n")
    fake_bin.chmod(0o755)
    monkeypatch.setenv("CODEQL_HOME", str(fake_codeql_dir))
    monkeypatch.setattr("shutil.which", lambda _: None)
    found = codeql_local._find_codeql()
    assert found == str(fake_bin)


def test_find_codeql_from_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Falling back to PATH lookup when CODEQL_HOME is unset."""
    monkeypatch.delenv("CODEQL_HOME", raising=False)
    fake_bin = tmp_path / "codeql"
    fake_bin.write_text("#!/bin/sh\necho fake\n")
    fake_bin.chmod(0o755)
    monkeypatch.setattr("shutil.which", lambda name: str(fake_bin) if name == "codeql" else None)
    found = codeql_local._find_codeql()
    assert found == str(fake_bin)


def test_find_codeql_fails_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A clear error is raised when CodeQL is neither on PATH nor in CODEQL_HOME."""
    monkeypatch.delenv("CODEQL_HOME", raising=False)
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(SystemExit) as exc:
        codeql_local._find_codeql()
    assert exc.value.code == 127


def test_parse_version_handles_release_string() -> None:
    assert codeql_local._parse_version("CodeQL command-line toolchain release 2.27.4") == (2, 27, 4)
    assert codeql_local._parse_version("CodeQL version 2.30.1") == (2, 30, 1)
    assert codeql_local._parse_version("no version here") is None


def test_check_version_accepts_minimum() -> None:
    assert codeql_local._check_version("release 2.27.4") == (2, 27, 4)


def test_check_version_accepts_newer() -> None:
    assert codeql_local._check_version("release 2.30.0") == (2, 30, 0)


def test_check_version_rejects_older() -> None:
    with pytest.raises(SystemExit) as exc:
        codeql_local._check_version("release 2.27.3")
    assert exc.value.code == 1


def test_check_version_rejects_unparseable() -> None:
    with pytest.raises(SystemExit) as exc:
        codeql_local._check_version("garbage")
    assert exc.value.code == 1


def test_build_analyze_cmd_uses_qualified_suite_and_pinned_sarif() -> None:
    """The analyze command must put OPTIONS first, then ``--``, then the
    database and the qualified suite, per the documented
    ``codeql database analyze [OPTIONS] -- <database> <queries>`` form. The
    SARIF format is pinned to ``sarifv2.1.0`` (never ``sarif-latest``)."""
    db = Path("build") / "codeql-db"
    sarif = Path("codeql-out.sarif")
    cmd = codeql_local._build_analyze_cmd(
        "codeql", db, "codeql/python-queries:codeql-suites/python-security-extended.qls", sarif
    )
    # OPTIONS come immediately after the subcommand, BEFORE the ``--``.
    assert cmd[:3] == ["codeql", "database", "analyze"]
    assert "--format=sarifv2.1.0" in cmd
    assert "--output=codeql-out.sarif" in cmd
    # The ``--`` separator must precede the database and suite positionals.
    sep_idx = cmd.index("--")
    assert cmd[sep_idx + 1] == "build/codeql-db"
    assert "codeql/python-queries:codeql-suites/python-security-extended.qls" in cmd[sep_idx + 1:]
    # The database and suite come AFTER the separator, not before it.
    assert "build/codeql-db" not in cmd[:sep_idx]
    # Never use sarif-latest.
    assert not any("sarif-latest" in a for a in cmd)


def test_resolve_suite_passes_suite_name(codeql_stub_args) -> None:
    """``_resolve_suite`` invokes ``codeql resolve queries --format=json -- <suite>``
    (NOT ``--format=<suite>``) and returns the suite on success."""
    codeql, calls = codeql_stub_args
    suite = codeql_local._resolve_suite(
        codeql, "codeql/python-queries:codeql-suites/python-security-extended.qls"
    )
    assert suite == "codeql/python-queries:codeql-suites/python-security-extended.qls"
    assert calls, "resolve queries must be invoked"
    resolve_call = next(c for c in calls if "resolve" in c)
    assert resolve_call[:3] == [codeql, "resolve", "queries"]
    # --format must be a real output format (json), NOT the suite name.
    assert "--format=json" in resolve_call
    assert not any(a.startswith("--format=python") for a in resolve_call)
    # The suite is a positional AFTER the literal -- separator.
    sep_idx = resolve_call.index("--")
    assert "codeql/python-queries:codeql-suites/python-security-extended.qls" in resolve_call[sep_idx + 1:]


def test_resolve_suite_fails_when_codeql_cannot_resolve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    fake_bin = _make_fake_codeql(tmp_path)
    monkeypatch.setenv("CODEQL_HOME", str(tmp_path))
    calls: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        # version ok, resolve fails
        if "resolve" in cmd:
            return _fake_proc(stdout="", stderr="unknown suite", returncode=2)
        return _fake_proc(stdout="release 2.27.4", returncode=0)

    monkeypatch.setattr("subprocess.run", _fake_run)
    with pytest.raises(SystemExit) as exc:
        codeql_local._resolve_suite(
            str(fake_bin), "codeql/python-queries:codeql-suites/python-security-extended.qls"
        )
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "could not resolve query suite" in err


def test_resolve_suite_rejects_empty_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A resolve that returns exit 0 but an empty JSON array must fail: an
    empty suite is not a valid analysis target."""
    fake_bin = _make_fake_codeql(tmp_path)
    monkeypatch.setenv("CODEQL_HOME", str(tmp_path))

    def _fake_run(cmd, **kwargs):
        if "resolve" in cmd:
            return _fake_proc(stdout="[]", stderr="", returncode=0)
        return _fake_proc(stdout="release 2.27.4", returncode=0)

    monkeypatch.setattr("subprocess.run", _fake_run)
    with pytest.raises(SystemExit) as exc:
        codeql_local._resolve_suite(
            str(fake_bin), "codeql/python-queries:codeql-suites/python-security-extended.qls"
        )
    assert exc.value.code == 1


@pytest.fixture
def codeql_stub_args(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide a fake codeql binary path and capture all subprocess.run calls."""
    fake_bin = _make_fake_codeql(tmp_path)
    monkeypatch.setenv("CODEQL_HOME", str(tmp_path))
    calls: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "--version" in cmd:
            return _fake_proc(stdout="CodeQL command-line toolchain release 2.27.4", returncode=0)
        if "resolve" in cmd:
            # _resolve_suite parses stdout as JSON and requires a non-empty list.
            return _fake_proc(stdout='["/fake/XpathInjection.ql"]', stderr="", returncode=0)
        return _fake_proc(stdout="", stderr="", returncode=0)

    monkeypatch.setattr("subprocess.run", _fake_run)
    return str(fake_bin), calls


def test_no_baseline_flag_skips_comparison_and_uses_exact_analyze_cmd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codeql_stub_args
) -> None:
    """--no-baseline returns 0 after a successful analyze, without calling
    sarif_baseline, AND the analyze command uses the exact required args."""
    _, calls = codeql_stub_args
    sarif_called: list[list[str]] = []
    monkeypatch.setattr(
        "scripts.sarif_baseline.main",
        lambda args: sarif_called.append(args) or 0,
    )
    sarif_out = tmp_path / "out.sarif"
    baseline = tmp_path / "b.txt"
    code = codeql_local.main([
        "--sarif", str(sarif_out),
        "--baseline", str(baseline),
        "--no-baseline",
    ])
    assert code == 0
    assert sarif_called == []  # --no-baseline must not invoke the baseline gate
    # Find the analyze call and assert its exact structure: OPTIONS, then --,
    # then <database>, then <suite>.
    analyze_calls = [c for c in calls if len(c) > 2 and c[1] == "database" and c[2] == "analyze"]
    assert len(analyze_calls) == 1
    ac = analyze_calls[0]
    assert ac[3] == "--format=sarifv2.1.0"
    assert ac[4].startswith("--output=")
    assert ac[4] == "--output=" + str(sarif_out)
    sep_idx = ac.index("--")
    # database and suite come AFTER the -- separator.
    assert ac[sep_idx + 1].endswith("db")  # the temp db path
    assert "python-security-extended.qls" in ac[sep_idx + 2]
    assert len(ac) == sep_idx + 3  # nothing trailing after the suite


def test_update_flag_defers_to_sarif_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codeql_stub_args
) -> None:
    """--update runs the analysis and then calls sarif_baseline with --update first."""
    _, _calls = codeql_stub_args
    captured: list[list[str]] = []
    monkeypatch.setattr(
        "scripts.sarif_baseline.main",
        lambda args: captured.append(args) or 0,
    )
    sarif_out = tmp_path / "out.sarif"
    baseline = tmp_path / "b.txt"
    code = codeql_local.main([
        "--sarif", str(sarif_out),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 0
    assert captured, "sarif_baseline.main must be called"
    assert captured[0][0] == "--update"


def test_main_rejects_old_codeql_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """A CodeQL below MIN_CODEQL_VERSION fails before any database work."""
    _make_fake_codeql(tmp_path)
    monkeypatch.setenv("CODEQL_HOME", str(tmp_path))

    def _fake_run(cmd, **kwargs):
        if "--version" in cmd:
            return _fake_proc(stdout="release 2.20.0", returncode=0)
        return _fake_proc(stdout="", stderr="", returncode=0)

    monkeypatch.setattr("subprocess.run", _fake_run)
    with pytest.raises(SystemExit) as exc:
        codeql_local.main(["--no-baseline", "--baseline", str(tmp_path / "b.txt")])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "below the required minimum" in err
