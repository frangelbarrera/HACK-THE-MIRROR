"""Unit tests for scripts/coverage_baseline.py.

Covers the Cobertura XML line-rate ratchet: equal percentage, small
variation within tolerance, regression beyond tolerance, improvement,
missing baseline, invalid XML, invalid line-rate, and ``--update``.
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

from scripts import coverage_baseline


def _run(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = coverage_baseline.main(args)
    except SystemExit as exc:
        code = exc.code
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return int(code), out.getvalue(), err.getvalue()


def _coverage_xml(line_rate: str) -> str:
    return (
        f'<?xml version="1.0" ?>'
        f'<coverage line-rate="{line_rate}" branch-rate="0.7" '
        f'lines-covered="100" lines-valid="200" branches-covered="70" branches-valid="100" '
        f'version="6.4.1" timestamp="0">'
        f'<packages/><classes/></coverage>'
    )


def test_pass_when_equal(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8482"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 0


def test_pass_within_tolerance(tmp_path: Path) -> None:
    """A drop of 0.03 pp is within the ±0.05 tolerance and passes."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8479"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 0


def test_fail_on_regression_beyond_tolerance(tmp_path: Path) -> None:
    """A drop of more than 0.05 pp fails."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8400"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "dropped" in err


def test_pass_with_improvement_note(tmp_path: Path) -> None:
    """An improvement beyond tolerance passes with a harden note."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8600"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 0
    assert "improved" in err or "Raise" in err


def test_missing_baseline_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8482"))
    code, out, err = _run([
        "--xml", str(xml_path),
        "--baseline", str(tmp_path / "absent.txt"),
    ])
    assert code == 1
    assert "not found" in err


def test_invalid_xml_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text("<<< not xml")
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not well-formed" in err


def test_missing_line_rate_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text('<?xml version="1.0" ?><coverage branch-rate="0.7"/>')
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "line-rate" in err


def test_invalid_line_rate_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("not-a-number"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not a number" in err


def test_out_of_range_line_rate_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("1.5"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "outside [0, 1]" in err


def test_update_writes_measured_percentage(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8482"))
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--xml", str(xml_path),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 0
    assert baseline.read_text().strip() == "84.8200"


def test_nan_line_rate_fails(tmp_path: Path) -> None:
    """``float('nan')`` passes ``< 0`` and ``> 1`` comparisons, so a NaN
    line-rate would silently PASS the ratchet without math.isfinite()."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("nan"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not finite" in err


def test_inf_line_rate_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("inf"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not finite" in err


def test_negative_inf_line_rate_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("-inf"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("84.8200\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not finite" in err


def test_nan_baseline_fails(tmp_path: Path) -> None:
    """A NaN baseline value must not silently PASS via false comparisons."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8482"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("nan\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not finite" in err


def test_inf_baseline_fails(tmp_path: Path) -> None:
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("0.8482"))
    baseline = tmp_path / "b.txt"
    baseline.write_text("inf\n")
    code, out, err = _run(["--xml", str(xml_path), "--baseline", str(baseline)])
    assert code == 1
    assert "not finite" in err


def test_update_does_not_write_non_finite_line_rate(tmp_path: Path) -> None:
    """--update with a NaN line-rate must fail before writing the baseline."""
    xml_path = tmp_path / "c.xml"
    xml_path.write_text(_coverage_xml("nan"))
    baseline = tmp_path / "b.txt"
    code, out, err = _run([
        "--xml", str(xml_path),
        "--baseline", str(baseline),
        "--update",
    ])
    assert code == 1
    assert "not finite" in err
    assert not baseline.exists()
