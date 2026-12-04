"""Regression tests for safe Markdown report exports."""

from __future__ import annotations

import copy
import html
import json
from pathlib import Path

from engine.labcheck import BehaviorCount, LabCheckReport, render_lab_check_markdown
from engine.reporting.diff import AssessmentDiff, render_diff_markdown
from engine.reporting.escaping import escape_markdown_text, markdown_code, markdown_link
from engine.reporting.markdown import render_markdown


def _sample_assessment() -> dict:
    path = Path(__file__).resolve().parents[1] / "examples/sample-report/report.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_untrusted_assessment_text_cannot_create_html_or_markdown_blocks():
    report = copy.deepcopy(_sample_assessment())
    payload = "<script>alert(1)</script>" + chr(10) + "# injected [click](javascript:alert(1)) | cell"
    report["scope"]["twin"]["name"] = payload
    finding = report["findings"][0]
    finding["title"] = payload
    finding["description"] = payload
    finding["recommendation"] = payload
    finding["detection_note"] = payload
    finding["evidence"] = ["literal `code` | value"]
    report["ai_disclosure"]["statement"] = payload

    rendered = render_markdown(report)

    assert "<script>" not in rendered
    assert chr(10) + "# injected" not in rendered
    assert "[click](" not in rendered
    assert "javascript\\:alert" in rendered
    assert "&lt;script&gt;" in rendered
    assert "\\|" in rendered
    assert "&lt;PLC&gt; &amp; telemetry" in escape_markdown_text("<PLC> & telemetry")
    assert html.unescape(escape_markdown_text("pump <PLC> & telemetry")) == "pump <PLC> & telemetry"
    assert markdown_code("a`b") == "`` a`b ``"


def test_reference_links_reject_dangerous_schemes_and_encode_markdown_delimiters():
    report = copy.deepcopy(_sample_assessment())
    report["simulated_techniques"][0]["references"] = [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://docs.example/path)(<img%20src=x%20onerror=alert(1)>)",
        "https://docs.example/safe?x=1&y=2",
    ]

    rendered = render_markdown(report)

    assert "[link](javascript:" not in rendered
    assert "[link](data:" not in rendered
    assert "<img" not in rendered
    assert "%29%28%3Cimg" in rendered
    assert "[link](https://docs.example/safe?x=1&y=2)" in rendered
    assert markdown_link("javascript:alert(1)") is None
    assert markdown_link("ftp://docs.example/resource") is None
    assert markdown_link("data:text/html,hello") is None
    assert markdown_link("https://docs.example:99999/path") is None
    assert markdown_link("https://docs.example/a)(b") == "[link](https://docs.example/a%29%28b)"
    assert markdown_link("http://docs.example/plain") == "[link](http://docs.example/plain)"


def test_diff_markdown_escapes_untrusted_imported_report_values():
    payload = "<svg onload=alert(1)>" + chr(10) + "## injected [open](javascript:alert(1)) |"
    diff = AssessmentDiff(
        old_generated_at=payload,
        new_generated_at="2026-11-04",
        twin_old="twin-old",
        twin_new="twin-new",
        findings_added=[{"id": "finding-1", "title": payload, "severity": "high"}],
        techniques_added=[payload],
        malware_changed=[{"profile": "profile-1", "old": "none", "new": payload}],
        counters=[{"metric": payload, "old": 1, "new": 2, "delta": 1}],
    )

    rendered = render_diff_markdown(diff)

    assert "<svg" not in rendered
    assert "[open](" not in rendered
    assert "\\|" in rendered
    assert chr(10) + "## injected" not in rendered
    assert "&lt;svg" in rendered


def test_lab_check_markdown_escapes_untrusted_telemetry_and_twin_values():
    payload = "<img src=x onerror=alert(1)>" + chr(10) + "# injected [open](javascript:alert(1)) |"
    report = LabCheckReport(
        log_path="logs/lab.jsonl",
        events_total=1,
        connect_events=1,
        healthcheck_connect_events=0,
        flood_observed=True,
        flood_clients=(payload,),
        behaviors=(BehaviorCount(
            event=payload,
            behavior=payload,
            function_codes=(3,),
            count=1,
            techniques=(payload,),
        ),),
        unmodeled_events=("function_code=255",),
        detections=(),
        misses=(payload,),
        validated=(payload,),
    )

    rendered = render_lab_check_markdown(report, payload)

    assert "<img" not in rendered
    assert "[open](" not in rendered
    assert chr(10) + "# injected" not in rendered
    assert "\\|" in rendered
    assert "&lt;img" in rendered
    assert markdown_code("a`b") == "`` a`b ``"
