from __future__ import annotations

import json

from engine.assessment_manifest import add_report_integrity, build_assessment_manifest, fingerprint_inputs
from scripts.verify_assessment_manifest import main


def _manifest_for(twin_path):
    return build_assessment_manifest(
        fingerprint_inputs([("simulation_twin", twin_path)]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
    )


def test_manifest_verifier_accepts_embedded_assessment_report(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    report = tmp_path / "assessment-report.json"
    manifest = _manifest_for(twin)
    report_document = add_report_integrity({
        "status": "completed",
        "assessment_manifest": manifest,
        "detection_correlation": {"status": "confirmed"},
    })
    report.write_text(json.dumps(report_document), encoding="utf-8")

    result = main([str(report), "--twin", str(twin)])

    output = json.loads(capsys.readouterr().out)
    assert result == 0
    assert output["status"] == "PASS"
    assert output["manifest_sha256"] == manifest["manifest_sha256"]
    assert output["report_integrity"] == "PASS"
    assert output["verified_input_count"] == 1
    assert output["verified_inputs"][0]["role"] == "simulation_twin"


def test_manifest_verifier_accepts_standalone_manifest(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    manifest_path = tmp_path / "manifest.json"
    manifest = _manifest_for(twin)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    result = main([str(manifest_path), "--twin", str(twin)])

    output = json.loads(capsys.readouterr().out)
    assert result == 0
    assert output["status"] == "PASS"


def test_manifest_verifier_rejects_changed_input(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(_manifest_for(twin)), encoding="utf-8")
    twin.write_bytes(b"simulation: false\n")

    result = main([str(manifest_path), "--twin", str(twin)])

    assert result == 1
    assert "does not match the assessment manifest" in capsys.readouterr().err


def test_manifest_verifier_requires_every_declared_input(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    telemetry = tmp_path / "events.jsonl"
    telemetry.write_bytes(b'{"event":"request"}\n')
    manifest = build_assessment_manifest(
        fingerprint_inputs([
            ("simulation_twin", twin),
            ("offline_telemetry", telemetry),
        ]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=True,
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    result = main([str(manifest_path), "--twin", str(twin)])

    assert result == 1
    assert "missing input paths for roles: offline_telemetry" in capsys.readouterr().err


def test_manifest_verifier_rejects_duplicate_json_keys(tmp_path, capsys):
    artifact = tmp_path / "manifest.json"
    artifact.write_text('{"schema":"wrong","schema":"wrong"}', encoding="utf-8")

    result = main([str(artifact), "--twin", str(tmp_path / "unused.yaml")])

    assert result == 1
    assert "duplicate JSON object key" in capsys.readouterr().err


def test_manifest_verifier_rejects_symlink_artifact(tmp_path, capsys):
    source = tmp_path / "manifest.json"
    source.write_text("{}", encoding="utf-8")
    link = tmp_path / "manifest-link.json"
    link.symlink_to(source)

    result = main([str(link), "--twin", str(tmp_path / "unused.yaml")])

    assert result == 1
    assert "must not be a symbolic link" in capsys.readouterr().err



def test_manifest_verifier_rejects_modified_report_body(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\\n")
    report = tmp_path / "assessment-report.json"
    manifest = _manifest_for(twin)
    report_document = add_report_integrity({
        "status": "completed",
        "assessment_manifest": manifest,
        "detection_correlation": {"status": "confirmed"},
    })
    report_document["detection_correlation"]["status"] = "not_observed"
    report.write_text(json.dumps(report_document), encoding="utf-8")

    result = main([str(report), "--twin", str(twin)])

    assert result == 1
    assert "assessment report digest mismatch" in capsys.readouterr().err


def test_manifest_verifier_marks_legacy_report_without_report_digest(tmp_path, capsys):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\\n")
    report = tmp_path / "legacy-report.json"
    manifest = _manifest_for(twin)
    report.write_text(
        json.dumps({"status": "completed", "assessment_manifest": manifest}),
        encoding="utf-8",
    )

    result = main([str(report), "--twin", str(twin)])

    output = json.loads(capsys.readouterr().out)
    assert result == 0
    assert output["status"] == "PASS"
    assert output["report_integrity"] == "NOT_PRESENT"
