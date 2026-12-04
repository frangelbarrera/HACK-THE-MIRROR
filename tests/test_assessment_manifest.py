from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from engine.assessment_manifest import (
    AssessmentManifestError,
    add_report_integrity,
    build_assessment_manifest,
    fingerprint_input,
    fingerprint_inputs,
    verify_manifest_digest,
    verify_manifest_inputs,
    verify_report_integrity,
)


def test_fingerprint_input_hashes_exact_bytes_without_exposing_full_path(tmp_path):
    path = tmp_path / "private-location" / "twin.yaml"
    path.parent.mkdir()
    raw = b"simulation: true\n"
    path.write_bytes(raw)

    fingerprint = fingerprint_input(path, "simulation_twin")

    assert fingerprint == {
        "role": "simulation_twin",
        "file_name": "twin.yaml",
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    assert str(path.parent) not in str(fingerprint)


def test_fingerprint_inputs_omits_unsupplied_optional_inputs(tmp_path):
    twin = tmp_path / "twin.yaml"
    twin.write_bytes(b"twin")
    rules = tmp_path / "rules.json"
    rules.write_bytes(b'{"version":1,"rules":[]}')

    fingerprints = fingerprint_inputs([
        ("simulation_twin", twin),
        ("offline_telemetry", None),
        ("detection_rules", rules),
    ])

    assert [item["role"] for item in fingerprints] == ["simulation_twin", "detection_rules"]


def test_fingerprint_input_rejects_symbolic_links(tmp_path):
    source = tmp_path / "source.yaml"
    source.write_bytes(b"simulation: true\n")
    link = tmp_path / "linked.yaml"
    link.symlink_to(source)

    with pytest.raises(AssessmentManifestError, match="symbolic link"):
        fingerprint_input(link, "simulation_twin")


def test_assessment_manifest_digest_is_self_consistent_and_timezone_normalized(tmp_path):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    inputs = fingerprint_inputs([("simulation_twin", twin)])
    created = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=-4)))

    manifest = build_assessment_manifest(
        inputs,
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
        generated_at=created,
        git_commit="0123456789abcdef0123456789abcdef01234567",
    )

    assert manifest["generated_at"] == "2026-11-01T16:00:00Z"
    assert manifest["engine"]["git_commit"] == "0123456789abcdef0123456789abcdef01234567"
    assert verify_manifest_digest(manifest) is True


def test_assessment_manifest_rejects_content_tampering(tmp_path):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")
    manifest = build_assessment_manifest(
        fingerprint_inputs([("simulation_twin", twin)]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
    )
    manifest["inputs"][0]["sha256"] = "0" * 64

    with pytest.raises(AssessmentManifestError, match="digest mismatch"):
        verify_manifest_digest(manifest)


def test_assessment_manifest_requires_timezone_aware_timestamp(tmp_path):
    twin = tmp_path / "lab.yaml"
    twin.write_bytes(b"simulation: true\n")

    with pytest.raises(AssessmentManifestError, match="timezone-aware"):
        build_assessment_manifest(
            fingerprint_inputs([("simulation_twin", twin)]),
            protocol="modbus-tcp",
            telemetry_format="normalized-jsonl",
            telemetry_supplied=False,
            generated_at=datetime(2026, 11, 1, 12, 0, 0),
        )



def test_verify_manifest_inputs_compares_exact_bytes_and_allows_relocated_names(tmp_path):
    original_twin = tmp_path / "original-twin.yaml"
    original_twin.write_bytes(b"simulation: true\\n")
    telemetry = tmp_path / "events.jsonl"
    telemetry.write_bytes(b'{"event":"request"}\\n')
    manifest = build_assessment_manifest(
        fingerprint_inputs([
            ("simulation_twin", original_twin),
            ("offline_telemetry", telemetry),
        ]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=True,
    )
    relocated_twin = tmp_path / "copied-twin.yaml"
    relocated_twin.write_bytes(original_twin.read_bytes())

    verified = verify_manifest_inputs(manifest, {
        "simulation_twin": relocated_twin,
        "offline_telemetry": telemetry,
    })

    assert [item["role"] for item in verified] == ["simulation_twin", "offline_telemetry"]
    assert all(item["status"] == "PASS" for item in verified)
    assert verified[0]["file_name_matches"] is False


def test_verify_manifest_inputs_rejects_changed_bytes(tmp_path):
    twin = tmp_path / "twin.yaml"
    twin.write_bytes(b"simulation: true\\n")
    manifest = build_assessment_manifest(
        fingerprint_inputs([("simulation_twin", twin)]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
    )
    twin.write_bytes(b"simulation: false\\n")

    with pytest.raises(AssessmentManifestError, match="does not match"):
        verify_manifest_inputs(manifest, {"simulation_twin": twin})


def test_verify_manifest_inputs_requires_exact_role_mapping(tmp_path):
    twin = tmp_path / "twin.yaml"
    twin.write_bytes(b"simulation: true\\n")
    telemetry = tmp_path / "events.jsonl"
    telemetry.write_bytes(b'{"event":"request"}\\n')
    manifest = build_assessment_manifest(
        fingerprint_inputs([
            ("simulation_twin", twin),
            ("offline_telemetry", telemetry),
        ]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=True,
    )

    with pytest.raises(AssessmentManifestError, match="missing input paths"):
        verify_manifest_inputs(manifest, {"simulation_twin": twin})
    with pytest.raises(AssessmentManifestError, match="unexpected input paths"):
        verify_manifest_inputs(manifest, {
            "simulation_twin": twin,
            "offline_telemetry": telemetry,
            "detection_rules": twin,
        })


def test_verify_manifest_inputs_rejects_unknown_and_duplicate_roles(tmp_path):
    twin = tmp_path / "twin.yaml"
    twin.write_bytes(b"simulation: true\\n")
    manifest = build_assessment_manifest(
        fingerprint_inputs([("simulation_twin", twin)]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
    )
    manifest["inputs"].append(dict(manifest["inputs"][0], role="unknown"))
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    manifest["manifest_sha256"] = hashlib.sha256(
        json.dumps(
            unsigned, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    with pytest.raises(AssessmentManifestError, match="unsupported input role"):
        verify_manifest_inputs(manifest, {"simulation_twin": twin})



def test_verify_manifest_inputs_rejects_duplicate_roles(tmp_path):
    twin = tmp_path / "twin.yaml"
    twin.write_bytes(b"simulation: true\\n")
    manifest = build_assessment_manifest(
        fingerprint_inputs([("simulation_twin", twin)]),
        protocol="modbus-tcp",
        telemetry_format="normalized-jsonl",
        telemetry_supplied=False,
    )
    manifest["inputs"].append(dict(manifest["inputs"][0]))
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    manifest["manifest_sha256"] = hashlib.sha256(
        json.dumps(
            unsigned, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()

    with pytest.raises(AssessmentManifestError, match="duplicate input roles"):
        verify_manifest_inputs(manifest, {"simulation_twin": twin})



def test_assessment_report_integrity_is_self_consistent():
    report = add_report_integrity({
        "status": "completed",
        "findings": [{"id": "finding-1", "severity": "low"}],
        "assessment_manifest": {"manifest_sha256": "a" * 64},
    })

    assert verify_report_integrity(report) is True
    assert report["assessment_report_integrity"]["algorithm"] == "sha256"
    assert report["assessment_report_integrity"]["canonicalization"] == (
        "json-utf8-sorted-keys-compact-v1"
    )


def test_assessment_report_integrity_detects_body_modification():
    report = add_report_integrity({
        "status": "completed",
        "findings": [{"id": "finding-1", "severity": "low"}],
    })
    report["findings"][0]["severity"] = "critical"

    with pytest.raises(AssessmentManifestError, match="report digest mismatch"):
        verify_report_integrity(report)


def test_assessment_report_integrity_rejects_modified_integrity_metadata():
    report = add_report_integrity({"status": "completed"})
    report["assessment_report_integrity"]["canonicalization"] = "unknown"

    with pytest.raises(AssessmentManifestError, match="unsupported integrity algorithm"):
        verify_report_integrity(report)


def test_assessment_report_integrity_rejects_double_sealing():
    report = add_report_integrity({"status": "completed"})

    with pytest.raises(AssessmentManifestError, match="already contains"):
        add_report_integrity(report)
