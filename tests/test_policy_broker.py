from __future__ import annotations

import base64
import json
import socket

import pytest

from integrations.logical_gateway import LogicalGateway
from integrations.policy_broker import (
    APPROVAL_SCHEMA,
    POLICY_SCHEMA,
    PolicyBrokerError,
    PolicyStore,
    _canonical,
    evaluate_policy,
    normalize_request,
    policy_digest,
    request_digest,
    validate_policy,
)


def _public_key_text(private_key):
    from cryptography.hazmat.primitives import serialization

    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _policy(public_key: str | None = None, *, version: str = "1.0.0") -> dict:
    if public_key is None:
        public_key = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii")
    authorities = [{"authority_id": "change-board", "public_key": public_key}]
    rules = [
        {
            "id": "linux-inventory",
            "connector": "os.linux",
            "operation": "read_inventory",
            "target": "lab-linux-01",
            "effect": "read",
            "risk": "low",
            "data_classes": ["inventory"],
            "decision": "allow",
        },
        {
            "id": "windows-patch",
            "connector": "os.windows",
            "operation": "stage_patch",
            "target": "lab-win-01",
            "effect": "change",
            "risk": "high",
            "data_classes": ["configuration"],
            "decision": "approval_required",
            "approval_authority": "change-board",
        },
        {
            "id": "postgres-health",
            "connector": "database.postgresql",
            "operation": "read_health_metadata",
            "target": "lab-db-01",
            "effect": "read",
            "risk": "moderate",
            "data_classes": ["operational"],
            "decision": "allow",
        },
        {
            "id": "switch-config",
            "connector": "network.switch",
            "operation": "read_config_metadata",
            "target": "lab-switch-01",
            "effect": "read",
            "risk": "moderate",
            "data_classes": ["configuration"],
            "decision": "allow",
        },
        {
            "id": "ot-diagnostics",
            "connector": "ot.controller",
            "operation": "read_diagnostic_metadata",
            "target": "lab-plc-01",
            "effect": "read",
            "risk": "safety_critical",
            "data_classes": ["operational"],
            "decision": "approval_required",
            "approval_authority": "change-board",
        },
        {
            "id": "firewall-change",
            "connector": "network.firewall",
            "operation": "change_rule",
            "target": "lab-fw-01",
            "effect": "change",
            "risk": "high",
            "data_classes": ["configuration"],
            "decision": "approval_required",
            "approval_authority": "change-board",
        },
        {
            "id": "secrets-deny",
            "connector": "database.postgresql",
            "operation": "read_credentials",
            "target": "lab-db-01",
            "effect": "read",
            "risk": "high",
            "data_classes": ["credential"],
            "decision": "deny",
        },
    ]
    return {
        "schema": POLICY_SCHEMA,
        "policy_id": "lab-policy",
        "version": version,
        "default_decision": "deny",
        "rules": rules,
        "approval_authorities": authorities,
    }


def _request(
    connector: str = "os.linux",
    operation: str = "read_inventory",
    target: str = "lab-linux-01",
    effect: str = "read",
    data_classes: list[str] | None = None,
    approval_reference: str | None = None,
) -> dict:
    request = {
        "request_id": "lab-run-01",
        "connector": connector,
        "operation": operation,
        "target": target,
        "effect": effect,
        "data_classes": data_classes or ["inventory"],
    }
    if approval_reference is not None:
        request["approval_reference"] = approval_reference
    return request


def _signed_approval(policy: dict, request: dict, private_key, *, now: int = 1000) -> dict:
    normalized = normalize_request(request)
    body = {
        "schema": APPROVAL_SCHEMA,
        "approval_id": "approval-abc-123",
        "authority_id": "change-board",
        "reference": normalized["approval_reference"],
        "decision": "approved",
        "issued_at": now - 10,
        "expires_at": now + 120,
        "request_digest": request_digest(normalized),
        "policy_digest": policy_digest(policy),
    }
    signature = private_key.sign(_canonical(body))
    return {**body, "signature": base64.urlsafe_b64encode(signature).decode("ascii")}


def _install(store: PolicyStore, policy: dict) -> None:
    store.install(policy, activate=True)


def test_policy_version_is_immutable_and_active_version_is_explicit(tmp_path):
    store = PolicyStore(tmp_path)
    policy = _policy()
    installed = store.install(policy)
    assert installed["version"] == "1.0.0"
    assert store.kill_switch_state() == "off"
    assert store.evaluate(_request())["decision"] == "unknown"

    store.activate("lab-policy", "1.0.0")
    loaded, digest = store.load_active()
    assert loaded["version"] == "1.0.0"
    assert digest == policy_digest(policy)

    changed = _policy(version="1.0.0")
    changed["rules"] = changed["rules"][:-1]
    with pytest.raises(PolicyBrokerError) as error:
        store.install(changed)
    assert error.value.code == "POLICY_VERSION_IMMUTABLE"

    newer = _policy(version="1.1.0")
    store.install(newer)
    assert store.load_active()[0]["version"] == "1.0.0"
    store.activate("lab-policy", "1.1.0")
    assert store.load_active()[0]["version"] == "1.1.0"


def test_active_policy_digest_tampering_fails_closed(tmp_path):
    store = PolicyStore(tmp_path)
    _install(store, _policy())
    active_path = store.root / "active.json"
    active = json.loads(active_path.read_text())
    active["digest"] = "0" * 64
    active_path.write_text(json.dumps(active))
    result = store.evaluate(_request())
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "ACTIVE_POLICY_DIGEST_MISMATCH"
    assert result["execution_authority"] is False


def test_default_deny_and_explicit_deny_precedence():
    policy = _policy()
    unknown = _request("network.switch", "delete_vlan", "lab-switch-01", "change", ["configuration"])
    assert evaluate_policy(policy, unknown)["decision"] == "deny"
    assert evaluate_policy(policy, unknown)["reason_code"] == "NO_MATCHING_RULE"

    denied = _request(
        "database.postgresql", "read_credentials", "lab-db-01", "read", ["credential"]
    )
    result = evaluate_policy(policy, denied)
    assert result["decision"] == "deny"
    assert result["reason_code"] == "EXPLICIT_DENY_RULE"

    conflict = {
        **policy,
        "rules": policy["rules"] + [{
            "id": "also-deny-linux",
            "connector": "os.linux",
            "operation": "read_inventory",
            "target": "lab-linux-01",
            "effect": "read",
            "risk": "low",
            "data_classes": ["inventory"],
            "decision": "deny",
        }],
    }
    assert evaluate_policy(conflict, _request())["decision"] == "deny"


def test_requests_are_metadata_only_and_unknown_fields_do_not_echo_secrets():
    gateway_request = _request()
    gateway_request["arguments"] = {"password": "secret-value-not-for-output"}
    result = evaluate_policy(_policy(), gateway_request)
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "REQUEST_INVALID"
    assert "secret-value-not-for-output" not in json.dumps(result)
    assert result["execution_status"] == "not_performed"


def test_oversized_request_metadata_is_rejected_before_evaluation():
    request = _request()
    request["untrusted_extra"] = "x" * (16 * 1024)
    with pytest.raises(PolicyBrokerError) as error:
        normalize_request(request)
    assert error.value.code == "REQUEST_INVALID"


def test_policy_validation_rejects_direct_allow_for_write_or_critical_risk():
    policy = _policy()
    write_rule = {
        "id": "unsafe-write",
        "connector": "network.firewall",
        "operation": "change_rule",
        "target": "lab-fw-01",
        "effect": "change",
        "risk": "high",
        "data_classes": ["configuration"],
        "decision": "allow",
    }
    policy["rules"].append(write_rule)
    with pytest.raises(PolicyBrokerError) as error:
        validate_policy(policy)
    assert error.value.code == "POLICY_DOCUMENT_INVALID"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda policy: policy.update(version="release-1"),
        lambda policy: policy.update(default_decision="allow"),
        lambda policy: policy.update(approval_authorities=[]),
    ],
)
def test_policy_header_and_authority_validation_fail_closed(mutate):
    policy = _policy()
    mutate(policy)
    with pytest.raises(PolicyBrokerError) as error:
        validate_policy(policy)
    assert error.value.code == "POLICY_DOCUMENT_INVALID"


def test_policy_rejects_invalid_authority_and_approval_rule():
    policy = _policy()
    policy["approval_authorities"][0]["public_key"] = base64.urlsafe_b64encode(b"short").decode()
    with pytest.raises(PolicyBrokerError, match="key or identifier"):
        validate_policy(policy)

    policy = _policy()
    policy["rules"][1]["approval_authority"] = "unconfigured-board"
    with pytest.raises(PolicyBrokerError, match="configured authority"):
        validate_policy(policy)


def test_kill_switch_denies_every_decision_and_is_fail_closed(tmp_path):
    store = PolicyStore(tmp_path)
    _install(store, _policy())
    assert store.set_kill_switch(True) == "on"
    result = store.evaluate(_request())
    assert result["decision"] == "deny"
    assert result["reason_code"] == "KILL_SWITCH_ACTIVE"
    assert store.set_kill_switch(False) == "off"
    assert store.evaluate(_request())["decision"] == "allow"

    switch_path = store.root / "KILL_SWITCH"
    switch_path.mkdir()
    assert store.kill_switch_state() == "on"
    assert store.evaluate(_request())["decision"] == "deny"


def test_external_reference_alone_never_satisfies_approval():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _request(
        "network.firewall", "change_rule", "lab-fw-01", "change", ["configuration"], "CHG-1042"
    )
    result = evaluate_policy(policy, request, now=1000)
    assert result["decision"] == "approval_required"
    assert result["reason_code"] == "EXTERNAL_APPROVAL_REQUIRED"
    assert result["approval_reference_digest"]
    assert "CHG-1042" not in json.dumps(result)


def test_signed_external_approval_is_bound_to_request_and_policy():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _request(
        "network.firewall", "change_rule", "lab-fw-01", "change", ["configuration"], "CHG-1042"
    )
    proof = _signed_approval(policy, request, private_key, now=1000)
    first = evaluate_policy(policy, request, approval_attestation=proof, now=1000)
    second = evaluate_policy(policy, request, approval_attestation=proof, now=1000)
    assert first == second
    assert first["decision"] == "allow"
    assert first["reason_code"] == "POLICY_AND_EXTERNAL_APPROVAL_VERIFIED"
    assert first["approval_status"] == "verified"
    assert len(first["approval_id_digest"]) == 64
    assert "approval-abc-123" not in json.dumps(first)
    assert first["execution_authority"] is False
    assert first["execution_status"] == "not_performed"

    changed_request = {**request, "request_id": "lab-run-02"}
    mismatch = evaluate_policy(policy, changed_request, approval_attestation=proof, now=1000)
    assert mismatch["decision"] == "unknown"
    assert mismatch["reason_code"] == "EXTERNAL_APPROVAL_BINDING_MISMATCH"

    changed_policy = _policy(_public_key_text(private_key), version="1.1.0")
    changed_policy_result = evaluate_policy(
        changed_policy, request, approval_attestation=proof, now=1000
    )
    assert changed_policy_result["decision"] == "unknown"
    assert changed_policy_result["reason_code"] == "EXTERNAL_APPROVAL_BINDING_MISMATCH"


def test_expired_or_tampered_external_approval_is_unknown():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _request(
        "network.firewall", "change_rule", "lab-fw-01", "change", ["configuration"], "CHG-1042"
    )
    proof = _signed_approval(policy, request, private_key, now=1000)
    expired = evaluate_policy(policy, request, approval_attestation=proof, now=2000)
    assert expired["decision"] == "unknown"
    assert expired["reason_code"] == "EXTERNAL_APPROVAL_EXPIRED_OR_INVALID"

    tampered = {**proof, "decision": "rejected"}
    invalid = evaluate_policy(policy, request, approval_attestation=tampered, now=1000)
    assert invalid["decision"] == "unknown"
    assert invalid["reason_code"] == "EXTERNAL_APPROVAL_NOT_APPROVED"


def test_external_approval_rejects_bad_signature_reference_and_size():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _request(
        "network.firewall", "change_rule", "lab-fw-01", "change", ["configuration"], "CHG-1042"
    )
    proof = _signed_approval(policy, request, private_key, now=1000)

    bad_signature = {**proof, "signature": base64.urlsafe_b64encode(bytes(64)).decode()}
    result = evaluate_policy(policy, request, approval_attestation=bad_signature, now=1000)
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "EXTERNAL_APPROVAL_SIGNATURE_INVALID"

    wrong_reference = {**proof, "reference": "CHG-OTHER"}
    result = evaluate_policy(policy, request, approval_attestation=wrong_reference, now=1000)
    assert result["reason_code"] == "EXTERNAL_APPROVAL_REFERENCE_MISMATCH"

    oversized = {**proof, "extra": "x" * (16 * 1024)}
    result = evaluate_policy(policy, request, approval_attestation=oversized, now=1000)
    assert result["reason_code"] == "EXTERNAL_APPROVAL_INVALID"


def test_simulated_technology_matrix_and_no_network_calls(tmp_path, monkeypatch):
    store = PolicyStore(tmp_path)
    _install(store, _policy())
    gateway = LogicalGateway(tmp_path)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("logical gateway attempted network access")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    cases = [
        (_request("os.linux", "read_inventory", "lab-linux-01", "read", ["inventory"]), "allow"),
        (_request("database.postgresql", "read_health_metadata", "lab-db-01", "read", ["operational"]), "allow"),
        (_request("network.switch", "read_config_metadata", "lab-switch-01", "read", ["configuration"]), "allow"),
        (_request("os.windows", "stage_patch", "lab-win-01", "change", ["configuration"], "CHG-77"), "approval_required"),
        (_request("ot.controller", "read_diagnostic_metadata", "lab-plc-01", "read", ["operational"], "SAFETY-9"), "approval_required"),
        (_request("cloud.tenant", "read_secrets", "lab-cloud-01", "read", ["credential"]), "deny"),
    ]
    for request, expected in cases:
        result = gateway.evaluate(request, now=1000)
        assert result["decision"] == expected
        assert result["execution_status"] == "not_performed"
        assert result["execution_authority"] is False


def test_gateway_returns_unknown_when_policy_is_missing_or_storage_is_invalid(tmp_path):
    gateway = LogicalGateway(tmp_path)
    missing = gateway.evaluate(_request())
    assert missing["decision"] == "unknown"
    assert missing["execution_authority"] is False

    store = PolicyStore(tmp_path)
    store.root.mkdir(parents=True)
    (store.root / "active.json").write_text("not-json")
    invalid = gateway.evaluate(_request())
    assert invalid["decision"] == "unknown"
    assert invalid["reason_code"] == "POLICY_DOCUMENT_INVALID"


def test_gateway_audit_contains_only_redacted_bounded_metadata(tmp_path):
    from integrations.operator_audit import OperatorAuditLog

    store = PolicyStore(tmp_path)
    _install(store, _policy())
    audit = OperatorAuditLog(tmp_path)
    gateway = LogicalGateway(tmp_path, audit=audit)
    request = _request()
    request["approval_reference"] = "CASE-556"
    request["note"] = "password=super-secret-value"
    result = gateway.evaluate(request)
    assert result["decision"] == "unknown"
    audit_text = (tmp_path / "var" / "audit" / "mcp-operator-audit.jsonl").read_text()
    assert "super-secret-value" not in audit_text
    assert "CASE-556" not in audit_text
    assert "request_digest" in audit_text


def test_versioned_policy_file_rejects_duplicate_json_keys(tmp_path):
    store = PolicyStore(tmp_path)
    _install(store, _policy())
    policy_path = store._version_path("lab-policy", "1.0.0")
    policy_path.write_text('{"schema":"wrong","schema":"duplicate"}')
    result = store.evaluate(_request())
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "POLICY_DOCUMENT_INVALID"



def test_malformed_policy_and_request_values_fail_closed_without_raising():
    malformed_policy = _policy()
    malformed_policy["rules"][0]["effect"] = []
    policy_result = evaluate_policy(malformed_policy, _request())
    assert policy_result["decision"] == "unknown"
    assert policy_result["reason_code"] == "POLICY_DOCUMENT_INVALID"

    malformed_request = _request()
    malformed_request["effect"] = []
    request_result = evaluate_policy(_policy(), malformed_request)
    assert request_result["decision"] == "unknown"
    assert request_result["reason_code"] == "REQUEST_INVALID"


def test_external_approval_rejects_invalid_evaluation_clock():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _request(
        "network.firewall", "change_rule", "lab-fw-01", "change", ["configuration"], "CHG-1042"
    )
    proof = _signed_approval(policy, request, private_key, now=1000)
    result = evaluate_policy(policy, request, approval_attestation=proof, now="later")
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "EVALUATION_TIME_INVALID"


def test_symlinked_kill_switch_parent_is_unknown(tmp_path):
    (tmp_path / "var").symlink_to(tmp_path / "missing-target")
    store = PolicyStore(tmp_path)
    assert store.kill_switch_state() == "unknown"
    result = store.evaluate(_request())
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "KILL_SWITCH_STATE_UNKNOWN"


def test_gateway_with_nonexistent_workspace_fails_unknown(tmp_path):
    gateway = LogicalGateway(tmp_path / "not-created")
    result = gateway.evaluate(_request())
    assert result["decision"] == "unknown"
    assert result["execution_authority"] is False


def test_gateway_unexpected_evaluator_error_fails_closed(tmp_path, monkeypatch):
    from integrations.logical_gateway import evaluate_operation

    def fail_evaluation(*_args, **_kwargs):
        raise RuntimeError("synthetic storage failure")

    monkeypatch.setattr(PolicyStore, "evaluate", fail_evaluation)
    result = LogicalGateway(tmp_path).evaluate(_request())
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "GATEWAY_EVALUATION_FAILED"
    assert result["execution_status"] == "not_performed"

    convenience_result = evaluate_operation(tmp_path, _request())
    assert convenience_result["decision"] == "unknown"


def test_offline_cli_installs_evaluates_and_honors_kill_switch(tmp_path, capsys):
    from integrations.policy_broker import main

    policy_file = tmp_path / "policy.json"
    request_file = tmp_path / "request.json"
    policy_file.write_text(json.dumps(_policy()))
    request_file.write_text(json.dumps(_request()))

    assert main(["--workspace", str(tmp_path), "install", str(policy_file), "--activate"]) == 0
    assert "lab-policy" in capsys.readouterr().out
    assert main(["--workspace", str(tmp_path), "evaluate", str(request_file)]) == 0
    allowed = json.loads(capsys.readouterr().out)
    assert allowed["decision"] == "allow"
    assert allowed["execution_authority"] is False

    assert main(["--workspace", str(tmp_path), "kill-switch", "on"]) == 0
    assert capsys.readouterr().out.strip() == '"on"'
    assert main(["--workspace", str(tmp_path), "evaluate", str(request_file)]) == 0
    denied = json.loads(capsys.readouterr().out)
    assert denied["decision"] == "deny"
    assert denied["reason_code"] == "KILL_SWITCH_ACTIVE"
