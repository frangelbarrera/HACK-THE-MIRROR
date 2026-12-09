from __future__ import annotations

import base64
import json
import socket
import sqlite3
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event

import pytest

from integrations.policy_broker import (
    APPROVAL_SCHEMA,
    POLICY_SCHEMA,
    PolicyStore,
    _canonical,
    normalize_request,
    policy_digest,
    request_digest,
)
from integrations.policy_enforcer import (
    LEDGER_SCHEMA,
    PolicyEnforcementSimulator,
    ReplayApprovalLedger,
    ReplayLedgerError,
)


def _public_key_text(private_key):
    from cryptography.hazmat.primitives import serialization

    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _policy(public_key: str) -> dict:
    return {
        "schema": POLICY_SCHEMA,
        "policy_id": "replay-lab",
        "version": "1.0.0",
        "default_decision": "deny",
        "rules": [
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
        ],
        "approval_authorities": [
            {"authority_id": "change-board", "public_key": public_key}
        ],
    }


def _approval_request() -> dict:
    return {
        "request_id": "lab-run-01",
        "connector": "network.firewall",
        "operation": "change_rule",
        "target": "lab-fw-01",
        "effect": "change",
        "data_classes": ["configuration"],
        "approval_reference": "CHG-1042",
    }


def _read_request() -> dict:
    return {
        "request_id": "lab-read-01",
        "connector": "os.linux",
        "operation": "read_inventory",
        "target": "lab-linux-01",
        "effect": "read",
        "data_classes": ["inventory"],
    }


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


def _approved_simulator(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    policy = _policy(_public_key_text(private_key))
    request = _approval_request()
    store = PolicyStore(tmp_path)
    store.install(policy, activate=True)
    proof = _signed_approval(policy, request, private_key, now=1000)
    return PolicyEnforcementSimulator(tmp_path), store, request, proof


def test_approval_is_consumed_once_and_persists_across_simulator_instances(tmp_path):
    simulator, _store, request, proof = _approved_simulator(tmp_path)

    first = simulator.simulate(request, approval_attestation=proof, now=1000)
    second = PolicyEnforcementSimulator(tmp_path).simulate(
        request, approval_attestation=proof, now=1000
    )

    assert first["decision"] == "allow"
    assert first["simulation_status"] == "permitted_once_in_simulation"
    assert first["replay_status"] == "consumed"
    assert first["approval_status"] == "consumed_in_simulation"
    assert second["decision"] == "deny"
    assert second["reason_code"] == "APPROVAL_REPLAY_DETECTED"
    assert second["replay_status"] == "rejected"
    for result in (first, second):
        assert result["execution_authority"] is False
        assert result["execution_status"] == "not_performed"
        assert result["would_execute"] is False
        assert "approval-abc-123" not in json.dumps(result)
        assert "CHG-1042" not in json.dumps(result)

    ledger_path = tmp_path / "var" / "policy-enforcer" / "replay.sqlite3"
    assert stat.S_IMODE(ledger_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(ledger_path.parent.stat().st_mode) == 0o700
    ledger_bytes = ledger_path.read_bytes()
    assert b"approval-abc-123" not in ledger_bytes
    assert b"CHG-1042" not in ledger_bytes


def test_allow_without_external_approval_is_simulated_without_ledger(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    store = PolicyStore(tmp_path)
    store.install(_policy(_public_key_text(Ed25519PrivateKey.generate())), activate=True)
    result = PolicyEnforcementSimulator(tmp_path).simulate(_read_request())

    assert result["decision"] == "allow"
    assert result["simulation_status"] == "policy_allow_only"
    assert result["replay_status"] == "not_applicable"
    assert result["execution_status"] == "not_performed"
    assert result["execution_authority"] is False
    assert not (tmp_path / "var" / "policy-enforcer" / "replay.sqlite3").exists()


def test_missing_or_invalid_approval_never_touches_replay_ledger(tmp_path):
    simulator, _store, request, _proof = _approved_simulator(tmp_path)
    pending = simulator.simulate(request, now=1000)
    invalid = simulator.simulate(request, approval_attestation={"bad": "proof"}, now=1000)

    assert pending["decision"] == "approval_required"
    assert pending["replay_status"] == "not_attempted"
    assert invalid["decision"] == "unknown"
    assert invalid["execution_authority"] is False
    assert not (tmp_path / "var" / "policy-enforcer" / "replay.sqlite3").exists()


def test_kill_switch_blocks_without_consuming_approval(tmp_path):
    simulator, store, request, proof = _approved_simulator(tmp_path)
    store.set_kill_switch(True)

    blocked = simulator.simulate(request, approval_attestation=proof, now=1000)
    assert blocked["decision"] == "deny"
    assert blocked["reason_code"] == "KILL_SWITCH_ACTIVE"
    assert blocked["replay_status"] == "not_attempted"
    assert not (tmp_path / "var" / "policy-enforcer" / "replay.sqlite3").exists()

    store.set_kill_switch(False)
    permitted = simulator.simulate(request, approval_attestation=proof, now=1000)
    assert permitted["decision"] == "allow"
    assert permitted["replay_status"] == "consumed"


def test_replay_store_failure_is_unknown_and_never_permission(tmp_path):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    directory = tmp_path / "var" / "policy-enforcer"
    directory.mkdir(parents=True)
    database = directory / "replay.sqlite3"
    database.write_bytes(b"not-a-sqlite-database")

    result = simulator.simulate(request, approval_attestation=proof, now=1000)
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "REPLAY_LEDGER_INVALID"
    assert result["simulation_status"] == "fail_closed"
    assert result["execution_authority"] is False
    assert database.read_bytes() == b"not-a-sqlite-database"


def test_symlinked_replay_store_is_rejected(tmp_path):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    directory = tmp_path / "var" / "policy-enforcer"
    directory.mkdir(parents=True)
    outside = tmp_path / "outside.sqlite3"
    outside.write_bytes(b"untouched")
    (directory / "replay.sqlite3").symlink_to(outside)

    result = simulator.simulate(request, approval_attestation=proof, now=1000)
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "REPLAY_LEDGER_UNAVAILABLE"
    assert outside.read_bytes() == b"untouched"


def test_replay_store_without_compound_unique_key_is_rejected(tmp_path):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    simulator.ledger.prepare()
    connection = sqlite3.connect(simulator.ledger.path)
    try:
        connection.execute("DROP TABLE consumed_approvals")
        connection.execute(
            "CREATE TABLE consumed_approvals ("
            "authority_digest TEXT NOT NULL, "
            "approval_id_digest TEXT NOT NULL, "
            "request_digest TEXT NOT NULL, "
            "policy_digest TEXT NOT NULL, "
            "consumed_at INTEGER NOT NULL)"
        )
        connection.commit()
    finally:
        connection.close()

    result = simulator.simulate(request, approval_attestation=proof, now=1000)
    assert result["decision"] == "unknown"
    assert result["reason_code"] == "REPLAY_LEDGER_INVALID"
    assert result["execution_authority"] is False


def test_concurrent_simulations_consume_approval_only_once(tmp_path):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    simulator.ledger.prepare()
    contenders = 8
    barrier = Barrier(contenders)

    def attempt():
        barrier.wait(timeout=5)
        return simulator.simulate(request, approval_attestation=proof, now=1000)

    with ThreadPoolExecutor(max_workers=contenders) as pool:
        results = list(pool.map(lambda _index: attempt(), range(contenders)))

    assert sum(result["decision"] == "allow" for result in results) == 1
    assert sum(result["reason_code"] == "APPROVAL_REPLAY_DETECTED" for result in results) == contenders - 1
    assert all(result["execution_authority"] is False for result in results)
    assert all(result["execution_status"] == "not_performed" for result in results)


def test_replay_ledger_enforces_capacity_and_persistent_schema(tmp_path):
    ledger = ReplayApprovalLedger(tmp_path, max_entries=1)
    assert ledger.consume(
        authority_id="change-board",
        approval_id_digest="a" * 64,
        request_digest="b" * 64,
        policy_digest="c" * 64,
        consumed_at=1000,
    )
    assert ledger.prepare() == LEDGER_SCHEMA
    with pytest.raises(ReplayLedgerError) as error:
        ledger.consume(
            authority_id="change-board",
            approval_id_digest="d" * 64,
            request_digest="b" * 64,
            policy_digest="c" * 64,
            consumed_at=1001,
        )
    assert error.value.code == "REPLAY_LEDGER_CAPACITY"


@pytest.mark.parametrize(
    ("crash_point", "first_post_restart_consume"),
    (("before_commit", True), ("after_commit", False)),
)
def test_ledger_recovers_after_process_crash(tmp_path, crash_point, first_post_restart_consume):
    ledger = ReplayApprovalLedger(tmp_path)
    ledger.prepare()
    crash_script = r"""
import os
import sys
from integrations.policy_enforcer import ReplayApprovalLedger

ledger = ReplayApprovalLedger(sys.argv[1])
connect = ledger._connect
crash_point = sys.argv[2]

class CrashConnection:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, parameters=()):
        cursor = self.connection.execute(statement, parameters)
        normalized = " ".join(statement.split()).upper()
        if crash_point == "before_commit" and normalized.startswith(
            "INSERT OR IGNORE INTO CONSUMED_APPROVALS"
        ):
            os._exit(73)
        if crash_point == "after_commit" and normalized == "COMMIT":
            os._exit(73)
        return cursor

    def close(self):
        self.connection.close()

ledger._connect = lambda: CrashConnection(connect())
ledger.consume(
    authority_id="change-board",
    approval_id_digest="a" * 64,
    request_digest="b" * 64,
    policy_digest="c" * 64,
    consumed_at=1000,
)
"""
    process = subprocess.run(  # noqa: S603 controlled Python test child, fixed argv and no shell
        [sys.executable, "-c", crash_script, str(tmp_path), crash_point],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        check=False,
        timeout=10,
    )

    assert process.returncode == 73
    first = ledger.consume(
        authority_id="change-board",
        approval_id_digest="a" * 64,
        request_digest="b" * 64,
        policy_digest="c" * 64,
        consumed_at=1001,
    )
    assert first is first_post_restart_consume
    assert not ledger.consume(
        authority_id="change-board",
        approval_id_digest="a" * 64,
        request_digest="b" * 64,
        policy_digest="c" * 64,
        consumed_at=1002,
    )


@pytest.mark.parametrize("state_change", ("activate", "kill_switch"))
def test_policy_state_change_waits_for_approval_consumption(
    tmp_path, monkeypatch, state_change
):
    simulator, store, request, proof = _approved_simulator(tmp_path)
    active_policy, _digest = store.load_active()
    policy_v2 = _policy(active_policy["approval_authorities"][0]["public_key"])
    policy_v2["version"] = "1.1.0"
    if state_change == "activate":
        store.install(policy_v2)

    consuming = Event()
    continue_consumption = Event()
    activation_started = Event()
    state_change_done = Event()
    original_consume = simulator.ledger.consume

    def pause_before_insert(**kwargs):
        consuming.set()
        if not continue_consumption.wait(timeout=5):
            raise TimeoutError("test did not release the simulated consumption")
        return original_consume(**kwargs)

    def change_state():
        activation_started.set()
        if state_change == "activate":
            store.activate("replay-lab", "1.1.0")
        else:
            store.set_kill_switch(True)
        state_change_done.set()

    monkeypatch.setattr(simulator.ledger, "consume", pause_before_insert)
    with ThreadPoolExecutor(max_workers=2) as pool:
        simulation_future = pool.submit(
            simulator.simulate, request, approval_attestation=proof, now=1000
        )
        assert consuming.wait(timeout=5)
        transition_future = pool.submit(change_state)
        try:
            assert activation_started.wait(timeout=5)
            assert not state_change_done.wait(timeout=0.1)
        finally:
            continue_consumption.set()
        result = simulation_future.result(timeout=5)
        transition_future.result(timeout=5)

    assert result["decision"] == "allow"
    assert result["replay_status"] == "consumed"
    assert state_change_done.is_set()
    if state_change == "activate":
        assert store.load_active()[0]["version"] == "1.1.0"
    else:
        assert store.kill_switch_state() == "on"


def test_policy_change_between_evaluation_and_consumption_fails_closed(tmp_path, monkeypatch):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    original = PolicyStore.load_active
    calls = 0

    def changed_digest(store):
        nonlocal calls
        policy, digest = original(store)
        calls += 1
        if store is simulator.store:
            return policy, "0" * 64
        return policy, digest

    monkeypatch.setattr(PolicyStore, "load_active", changed_digest)
    result = simulator.simulate(request, approval_attestation=proof, now=1000)

    assert result["decision"] == "unknown"
    assert result["reason_code"] == "POLICY_CHANGED_DURING_SIMULATION"
    assert result["replay_status"] == "not_attempted"
    assert not (tmp_path / "var" / "policy-enforcer" / "replay.sqlite3").exists()
    assert calls >= 2


def test_approval_expiring_before_consumption_fails_closed(tmp_path, monkeypatch):
    simulator, _store, request, proof = _approved_simulator(tmp_path)
    original = simulator.gateway.evaluate
    calls = 0

    def expire_before_consumption(request_payload, **kwargs):
        nonlocal calls
        calls += 1
        kwargs["now"] = 1000 if calls == 1 else 1200
        return original(request_payload, **kwargs)

    monkeypatch.setattr(simulator.gateway, "evaluate", expire_before_consumption)
    result = simulator.simulate(request, approval_attestation=proof, now=1000)

    assert result["decision"] == "unknown"
    assert result["reason_code"] == "EXTERNAL_APPROVAL_EXPIRED_OR_INVALID"
    assert result["replay_status"] == "not_attempted"
    assert not (tmp_path / "var" / "policy-enforcer" / "replay.sqlite3").exists()
    assert calls == 2


def test_simulation_does_not_open_sockets_and_audit_is_redacted(tmp_path, monkeypatch):
    from integrations.operator_audit import OperatorAuditLog

    simulator, _store, request, proof = _approved_simulator(tmp_path)
    simulator.audit = OperatorAuditLog(tmp_path)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("simulation attempted network access")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    result = simulator.simulate(request, approval_attestation=proof, now=1000)

    assert result["decision"] == "allow"
    assert result["would_execute"] is False
    audit_text = (tmp_path / "var" / "audit" / "mcp-operator-audit.jsonl").read_text()
    assert "approval-abc-123" not in audit_text
    assert "CHG-1042" not in audit_text
    assert result["request_digest"] in audit_text


def test_invalid_ledger_inputs_are_rejected(tmp_path):
    ledger = ReplayApprovalLedger(tmp_path)
    with pytest.raises(ReplayLedgerError) as error:
        ledger.consume(
            authority_id="bad token",
            approval_id_digest="a" * 64,
            request_digest="b" * 64,
            policy_digest="c" * 64,
            consumed_at=1000,
        )
    assert error.value.code == "REPLAY_LEDGER_INPUT_INVALID"
