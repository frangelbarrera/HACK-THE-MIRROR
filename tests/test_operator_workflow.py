from __future__ import annotations

import json
from pathlib import Path

from integrations.mcp_server import Workspace
from integrations.operator_authorization import create_approval, initialize, payload_digest
from integrations.operator_policy import load_policy
from integrations.operator_policy import main as policy_main


def _scope() -> dict:
    return {
        "scope_id": "workflow-test",
        "mode": "read-only",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9, 10],
        "max_seconds": 2,
        "max_concurrency": 1,
    }


def _policy(root: Path) -> None:
    source = root / "policy.json"
    source.write_text(json.dumps({
        "schema": "htm.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9, 10],
        "allowed_paths": [str(root)],
        "asset_domains": [],
        "note": "test-only policy",
    }), encoding="utf-8")
    assert policy_main(["--workspace", str(root), "set", str(source)]) == 0


def _signed_scope(root: Path, scope: dict, plan: dict, candidate_id: str) -> dict:
    initialize(root, "correct horse battery")
    candidate = next(item for item in plan["candidates"] if item["candidate_id"] == candidate_id)
    policy = load_policy(root)
    assert policy is not None
    payload = {
        "policy_digest": payload_digest(policy),
        "scope_digest": candidate["scope_digest"],
        "adapter": "network",
        "operation": "discover_endpoints",
        "target": candidate["target"],
        "port": candidate["port"],
        "transport": "tcp-connect",
    }
    token = create_approval(
        root, payload, "correct horse battery", "AUTHORIZE", "AUTHORIZE"
    )
    return dict(scope, authorization_id=token["approval_id"])


def test_planning_only_creates_questions_and_never_accesses_targets(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _scope: (_ for _ in ()).throw(AssertionError("planned")))
    result = workspace.operator_plan_workflow("demo", _scope())
    assert len(result["candidates"]) == 2
    assert all(item["accessed"] is False for item in result["candidates"])
    assert all(item["status"] == "pending" for item in result["questions"])


def test_signed_authorization_is_required_and_single_use(tmp_path):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    scope = _scope()
    plan = workspace.operator_plan_workflow("demo", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "APPROVAL_REQUIRED"
    workspace.operator_decide_workflow("demo", candidate_id, "approve")
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "AUTHORIZATION_REQUIRED"
    authorized_scope = _signed_scope(tmp_path, scope, plan, candidate_id)
    changed = dict(authorized_scope, allowed_ports=[10])
    assert workspace.operator_execute_approved("demo", candidate_id, changed)["error"]["code"] == "APPROVAL_SCOPE_MISMATCH"
    result = workspace.operator_execute_approved("demo", candidate_id, authorized_scope)
    assert result["status"] == "ok"
    assert workspace.operator_execute_approved("demo", candidate_id, authorized_scope)["error"]["code"] == "APPROVAL_ALREADY_CONSUMED"


def test_rejected_objective_never_executes(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _scope: (_ for _ in ()).throw(AssertionError("rejected")))
    scope = _scope()
    plan = workspace.operator_plan_workflow("demo", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    workspace.operator_decide_workflow("demo", candidate_id, "reject", "server excluded by operator")
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "APPROVAL_REJECTED"
