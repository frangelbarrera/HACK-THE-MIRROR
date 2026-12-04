"""Load and strictly validate declarative, bounded scenario graphs."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from engine.agent.conditions import ConditionError, validate_condition
from engine.strict_yaml import load_yaml_text

_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,95}$")
_ROOT_KEYS = {"id", "version", "title", "description", "start", "max_steps", "nodes"}
_NODE_KEYS = {"id", "action", "description", "params", "branches", "default_next", "terminal"}
_BRANCH_KEYS = {"when", "next"}


class ScenarioError(ValueError):
    """Raised when a scenario violates its schema or graph contract."""


@dataclass(frozen=True)
class ScenarioNode:
    id: str
    action: str
    description: str
    params: dict[str, Any]
    branches: tuple[dict[str, Any], ...]
    default_next: str | None
    terminal: bool = False


@dataclass(frozen=True)
class Scenario:
    id: str
    version: int
    title: str
    description: str
    start: str
    max_steps: int
    nodes: dict[str, ScenarioNode]

    def validate_context(self, context: dict[str, Any] | None = None) -> None:
        """Validate all conditions before actions; context is accepted for API compatibility."""
        del context
        for node in self.nodes.values():
            for branch in node.branches:
                try:
                    validate_condition(branch["when"])
                except ConditionError as exc:
                    raise ScenarioError(f"node {node.id}: invalid branch condition: {exc}") from exc


def load_scenario(path: str | Path) -> Scenario:
    """Read YAML with safe_load; reject unknown keys, malformed conditions and bad graphs."""
    source = Path(path)
    try:
        raw = load_yaml_text(source.read_text(encoding="utf-8"), source=str(source))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ScenarioError(f"cannot load scenario {source}: invalid YAML or unreadable file: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScenarioError("scenario root must be a mapping")
    unknown_root = set(raw) - _ROOT_KEYS
    if unknown_root:
        raise ScenarioError(f"unknown scenario fields: {', '.join(sorted(unknown_root))}")
    required = ("id", "version", "title", "description", "start", "nodes")
    missing = [key for key in required if key not in raw]
    if missing:
        raise ScenarioError(f"missing required fields: {', '.join(missing)}")

    scenario_id = raw["id"]
    if not isinstance(scenario_id, str) or not _ID.fullmatch(scenario_id):
        raise ScenarioError("scenario id has invalid characters")
    if type(raw["version"]) is not int or raw["version"] < 1:
        raise ScenarioError("version must be a positive integer")
    for field in ("title", "description"):
        if not isinstance(raw[field], str) or not raw[field].strip():
            raise ScenarioError(f"{field} must be a non-empty string")
    max_steps = raw.get("max_steps", 20)
    if type(max_steps) is not int or not 1 <= max_steps <= 1000:
        raise ScenarioError("max_steps must be an integer between 1 and 1000")

    raw_nodes = raw["nodes"]
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise ScenarioError("nodes must be a non-empty list")
    nodes: dict[str, ScenarioNode] = {}
    for index, item in enumerate(raw_nodes):
        if not isinstance(item, dict):
            raise ScenarioError(f"nodes[{index}] must be a mapping")
        unknown = set(item) - _NODE_KEYS
        if unknown:
            raise ScenarioError(f"nodes[{index}] has unknown fields: {', '.join(sorted(unknown))}")
        for key in ("id", "action", "description"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ScenarioError(f"nodes[{index}] requires non-empty {key}")
        node_id, action = item["id"], item["action"]
        if not _ID.fullmatch(node_id) or not _ID.fullmatch(action):
            raise ScenarioError(f"nodes[{index}] has invalid id or action identifier")
        if node_id in nodes:
            raise ScenarioError(f"duplicate node id: {node_id}")

        params = item.get("params", {})
        branches = item.get("branches", [])
        if not isinstance(params, dict) or not isinstance(branches, list):
            raise ScenarioError(f"node {node_id}: params must be a mapping and branches a list")
        normalized_branches = []
        for branch_index, branch in enumerate(branches):
            if not isinstance(branch, dict) or set(branch) != _BRANCH_KEYS:
                raise ScenarioError(f"node {node_id}: branch {branch_index} requires only when and next")
            if not isinstance(branch["next"], str) or not _ID.fullmatch(branch["next"]):
                raise ScenarioError(f"node {node_id}: branch next must be a valid node id")
            try:
                validate_condition(branch["when"])
            except ConditionError as exc:
                raise ScenarioError(f"node {node_id}: invalid condition: {exc}") from exc
            normalized_branches.append({"when": dict(branch["when"]), "next": branch["next"]})

        default_next = item.get("default_next")
        if default_next is not None and (
            not isinstance(default_next, str) or not _ID.fullmatch(default_next)
        ):
            raise ScenarioError(f"node {node_id}: default_next must be a valid node id or null")
        terminal = item.get("terminal", False)
        if type(terminal) is not bool:
            raise ScenarioError(f"node {node_id}: terminal must be boolean")
        if terminal and (default_next is not None or normalized_branches):
            raise ScenarioError(f"node {node_id}: terminal node cannot have branches or default_next")
        if not terminal and not normalized_branches and default_next is None:
            raise ScenarioError(f"node {node_id}: non-terminal node needs a next path")

        nodes[node_id] = ScenarioNode(
            node_id, action, item["description"], dict(params), tuple(normalized_branches),
            default_next, terminal,
        )

    start = raw["start"]
    if not isinstance(start, str) or start not in nodes:
        raise ScenarioError(f"start references unknown node: {start!r}")
    reverse_edges: dict[str, set[str]] = {node_id: set() for node_id in nodes}
    edges: dict[str, set[str]] = {node_id: set() for node_id in nodes}
    for node in nodes.values():
        targets = [branch["next"] for branch in node.branches]
        if node.default_next is not None:
            targets.append(node.default_next)
        for target in targets:
            if target not in nodes:
                raise ScenarioError(f"node {node.id} references unknown next node: {target}")
            edges[node.id].add(target)
            reverse_edges[target].add(node.id)

    reachable: set[str] = set()
    pending = [start]
    while pending:
        current = pending.pop()
        if current in reachable:
            continue
        reachable.add(current)
        pending.extend(edges[current] - reachable)
    unreachable = set(nodes) - reachable
    if unreachable:
        raise ScenarioError(f"unreachable nodes: {', '.join(sorted(unreachable))}")

    terminal_ids = {node.id for node in nodes.values() if node.terminal}
    if not terminal_ids:
        raise ScenarioError("scenario must declare at least one terminal node")
    can_reach_terminal = set(terminal_ids)
    pending = list(terminal_ids)
    while pending:
        current = pending.pop()
        for previous in reverse_edges[current] - can_reach_terminal:
            can_reach_terminal.add(previous)
            pending.append(previous)
    dead_ends = set(nodes) - can_reach_terminal
    if dead_ends:
        raise ScenarioError("nodes cannot reach a terminal path: " + ", ".join(sorted(dead_ends)))

    return Scenario(scenario_id, raw["version"], raw["title"], raw["description"], start, max_steps, nodes)
