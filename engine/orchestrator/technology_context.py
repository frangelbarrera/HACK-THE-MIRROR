"""Build minimal, read-only taxonomy context from explicit synthetic-twin tags."""

from __future__ import annotations

from engine.kb import KnowledgeBase, TechnologyDomain
from twin.models import DigitalTwin

_MAX_CONTEXT_DOMAINS = 12


class TechnologyContextError(ValueError):
    """Raised when explicit twin taxonomy labels cannot be resolved safely."""


def _declared_domain_ids(twin: DigitalTwin) -> list[str]:
    return sorted({
        domain_id
        for asset in twin.assets.values()
        for domain_id in asset.technology_domain_ids
    })


def _resolve_domains(
    declared_ids: list[str], kb: KnowledgeBase
) -> dict[str, TechnologyDomain]:
    selected: dict[str, TechnologyDomain] = {}
    for domain_id in declared_ids:
        domain = kb.technology_domains.get(domain_id)
        if domain is None:
            raise TechnologyContextError("a declared technology domain is not in the catalog")
        _add_ancestors(domain, kb, selected)
    if len(selected) > _MAX_CONTEXT_DOMAINS:
        raise TechnologyContextError("the declared domains exceed the context limit")
    return selected


def _add_ancestors(
    domain: TechnologyDomain,
    kb: KnowledgeBase,
    selected: dict[str, TechnologyDomain],
) -> None:
    current: TechnologyDomain | None = domain
    visited: set[str] = set()
    while current is not None:
        if current.id in visited:
            raise TechnologyContextError("the technology-domain hierarchy is invalid")
        visited.add(current.id)
        selected[current.id] = current
        if current.parent_id:
            parent = kb.technology_domains.get(current.parent_id)
            if parent is None:
                raise TechnologyContextError("the technology-domain hierarchy is invalid")
            current = parent
        else:
            current = None


def _domain_depth(
    domain: TechnologyDomain, selected: dict[str, TechnologyDomain]
) -> int:
    level = 0
    current = domain
    while current.parent_id:
        parent = selected.get(current.parent_id)
        if parent is None:
            raise TechnologyContextError("the technology-domain hierarchy is invalid")
        current = parent
        level += 1
    return level


def _context_entry(domain: TechnologyDomain) -> dict[str, str | list[str] | None]:
    return {
        "id": domain.id,
        "parent_id": domain.parent_id,
        "name": domain.name,
        "scope": domain.scope,
        "source_ids": list(domain.source_ids),
        "basis": "explicit_simulation_twin_declaration",
        "applicability": "not_established",
    }


def build_technology_context(
    twin: DigitalTwin, kb: KnowledgeBase
) -> list[dict[str, str | list[str] | None]]:
    """Return known labels and their ancestors without exposing asset identity."""
    declared_ids = _declared_domain_ids(twin)
    if not declared_ids:
        return []
    if len(declared_ids) > _MAX_CONTEXT_DOMAINS:
        raise TechnologyContextError("too many explicitly declared technology domains")
    selected = _resolve_domains(declared_ids, kb)
    ordered = sorted(selected.values(), key=lambda item: (_domain_depth(item, selected), item.id))
    return [_context_entry(domain) for domain in ordered]
