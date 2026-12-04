"""Safe YAML parser that rejects duplicate mapping keys."""
from __future__ import annotations

from typing import Any

import yaml


class _UniqueKeySafeLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(None, None, "expected a mapping node", node.start_mark)
        self.flatten_mapping(node)
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in mapping
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping", node.start_mark,
                    "found an unhashable mapping key", key_node.start_mark,
                ) from exc
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping", node.start_mark,
                    f"duplicate key {key!r}", key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_yaml_text(text: str, *, source: str = "<string>") -> Any:
    """Parse YAML safely and reject duplicate keys with source-aware errors.

    Deeply nested input raises ``RecursionError`` from the parser (a plain
    ``RuntimeError``); it is normalized to ``ValueError`` so every caller's
    existing error handling rejects hostile documents cleanly instead of
    crashing the ingesting process.
    """
    try:
        return yaml.load(text, Loader=_UniqueKeySafeLoader)  # noqa: S506 - _UniqueKeySafeLoader subclasses yaml.SafeLoader; only adds duplicate-key rejection, no arbitrary object construction
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"{source}: {exc}") from exc
