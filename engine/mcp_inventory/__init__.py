"""Offline MCP inventory, snapshot and semantic-diff primitives."""
from engine.mcp_inventory.core import (
    CANONICALIZATION_VERSION,
    INVENTORY_SCHEMA,
    MAX_DOCUMENT_BYTES,
    SNAPSHOT_SCHEMA,
    McpInventoryError,
    create_snapshot,
    inventory_fingerprint,
    load_inventory_file,
    load_snapshot_file,
    normalize_inventory,
    parse_inventory_text,
    parse_snapshot_text,
    validate_snapshot,
)
from engine.mcp_inventory.diff import diff_snapshot_text, diff_snapshots

__all__ = [
    "CANONICALIZATION_VERSION", "INVENTORY_SCHEMA", "MAX_DOCUMENT_BYTES",
    "McpInventoryError", "SNAPSHOT_SCHEMA", "create_snapshot",
    "diff_snapshot_text", "diff_snapshots", "inventory_fingerprint",
    "load_inventory_file", "load_snapshot_file", "normalize_inventory",
    "parse_inventory_text", "parse_snapshot_text", "validate_snapshot",
]
