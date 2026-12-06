# Offline MCP inventory, snapshots and drift comparison

HACK-THE-MIRROR's workspace MCP server can inspect an operator-supplied MCP inventory document without connecting to the declared MCP server or invoking any discovered tool. These tools analyze metadata only; they do not determine whether a server is trustworthy or safe.

## Registered tools

- `list_mcp_inventory` reads a bounded JSON inventory beneath the configured workspace and returns one page from a selected collection (`servers`, `tools`, `prompts`, `resources`, `dependencies`, or `permissions`). The default page is 25 entries; the maximum is 100.
- `create_mcp_snapshot` returns a canonical `htm.mcp-snapshot/1` document from an inventory. It does not write files.
- `get_mcp_snapshot` reads and verifies a snapshot file beneath the workspace.
- `diff_mcp_snapshots` compares a current snapshot with an optional baseline. A missing baseline returns `UNKNOWN`; invalid input returns `INCOMPLETE`.

All file paths are constrained to regular files beneath the workspace root, and input/output size limits are enforced. The tool layer does not open sockets, contact declared endpoints, execute tools, or write snapshots. The returned snapshot can be retained by the operator using their normal local artifact-handling workflow before it is supplied to `get_mcp_snapshot` or `diff_mcp_snapshots`.

## Inventory contract

The canonical contract is [`htm.mcp-inventory/1`](../schemas/htm.mcp-inventory-1.schema.json). An input document has this general shape:

```json
{
  "schema": "htm.mcp-inventory/1",
  "source_label": "local-review",
  "generated_at": "2026-12-06T15:00:00Z",
  "servers": [
    {
      "server_id": "example-server",
      "name": "Example server",
      "transport": "stdio",
      "endpoint_ref": "local executable reference",
      "auth_scopes": [],
      "declared_capabilities": ["tools"]
    }
  ],
  "tools": [],
  "prompts": [],
  "resources": [],
  "dependencies": [],
  "permissions": [],
  "limitations": []
}
```

The parser rejects duplicate JSON keys, non-finite numbers, unknown contract fields, dangling server references, invalid timestamps, excessive nesting, oversized files and unsupported schema versions. Endpoint and resource URI references are represented as SHA-256 digests to preserve comparison capability without returning connection destinations or credentials. Text values are subject to bounded secret-pattern redaction. Hashes are comparison-integrity aids, not proof of origin or authenticity.

## Snapshot and diff semantics

The snapshot contract is [`htm.mcp-snapshot/1`](../schemas/htm.mcp-snapshot-1.schema.json). It carries canonicalized records, the inventory reference, a canonicalization version, a content fingerprint and an explicit integrity statement. A snapshot is rejected if its embedded records are not canonical or its fingerprints do not match.

The diff contract is [`htm.mcp-diff/1`](../schemas/htm.mcp-diff-1.schema.json). Each change has a stable identifier, a SHA-256 evidence reference, before/after digests where applicable, a field path, a conservative risk class and status `UNKNOWN`. Changes indicate metadata drift, not malicious intent. A no-change comparison is not a safety verdict. Missing baselines and invalid/corrupt snapshots never produce `SAFE`.

A diff calls out changes to tool descriptions and schemas, declared permissions/scopes, endpoint references, transports, dependencies and other normalized metadata. Records are compared by stable IDs, and output order is deterministic.

## Limitations

The inventory is supplied by the operator and is not cryptographically authenticated. This first vertical does not discover a live server, verify an endpoint, evaluate an MCP policy, inspect runtime behavior, or execute a security fixture benchmark. An inventory may be incomplete or stale; declared metadata is not proof of effective runtime permissions or behavior. Retain provenance and review source integrity separately.
