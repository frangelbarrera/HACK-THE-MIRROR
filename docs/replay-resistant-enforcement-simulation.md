# Replay-Resistant Enforcement Simulation

## Scope and safety boundary

This module is a local simulation of a separate policy enforcement point. It re-evaluates bounded operation metadata against the active Policy Broker policy, verifies any required external Ed25519 approval, and models atomic single-use consumption in a local replay ledger. It is not connected to MCP handlers, connector adapters, target systems, or approval services. It accepts no execution callback and never dispatches a request.

Every result reports `execution_authority: false`, `execution_status: not_performed`, and `would_execute: false`. A first-use `allow` means only that the simulation recorded one verified approval as consumed and modeled a one-time permit. It does not authorize or perform an operation.

## Simulation flow

1. Normalize and re-evaluate the request through the existing Logical Gateway; caller-supplied decision envelopes are not accepted.
2. Continue only for `allow` with `approval_status: verified`. A policy-only low-risk read may return `allow` with `simulation_status: policy_allow_only`; no approval is recorded in that case.
3. For an approval-backed result, acquire the policy-state lock and re-evaluate the policy and approval immediately before consumption. An expired approval, changed policy binding, active kill switch, or unavailable state fails closed without creating a replay record.
4. Insert a unique `(authority digest, approval ID digest)` record under a SQLite `BEGIN IMMEDIATE` transaction. Concurrent attempts serialize at the database and only one can insert the key. A later attempt returns `deny` with `APPROVAL_REPLAY_DETECTED`, including when the ledger is at capacity.
5. Return a redacted result with no operation execution, forwarding, or execution authority.

## Replay ledger

The ledger is stored at `var/policy-enforcer/replay.sqlite3` within the local workspace. The dedicated directory is owner-only (`0700`) and the database is owner-only (`0600`). The file is checked for symlinks, non-regular files, and hard-link aliases. SQLite uses rollback-journal mode and `synchronous=FULL`; the schema and primary-key columns are validated on every use. An absent database is initialized once, while a damaged, empty-but-existing, or unsupported database is not silently recreated. An interrupted transaction is recovered by SQLite on the next open: an insert before commit is rolled back, while a committed insert remains consumed after process exit.

Policy activation and kill-switch changes use an owner-only inter-process lock at `var/policy-broker/state.lock`. The simulator holds that same lock from its final state check through the ledger commit. Calls through `PolicyStore.activate` and `PolicyStore.set_kill_switch` therefore serialize with approval consumption.

The ledger stores digests for the approval ID, authority, request, and policy, plus a consumption timestamp. It does not store the approval reference or raw approval ID. Entries are retained; there is no automatic pruning. At 10,000 entries the simulator fails closed rather than evicting replay history. Corrupt, unsafe, unavailable, or full storage produces `unknown`, never `allow`.

Example local use:

```python
from integrations.policy_enforcer import PolicyEnforcementSimulator

simulator = PolicyEnforcementSimulator("./workspace")
result = simulator.simulate(request_metadata, approval_attestation=external_proof)
```

The API is intended for controlled local tests. `now` is an optional deterministic test clock; normal callers should omit it. Tests use temporary workspaces, generated signing keys, synthetic requests, blocked socket calls, and concurrent attempts; they do not contact real systems.

## Limitations and production prerequisites

This prototype demonstrates transaction-level replay resistance in a local file-backed store. It does not protect the workspace owner from deliberate deletion or rollback of the ledger, establish trustworthy system time, provide a hardware-backed key, or bind consumption atomically to a live side effect. The state lock coordinates cooperating `PolicyStore` calls; direct edits to workspace files bypass it. A production point would still need coordinated policy updates and action execution.

Before any live handler is connected, this design needs an independently reviewed durable replay service or equivalent tamper-resistant storage, atomic single-use consumption coupled to the side effect, trusted time and identity, race-safe policy activation, crash/recovery semantics, durable and tamper-evident audit, request scope narrowing, and concurrency tests against the actual adapter contract. This simulation is not a sandbox, proxy, or production authorization service.
