# Intelligence connectors: interface, operations and limitations

Status: implemented for the three initial sources  
Interface: `intel.connectors` (contract, transport, cache, registry)  
Registry: `knowledge/intelligence/sources.yaml` (schema v2, see
`SOURCES_CONTRACT.md`)  
Tests: `tests/test_intel_transport.py`, `tests/test_intel_connector_common.py`,
`tests/test_intel_connectors.py` (all offline; fixtures under
`tests/fixtures/intel_connectors/`)

## Architecture

```
SourceQuery ──> IntelligenceConnector.execute() ──> ConnectorResponse
                       │              │                    │
                       │              │                    ├─ records (normalized)
              validated v2         shared                ├─ Provenance
              source contract      SafeTransport          ├─ FreshnessState
                       │        (allowlist, SSRF          ├─ cache_state
                       │         pinning, caps)           ├─ coverage note
                       └────> BoundedTTLCache              └─ typed error or None
```

- **One interface**: every source is queried through
  `IntelligenceConnector.execute(SourceQuery) -> ConnectorResponse`. The
  response always carries provenance (source id, organization, concrete URL,
  retrieval timestamp, response version, authority class, license,
  limitations), a freshness state, a cache state and — on failure — a typed
  error payload. Provider failures never raise at callers.
- **One network core**: `SafeTransport` is the only module that touches the
  network. Hosts, paths, methods, content types, size caps, timeouts, retries,
  pacing, circuit breakers and concurrency bounds are all derived from each
  source's registry contract; a connector cannot become a generic HTTP client,
  and URLs coming from documents or model output cannot widen the allowlist.
  Rate pacing runs before **every** network attempt — retries included — and
  each concurrent caller reserves its own per-host interval slot, so parallel
  queries never share one interval. When a retry cannot be spaced inside the
  local pacing bound (a host like the CISA feed whose interval exceeds the
  bound), the provider failure that triggered the retry is surfaced instead
  of being masked by a local rate refusal — and it still counts as a
  failure for the per-host circuit breaker, so a host failing through that
  path opens its circuit like any other.
- **One bounded cache**: `BoundedTTLCache` stores validated raw bodies keyed
  by source, operation and canonical parameters. Cached hits replay through
  the same normalization as live answers, so a stale hit is reported as
  `stale` — never silently as fresh. An entry past the contract's
  `stale_after_seconds` is expired: it is never served (not even as stale),
  is invalidated on sight, and the connector re-queries.
- **One registry**: `load_default_registry()` builds connectors only for
  sources whose v2 contract is validated and `status: operational`. A source
  without a contract, a non-operational source, or an operational contract
  without a factory fails with a typed `ConnectorRegistryError`. Adding a
  source is a registry entry plus a factory — the core never changes.

```python
from intel.connectors import load_default_registry, SourceQuery

registry = load_default_registry()
connector = registry.get("NVD")            # or "CISA-KEV", "FIRST-EPSS"
response = connector.execute(SourceQuery(
    source_id="NVD", operation="get_cve_by_id", params={"cveId": "CVE-2026-1234"}))
if response.ok:
    print(response.records, response.provenance.url, response.freshness.value)
else:
    print(response.error["error"], response.error["message"])
```

## Registered operations (2026-11-24)

| Source | Operation | Parameters | Bound | Notes |
| --- | --- | --- | --- | --- |
| `NVD` | `get_cve_by_id` | `cveId` (CVE-YYYY-NNNN) | 1 record | Optional `NVD_API_KEY` env var sent as `apiKey` header; never logged or stored |
| `CISA-KEV` | `get_catalog` | — | ≤ 5000 entries (`max_records` tightens) | Full public feed, cache TTL 24 h |
| `CISA-KEV` | `lookup_cve` | `cveId` | 1 record | Membership filter over the cached catalog |
| `FIRST-EPSS` | `get_scores_by_cve` | `cve` (one id or ≤ 50 ids; ≤ 2000 chars) | ≤ 50 records | Lookup-only per the provider's usage guidance |

## Error codes (closed set)

`INVALID_QUERY`, `PARAMETER_VALIDATION`, `UNSUPPORTED_OPERATION`,
`NOT_FOUND`, `RATE_LIMITED`, `PROVIDER_UNAVAILABLE`, `PROVIDER_HTTP_ERROR`,
`TIMEOUT`, `RESPONSE_TOO_LARGE`, `UNSUPPORTED_CONTENT_TYPE`,
`MALFORMED_RESPONSE`, `DESTINATION_CHANGED`, `HOST_NOT_ALLOWED`,
`PRIVATE_ADDRESS_BLOCKED`, `CIRCUIT_OPEN`, `LOCAL_RATE_LIMITED`,
`QUERY_BUDGET_EXCEEDED`.

## Freshness and semantics

`fresh`, `stale`, `unavailable`, `not_found`, `unknown`, `conflicting` are
distinct states with distinct meanings:

- `not_found` — the source **answered** and the record is absent. It is never
  "not vulnerable": the NVD connector's not-found message states that records
  can be rejected or awaiting analysis, and the KEV connector's message states
  that absence from KEV is not evidence of no exploitation.
- `unavailable` — the source could not be consulted (network, rate limit,
  circuit open, malformed response). It is never "no information exists".
- `stale` — a cached answer served past its TTL but within the contract's
  `stale_after_seconds`; callers can refuse it with `allow_stale=False`.
  Past `stale_after_seconds` the entry is **expired**: not a servable state,
  never relabeled stale, invalidated and re-queried.
- `conflicting` — preserved for consumers (#367/#369): when two sources
  disagree, the disagreement must be surfaced, never silently resolved by
  picking the newest value.

Provenance fields (`published`, `modified`, `response_version`,
`retrieved_at`) come from the provider's response envelope (NVD `timestamp`,
KEV `catalogVersion`, EPSS `date`) — never from assumptions.

## Response validation (fail-closed)

A valid empty answer and a malformed response are never conflated, and an
incoherent response never becomes data or a cache entry:

- **CISA-KEV**: the envelope must carry a non-empty `vulnerabilities` array
  whose `count` agrees with the received entries, and every entry must be an
  object with a valid `cveID`. A missing, mistyped or empty array, a count
  mismatch or an invalid entry is `MALFORMED_RESPONSE` — never a successful
  empty catalog and never `not_found`. The live feed itself was CDN-blocked
  (403) from the development environment, so this behavior is pinned by
  fixtures.
- **NVD**: the envelope must follow the official `cve_api_json_2.0` schema
  (verified live 2026-11-25): `resultsPerPage`, `startIndex`,
  `totalResults`, `format`, `version`, `timestamp` and `vulnerabilities`
  are all required with their documented types — the live API sends every
  one of them on empty answers too, so a missing field (an empty object
  `{}` included) is `MALFORMED_RESPONSE`, never a successful empty answer.
  `timestamp` must be a real ISO-8601 date-time (the schema types it
  `date-time`; the live API sends extended ISO-8601 without a timezone
  offset, and that is exactly what the validator accepts — no stricter
  convention is invented), and `format`/`version` must be the values the
  live CVE API 2.0 sends (`NVD_CVE` / `2.0`; the schema types them as
  plain strings without an enum, so the contract values come from the
  provider itself). Counters are checked with pagination semantics:
  `totalResults` counts the whole result set and `resultsPerPage`
  represents the received page, so no general equality is imposed between
  them — but a page cannot carry more records than either the total or
  its own page size, and because this single-id lookup never paginates,
  its specific conditions apply: the page must start at the first record
  and the whole result set must be on it (an empty page must mean a zero
  total; an empty array with a positive `totalResults` is malformed, not
  `not_found`). The valid no-match answer is the full envelope with an
  empty array and zero counts (`not_found`, with the explicit caveat that
  NVD absence proves nothing). Each returned CVE object is validated
  before the shared normalizer runs: the official `cve_item` definition
  requires `id`, `published`, `lastModified`, `references` (each entry
  carrying a `url`) and `descriptions` (at least one `{lang, value}`
  entry), and the structures the normalizer walks (`metrics` with its
  CVSS arrays and `configurations` → `nodes` → `cpeMatch` → `criteria`)
  must be present and correctly typed when the provider sends them — a
  malformed record is `MALFORMED_RESPONSE`, never an untyped exception,
  never a silently empty description or CPE list, and never cached.
  Items that are not objects carrying a `cve` object, or records that do
  not match the requested `cveId`, are `MALFORMED_RESPONSE` and are never
  cached.
- **FIRST-EPSS**: the documented envelope is validated first (verified
  live 2026-11-25): `status` must be `OK`, `status-code` 200, and
  `version`/`access` strings with integer `total`/`offset`/`limit`
  counters; a bare `{"data": []}` without metadata is malformed, while a
  real empty answer keeps the full envelope with `total: 0` and is a valid
  `not_found` (with the caveat that an absent score is not evidence of
  absence). This lookup never paginates, so `offset` must be 0 and
  `total` must match the data length exactly — a mismatch means truncated
  or invented rows and is malformed. Every data entry must carry a
  well-formed cve id belonging to the requested set, without duplicates,
  with finite `epss`/`percentile` values inside [0, 1]. Scores for ids
  that were never requested, invalid formats, duplicate ids, non-finite
  values or out-of-range values are `MALFORMED_RESPONSE` and are never
  cached.

## Offline behavior and degradation

The connectors make no network access at import time and the tests run fully
offline. When a provider is unreachable, the response is a typed error with
the source's known limitations in `coverage`; the caller continues with local
knowledge and can report exactly which enrichment was not performed. EPSS
scores are predictive probabilities, never confirmation of exploitation; KEV
membership is a prioritization signal; NVD enrichment does not replace vendor
advisories. These limitations travel with every response.

## Relationship to the existing runtime

The pre-existing `intel/nvd_index` surface (remote lookups, bulk sync, local
SQLite index, MCP tools) is unchanged and keeps working: the NVD connector
reuses its response normalizer (`intel.nvd_index.remote._to_record`), so both
surfaces emit the same record shape. `intel/nvd_index/sync.py` remains the
bulk/download path for the local offline index, while the connector is the
bounded on-demand path. New intelligence consumers should use
`intel.connectors`; wiring the MCP tool surface and the multi-agent
specialists to this interface is the explicitly pending integration point
(see the reconciliation document's checklist) — it must reuse this interface
rather than add per-specialist provider clients.

## Verification

Local, network-free and reproducible:

```
python -m pytest tests/test_intel_transport.py tests/test_intel_connector_common.py \
    tests/test_intel_connectors.py -q
```

Optional live read-only smoke (not required by the suite, never in CI):
`registry.get("FIRST-EPSS").execute(...)` — each connector's behavior against
the live providers was verified manually on 2026-11-24 (NVD 200 with the
documented envelope; EPSS 200 with scores; the CISA feed was CDN-blocked from
the development environment with 403 and therefore only exercised through
fixtures and its documented typed-degradation path).
