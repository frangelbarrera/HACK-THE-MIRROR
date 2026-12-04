"""Offline connector tests for NVD, CISA KEV and FIRST EPSS.

No network access: the transport is the harness fake from the transport
tests, response bodies are fixtures modeled on the real envelopes, and the
NVD_API_KEY environment variable is set to a marker value to prove it is
transmitted as a header and never leaked into any error payload or record.
The suite pins: parameter validation, provenance and freshness, the shared
normalization shape (NVD reuses intel.nvd_index.remote._to_record), cache
replay (fresh and stale, never silently fresh), typed provider failures,
not_found semantics that never claim 'not vulnerable', bounded batches and
malformed responses failing closed without caching.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from intel.connectors import (
    BUILTIN_FACTORIES,
    BoundedTTLCache,
    ConnectorRegistryError,
    FreshnessState,
    SourceQuery,
    load_default_registry,
)
from intel.connectors.contract import (
    MALFORMED_RESPONSE,
    NOT_FOUND,
    PARAMETER_VALIDATION,
    PROVIDER_UNAVAILABLE,
    RATE_LIMITED,
    UNSUPPORTED_OPERATION,
)
from intel.connectors.transport import TransportError

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "intel_connectors"
TEST_API_KEY = "test-only-nvd-key-0000000000000000"


class FakeResponse:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body

    def read(self, size: int = -1) -> bytes:
        chunk = self.body if size < 0 else self.body[:size]
        self.body = self.body[len(chunk):]
        return chunk


class FakeConnection:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = 0

    def request(self, method: str, target: str,
                headers: dict[str, str] | None = None) -> None:
        self.requests.append((method, target, dict(headers or {})))

    def getresponse(self) -> Any:
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    def close(self) -> None:
        self.closed += 1


class ConnectorHarness:
    """A connector registry whose transport is fully fake."""

    def __init__(self) -> None:
        self.pending: list[Any] = []
        self.request_log: list[tuple[str, str, dict[str, str]]] = []
        from intel.connectors.registry import host_policy_from_contract
        from intel.connectors.transport import SafeTransport
        from knowledge.source_contract import load_source_registry

        def factory(host: str, timeout: float) -> FakeConnection:
            outcome = self.pending.pop(0)
            connection = FakeConnection(outcome)
            self.current = connection
            return connection

        source_registry = load_source_registry(
            ROOT / "knowledge" / "intelligence" / "sources.yaml")
        policies = {}
        for entry in source_registry.sources:
            if isinstance(entry, dict) and isinstance(entry.get("contract"), dict) \
                    and entry["contract"].get("status") == "operational":
                policy = host_policy_from_contract(entry)
                policies[policy.host] = policy
        self.now = 1000.0
        self.current = FakeConnection(FakeResponse(200, {}, b"{}"))
        self.cache = BoundedTTLCache()
        self.registry = load_default_registry(transport=SafeTransport(
            policies, clock=lambda: self.now, sleeper=self._advance_clock,
            connection_factory=factory), cache=self.cache)

    def _advance_clock(self, seconds: float) -> None:
        """The fake clock moves forward while the transport "sleeps" its
        pacing waits, so attempts spaced by pacing observe later times."""
        self.now += seconds

    def queue(self, status: int, body: bytes,
              content_type: str = "application/json") -> None:
        self.pending.append(FakeResponse(
            status, {"Content-Type": content_type}, body))

    def queue_error(self, error: TransportError) -> None:
        self.pending.append(error)

    def get(self, source_id: str) -> Any:
        return self.registry.get(source_id)

    def note_request(self) -> None:
        self.request_log.extend(self.current.requests)
        self.current.requests.clear()

    def query(self, source_id: str, operation: str,
              params: dict[str, Any], **kwargs: Any) -> Any:
        response = self.get(source_id).execute(
            SourceQuery(source_id=source_id, operation=operation,
                        params=params, **kwargs))
        self.note_request()
        return response


def _json_response(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload).encode("utf-8")


def _nvd_cve(cve_id: str = "CVE-2026-1234") -> dict[str, Any]:
    return {
        "id": cve_id,
        "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-01-02T00:00:00.000",
        "references": [{"url": "https://example.com/advisory/CVE-2026-1234"}],
        "descriptions": [{"lang": "en", "value": "A test vulnerability."}],
        "metrics": {"cvssMetricV31": [{
            "cvssData": {"baseScore": 9.8,
                         "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            "baseSeverity": "CRITICAL",
        }]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}],
    }


def _nvd_payload(cve_id: str = "CVE-2026-1234") -> dict[str, Any]:
    return {
        "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
        "format": "NVD_CVE", "version": "2.0",
        "timestamp": "2026-11-24T00:04:38.797",
        "vulnerabilities": [{"cve": _nvd_cve(cve_id)}],
    }


def _kev_payload() -> dict[str, Any]:
    return {
        "title": "CISA Catalog of Vulnerabilities Exploited in the Wild",
        "catalogVersion": "2026.11.23",
        "dateReleased": "2026-11-23",
        "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-1234", "vendorProject": "VendorA",
             "product": "ProductA", "vulnerabilityName": " Vuln A ",
             "dateAdded": "2026-02-01", "dueDate": "2026-02-22",
             "knownRansomwareCampaignUse": "Known", "requiredAction": "Apply updates"},
            {"cveID": "CVE-2026-5678", "vendorProject": "VendorB",
             "product": "ProductB", "vulnerabilityName": "Vuln B",
             "dateAdded": "2026-03-01", "dueDate": "2026-03-22",
             "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Apply updates"},
        ],
    }


def _epss_payload() -> dict[str, Any]:
    return {
        "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
        "total": 2, "offset": 0, "limit": 100,
        "data": [
            {"cve": "CVE-2026-1234", "epss": "0.636300000",
             "percentile": "0.992280000", "date": "2026-11-24"},
            {"cve": "CVE-2026-5678", "epss": "0.002100000",
             "percentile": "0.511000000", "date": "2026-11-24"},
        ],
    }


@pytest.fixture()
def harness() -> ConnectorHarness:
    return ConnectorHarness()


@pytest.fixture()
def nvd_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("NVD_API_KEY", TEST_API_KEY)
    return TEST_API_KEY


# --------------------------------------------------------------------- NVD
def test_nvd_lookup_returns_runtime_record_shape_with_provenance(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue(200, _json_response(_nvd_payload()))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "cve-2026-1234"})
    assert response.ok
    assert response.freshness is FreshnessState.FRESH
    assert response.cache_state == "miss"
    record = response.records[0]
    # Same normalization shape as the existing MCP surface.
    assert record["cve_id"] == "CVE-2026-1234"
    assert record["cvss_base_score"] == 9.8
    assert record["source"] == "nvd-api-2.0"
    assert json.loads(record["cpes_json"]) == [
        "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]
    provenance = response.provenance
    assert provenance is not None
    assert provenance.source_id == "NVD"
    assert provenance.organization == (
        "National Institute of Standards and Technology")
    assert provenance.url == "https://services.nvd.nist.gov/rest/json/cves/2.0"
    assert provenance.response_version == "2026-11-24T00:04:38.797"
    assert provenance.authority_class == "nvd_enrichment"
    assert provenance.published == "2026-01-01T00:00:00.000"
    assert provenance.license == "unverified"
    assert provenance.limitations
    # The API key traveled as the contract header and nowhere else.
    method, target, headers = harness.request_log[0]
    assert method == "GET"
    assert target == "/rest/json/cves/2.0?cveId=CVE-2026-1234"
    assert headers == {"apiKey": TEST_API_KEY}
    assert TEST_API_KEY not in json.dumps(response.as_dict())


def test_nvd_second_lookup_replays_from_cache_without_network(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue(200, _json_response(_nvd_payload()))
    first = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert first.cache_state == "miss"
    second = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert second.cache_state == "hit_fresh"
    assert second.freshness is FreshnessState.FRESH
    assert second.records == first.records
    assert len(harness.request_log) == 1


def test_nvd_stale_cache_is_labeled_stale_and_can_be_refused(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue(200, _json_response(_nvd_payload()))
    harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.retrieved_monotonic -= 100000  # past ttl, still inside stale_after
    stale = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert stale.cache_state == "hit_stale"
    assert stale.freshness is FreshnessState.STALE
    harness.queue(200, _json_response(_nvd_payload()))
    fresh_only = harness.query(
        "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"}, allow_stale=False)
    assert fresh_only.cache_state == "miss"
    assert fresh_only.freshness is FreshnessState.FRESH


def test_nvd_expired_cache_entry_is_never_served_and_is_invalidated(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review): entries past stale_after_seconds are dead.

    The old code relabeled them stale and served them with allow_stale=True;
    they must instead be a miss: invalidated in the cache and re-queried.
    """
    harness.queue(200, _json_response(_nvd_payload()))
    harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.retrieved_monotonic -= 200000  # past stale_after_seconds (172800)
    # The refetch fails (non-retryable), so nothing is re-stored: if the
    # expired entry had been kept, it would still be in the snapshot.
    harness.queue_error(TransportError(
        RATE_LIMITED, "provider rate limit reached (HTTP 429)", status=429))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None  # not a stale hit with old records
    assert response.error["error"] == RATE_LIMITED
    assert harness.cache.snapshot() == {}  # the expired entry was invalidated


def test_nvd_not_found_is_typed_and_never_cached(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    empty = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
             "format": "NVD_CVE", "version": "2.0",
             "timestamp": "2026-11-25T00:00:00.000",
             "vulnerabilities": []}
    harness.queue(200, _json_response(empty))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-9999"})
    assert response.error is not None
    assert response.error["error"] == NOT_FOUND
    assert response.freshness is FreshnessState.NOT_FOUND
    assert "not evidence" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_provider_failures_are_typed_without_secret_leakage(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue_error(TransportError(
        RATE_LIMITED, "provider rate limit reached (HTTP 429); retry later",
        status=429))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == RATE_LIMITED
    assert response.freshness is FreshnessState.UNAVAILABLE

    # retryable failures are re-attempted up to 1 + max_retries times
    for _ in range(3):
        harness.queue_error(TransportError(
            PROVIDER_UNAVAILABLE, "connection to services.nvd.nist.gov failed",
            retryable=True))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == PROVIDER_UNAVAILABLE
    payload = json.dumps(response.as_dict())
    assert TEST_API_KEY not in payload
    # Degradation carries the known limitations instead of a fabricated result.
    assert "not evidence that a product is not vulnerable" in response.coverage


def test_nvd_malformed_body_fails_closed_without_caching(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue(200, b"not-json{", content_type="application/json")
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_nvd_parameter_validation_rejects_bad_ids_before_network(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "not-a-cve"})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION
    assert harness.request_log == []

    response = harness.query("NVD", "get_cve_by_id", {})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION

    response = harness.query("NVD", "search_cves", {"q": "x"})
    assert response.error is not None
    assert response.error["error"] == UNSUPPORTED_OPERATION


def test_nvd_works_without_an_api_key(
    harness: ConnectorHarness, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    harness.queue(200, _json_response(_nvd_payload()))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.ok
    _method, _target, headers = harness.request_log[0]
    assert headers == {}


# --------------------------------------------------------------------- KEV
def test_kev_lookup_cve_reports_membership_with_provenance(
    harness: ConnectorHarness,
) -> None:
    harness.queue(200, _json_response(_kev_payload()),
                  content_type="application/json")
    response = harness.query("CISA-KEV", "lookup_cve",
                             {"cveId": "CVE-2026-1234"})
    assert response.ok
    assert response.records[0]["cve_id"] == "CVE-2026-1234"
    assert response.records[0]["date_added"] == "2026-02-01"
    assert response.records[0]["vendor_project"] == "VendorA"
    assert response.records[0]["required_action"] == "Apply updates"
    # The catalog value is surfaced as received (pinned behavior: no
    # silent normalization of provider data).
    assert response.records[0]["vulnerability_name"] == " Vuln A "
    provenance = response.provenance
    assert provenance is not None
    assert provenance.response_version == "2026.11.23"
    assert provenance.authority_class == "cisa_csirt_advisory"
    assert "membership signals known exploitation" in response.coverage


def test_kev_lookup_absent_cve_is_not_found_not_not_vulnerable(
    harness: ConnectorHarness,
) -> None:
    harness.queue(200, _json_response(_kev_payload()))
    response = harness.query("CISA-KEV", "lookup_cve", {"cveId": "CVE-2021-0001"})
    assert response.error is not None
    assert response.error["error"] == NOT_FOUND
    assert response.freshness is FreshnessState.NOT_FOUND
    assert "NOT evidence" in response.error["message"]


def test_kev_get_catalog_is_bounded_and_cached(
    harness: ConnectorHarness,
) -> None:
    harness.queue(200, _json_response(_kev_payload()))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.ok
    assert len(response.records) == 2
    bounded = harness.query("CISA-KEV", "get_catalog", {}, max_records=1)
    assert len(bounded.records) == 1
    replay = harness.query("CISA-KEV", "get_catalog", {})
    assert replay.cache_state == "hit_fresh"
    assert [r["cve_id"] for r in replay.records] == [
        "CVE-2026-1234", "CVE-2026-5678"]
    assert len(harness.request_log) == 1


def test_kev_bad_cve_parameter_is_rejected_before_network(
    harness: ConnectorHarness,
) -> None:
    response = harness.query("CISA-KEV", "lookup_cve", {"cveId": "CVE-XX"})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION
    assert harness.request_log == []


def test_kev_missing_vulnerabilities_is_malformed_never_empty_nor_not_found(
    harness: ConnectorHarness,
) -> None:
    """Regression (#366 review): a feed without the vulnerabilities array
    used to surface as a successful empty catalog (get_catalog) and as
    not_found (lookup_cve); it must be MALFORMED_RESPONSE, never cached."""
    payload = _kev_payload()
    del payload["vulnerabilities"]
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert response.freshness is FreshnessState.UNAVAILABLE
    assert harness.cache.snapshot() == {}

    harness.now += 61  # past the 60s client pacing interval for www.cisa.gov
    harness.queue(200, _json_response(payload))
    lookup = harness.query("CISA-KEV", "lookup_cve", {"cveId": "CVE-2026-1234"})
    assert lookup.error is not None
    assert lookup.error["error"] == MALFORMED_RESPONSE
    assert lookup.freshness is FreshnessState.UNAVAILABLE
    assert harness.cache.snapshot() == {}


def test_kev_wrong_type_or_empty_vulnerabilities_is_malformed(
    harness: ConnectorHarness,
) -> None:
    payload = _kev_payload()
    payload["vulnerabilities"] = {"cveID": "CVE-2026-1234"}
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "must be an array" in response.error["message"]
    assert harness.cache.snapshot() == {}

    harness.now += 61  # past the 60s client pacing interval for www.cisa.gov
    empty = _kev_payload()
    empty["vulnerabilities"] = []
    empty["count"] = 0
    harness.queue(200, _json_response(empty))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    # an empty array is never a successful empty catalog
    assert response.records == []
    assert "empty" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_kev_invalid_entries_and_count_mismatch_are_malformed(
    harness: ConnectorHarness,
) -> None:
    payload = _kev_payload()
    payload["vulnerabilities"][1] = "garbage"  # non-object entry
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}

    harness.now += 61
    payload = _kev_payload()
    payload["vulnerabilities"][1]["cveID"] = "KEV-2026-0001"  # not a CVE id
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "invalid cveID" in response.error["message"]
    assert harness.cache.snapshot() == {}

    harness.now += 61
    payload = _kev_payload()
    del payload["vulnerabilities"][1]["cveID"]  # entry without a cveID
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}

    harness.now += 61
    payload = _kev_payload()
    payload["count"] = 3  # disagrees with the two received entries
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "count" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_kev_registry_guard_pins_the_documented_feed_url() -> None:
    entry = {"id": "CISA-KEV",
             "organization": "CISA",
             "contract": {
                 "access": {"base_url": "https://www.cisa.gov/WRONG/path.json",
                            "host": "www.cisa.gov", "method": "json_feed",
                            "read_only": True, "operations": []},
                 "status": "operational", "category": "x", "data_types": ["x"],
                 "security": {}, "usage": {}, "freshness": {}}}
    from intel.connectors.kev import build_kev_connector

    with pytest.raises(ValueError, match="refusing to guess"):
        build_kev_connector(entry, transport=None, cache=None)


# -------------------------------------------------------------------- EPSS
def test_epss_single_and_batch_lookups_with_provenance(
    harness: ConnectorHarness,
) -> None:
    single = dict(_epss_payload())
    single["data"] = single["data"][:1]
    single["total"] = 1
    harness.queue(200, _json_response(single))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert response.ok
    assert response.records == [{
        "cve_id": "CVE-2026-1234", "epss_score": 0.6363,
        "epss_percentile": 0.99228, "epss_date": "2026-11-24"}]
    provenance = response.provenance
    assert provenance is not None
    assert provenance.url == "https://api.first.org/data/v1/epss"
    assert provenance.response_version == "2026-11-24"
    assert provenance.authority_class == "secondary_research"
    assert "never confirmation of exploitation" in response.coverage

    harness.queue(200, _json_response(_epss_payload()))
    batch = harness.query("FIRST-EPSS", "get_scores_by_cve",
                          {"cve": ["CVE-2026-5678", "CVE-2026-1234"]})
    assert batch.ok
    _method, target, _headers = harness.request_log[-1]
    assert target.startswith("/data/v1/epss?cve=")
    requested = set(target.split("cve=")[1].split("%2C"))
    assert requested == {"CVE-2026-1234", "CVE-2026-5678"}
    assert {record["cve_id"] for record in batch.records} == requested


def test_epss_missing_ids_are_reported_not_invented(
    harness: ConnectorHarness,
) -> None:
    payload = _epss_payload()
    payload["data"] = payload["data"][:1]
    payload["total"] = 1
    harness.queue(200, _json_response(payload))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve",
        {"cve": ["CVE-2026-1234", "CVE-2021-0001", "CVE-2021-0002"]})
    assert response.ok
    assert len(response.records) == 1
    assert "no score published for" in response.coverage
    assert "CVE-2021-0001" in response.coverage


def test_epss_empty_response_is_not_found_with_limitation(
    harness: ConnectorHarness,
) -> None:
    harness.queue(200, _json_response({
        "status": "OK", "status-code": 200, "version": "1.0",
        "access": "public", "total": 0, "offset": 0, "limit": 100, "data": []}))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2021-0001"})
    assert response.error is not None
    assert response.error["error"] == NOT_FOUND
    assert response.freshness is FreshnessState.NOT_FOUND
    assert "not evidence of absence" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_batch_limits_are_validated(harness: ConnectorHarness) -> None:
    too_many = [f"CVE-2026-{index:04d}" for index in range(51)]
    response = harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": too_many})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION
    assert "at most 50" in response.error["message"]

    long_ids = [f"CVE-2026-{index:04d}" + "9" * 90 for index in range(30)]
    response = harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": long_ids})
    assert response.error is not None
    assert "2000 characters" in response.error["message"]

    response = harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": []})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION


def test_epss_malformed_scores_fail_closed(harness: ConnectorHarness) -> None:
    payload = _epss_payload()
    payload["data"][0]["epss"] = "not-a-number"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_epss_entry_without_score_fields_is_malformed(
    harness: ConnectorHarness,
) -> None:
    """A data entry without epss/percentile falls into the unparseable
    branch: the response is malformed, never a zero-risk score."""
    payload = dict(_epss_payload())
    payload["data"][0] = {"cve": "CVE-2026-1234", "date": "2026-11-24"}
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_epss_non_array_data_is_malformed(harness: ConnectorHarness) -> None:
    payload = dict(_epss_payload())
    payload["data"] = "nope"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE


# -------------------------------------------------------------- registry
def test_default_registry_instantiates_the_three_connectors() -> None:
    registry = load_default_registry()
    assert set(BUILTIN_FACTORIES) == {"NVD", "CISA-KEV", "FIRST-EPSS"}
    for source_id in registry.operational_source_ids():
        connector = registry.get(source_id)
        assert connector.describe()["read_only"] is True
        assert connector.operations()
    with pytest.raises(ConnectorRegistryError):
        registry.get("CVE-PROJECT")  # documented reference, no contract


def test_connector_fixture_envelopes_match_the_helpers() -> None:
    expected = {
        "nvd_cve_2026_1234.json": _nvd_payload(),
        "cisa_kev_catalog.json": _kev_payload(),
        "first_epss_scores.json": _epss_payload(),
    }
    for name, payload in expected.items():
        fixture = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        assert fixture == payload, name


# ------------------------------------------------- remaining branch coverage
def test_epss_invalid_id_inside_batch_is_rejected(harness: ConnectorHarness) -> None:
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": ["CVE-2026-1234", "bad"]})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION
    assert "BAD" in response.error["message"]


def test_epss_second_lookup_replays_from_cache(harness: ConnectorHarness) -> None:
    single = dict(_epss_payload())
    single["data"] = single["data"][:1]
    single["total"] = 1
    harness.queue(200, _json_response(single))
    first = harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert first.cache_state == "miss"
    second = harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert second.cache_state == "hit_fresh"
    assert second.records == first.records
    assert len(harness.request_log) == 1


def test_epss_expired_cache_entry_is_never_served_and_is_invalidated(
    harness: ConnectorHarness,
) -> None:
    """Regression (#366 review): EPSS scores past stale_after_seconds must
    be a miss (invalidated, re-queried), never a stale hit."""
    single = dict(_epss_payload())
    single["data"] = single["data"][:1]
    single["total"] = 1
    harness.queue(200, _json_response(single))
    harness.query("FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.retrieved_monotonic -= 200000  # past stale_after_seconds (172800)
    harness.queue_error(TransportError(
        RATE_LIMITED, "provider rate limit reached (HTTP 429)", status=429))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None  # not a stale hit with dead scores
    assert response.error["error"] == RATE_LIMITED
    assert harness.cache.snapshot() == {}  # the expired entry was invalidated


def test_epss_provider_failure_and_malformed_body_are_typed(
    harness: ConnectorHarness,
) -> None:
    harness.queue_error(TransportError(
        RATE_LIMITED, "provider rate limit reached (HTTP 429)", status=429))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == RATE_LIMITED
    assert response.freshness is FreshnessState.UNAVAILABLE

    harness.queue(200, b"<html>", content_type="application/json")
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_epss_records_without_date_keep_unknown_version(
    harness: ConnectorHarness,
) -> None:
    payload = {
        "status": "OK", "status-code": 200, "version": "1.0",
        "access": "public", "total": 1, "offset": 0, "limit": 100,
        "data": [{"cve": "CVE-2026-1234", "epss": "0.5",
                  "percentile": "0.5"}]}
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.ok
    assert response.records[0]["epss_date"] is None
    assert response.provenance is not None
    assert response.provenance.response_version is None


def test_epss_non_object_data_entry_is_malformed(harness: ConnectorHarness) -> None:
    payload = dict(_epss_payload())
    payload["data"] = ["nope"]
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE


def test_epss_incoherent_scores_are_malformed_and_not_cached(
    harness: ConnectorHarness,
) -> None:
    """Regression (#366 review): scores for ids that were not requested,
    invalid cve formats and non-finite or out-of-range values used to
    become data; they must be rejected closed and never cached."""
    # a score for an id that was not requested
    payload = _epss_payload()
    payload["data"][1]["cve"] = "CVE-2021-9999"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "was not requested" in response.error["message"]
    assert harness.cache.snapshot() == {}

    # an invalid cve format inside a data entry
    payload = _epss_payload()
    payload["data"][0]["cve"] = "EPSS-2026-1"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "invalid cve id" in response.error["message"]
    assert harness.cache.snapshot() == {}

    # a score outside the [0, 1] probability range
    payload = _epss_payload()
    payload["data"][0]["epss"] = "1.5"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "[0, 1]" in response.error["message"]
    assert harness.cache.snapshot() == {}

    # a percentile outside the [0, 1] range
    payload = _epss_payload()
    payload["data"][0]["percentile"] = "-0.01"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}

    # non-finite values parse as floats and must still be rejected
    payload = _epss_payload()
    payload["data"][0]["epss"] = "NaN"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "non-finite" in response.error["message"]
    assert harness.cache.snapshot() == {}

    payload = _epss_payload()
    payload["data"][0]["percentile"] = "Infinity"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_kev_provider_failure_and_malformed_live_body(harness: ConnectorHarness) -> None:
    # The 60s client pacing interval for www.cisa.gov exceeds the 10s local
    # pacing bound, so a retry cannot be spaced: the retryable provider
    # failure is surfaced after a single attempt.
    harness.queue_error(TransportError(
        PROVIDER_UNAVAILABLE, "connection to www.cisa.gov failed",
        retryable=True))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == PROVIDER_UNAVAILABLE

    harness.now += 61  # past the 60s client pacing interval for www.cisa.gov
    harness.queue(200, b"broken{", content_type="application/json")
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE


def test_kev_corrupt_cached_body_refetches(harness: ConnectorHarness) -> None:
    harness.queue(200, _json_response(_kev_payload()))
    harness.query("CISA-KEV", "get_catalog", {})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.body = b"corrupted{"
    harness.now += 61  # past the 60s client pacing interval for www.cisa.gov
    harness.queue(200, _json_response(_kev_payload()))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.ok
    assert response.cache_state == "miss"
    assert len(response.records) == 2


def test_kev_expired_cache_entry_is_never_served_and_is_invalidated(
    harness: ConnectorHarness,
) -> None:
    """Regression (#366 review): a KEV catalog past stale_after_seconds
    must be a miss (invalidated, re-queried), never a stale hit."""
    harness.queue(200, _json_response(_kev_payload()))
    harness.query("CISA-KEV", "get_catalog", {})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.retrieved_monotonic -= 200000  # past stale_after_seconds (172800)
    harness.now += 61  # past the 60s client pacing interval for www.cisa.gov
    harness.queue_error(TransportError(
        RATE_LIMITED, "provider rate limit reached (HTTP 429)", status=429))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None  # not a stale hit with dead records
    assert response.error["error"] == RATE_LIMITED
    assert harness.cache.snapshot() == {}  # the expired entry was invalidated


def test_nvd_record_without_usable_id_is_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review): a record without a usable id is a
    malformed response (a present-but-unusable item), not a valid empty
    answer, and it is never cached."""
    payload = _nvd_payload()
    payload["vulnerabilities"] = [{"cve": {"descriptions": []}}]
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert response.freshness is FreshnessState.UNAVAILABLE
    assert harness.cache.snapshot() == {}


def test_nvd_payload_without_timestamp_is_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The official cve_api_json_2.0 schema marks timestamp as required
    (verified live 2026-11-25), so an envelope without it is malformed; the
    response version can no longer be 'unknown' for a validated payload."""
    payload = _nvd_payload()
    payload.pop("timestamp")
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "timestamp" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_base_connector_abstract_methods_fail_closed() -> None:
    from intel.connectors.base import ContractConnector

    entry = {
        "id": "BARE-SOURCE", "organization": "Bare", "type": "t",
        "url": "https://bare.example.test/",
        "contract": {
            "schema_version": 2, "status": "operational", "category": "c",
            "data_types": ["x"],
            "access": {"method": "rest_api", "protocol": "https",
                       "host": "bare.example.test",
                       "base_url": "https://bare.example.test/api",
                       "read_only": True, "operations": [
                           {"id": "op", "method": "GET", "path": "/api",
                            "parameters": [], "response_format": "json",
                            "response_schema": "s", "max_results": 1,
                            "normalizer": "x.y"}],
                       "authentication": {"required": False}},
            "security": {"rate_limit": {"provider_documented": False},
                         "client_min_request_interval_seconds": 1,
                         "response_max_bytes": 1024, "timeout_seconds": 5,
                         "max_retries": 0, "max_concurrent_requests": 1,
                         "allowed_content_types": ["application/json"],
                         "redirect_policy": "never_follow",
                         "circuit_breaker": {"failure_threshold": 2,
                                             "cooldown_seconds": 30}},
            "usage": {"license": "unverified", "attribution": "a",
                      "redistribution": "unknown", "automated_access": "unknown",
                      "conditions": "c", "authority_classification": "s",
                      "limitations": ["l"]},
            "freshness": {"update_cadence": "daily",
                          "response_version_field": "v",
                          "cache_ttl_seconds": 60,
                          "stale_after_seconds": 120},
        },
    }
    bare = ContractConnector(entry, transport=None, cache=None)  # type: ignore[arg-type]
    query = SourceQuery(source_id="BARE-SOURCE", operation="op", params={})
    with pytest.raises(NotImplementedError):
        bare._validate_params(query)
    with pytest.raises(NotImplementedError):
        bare._run(query, {})


def test_json_array_body_is_rejected_as_non_object(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    harness.queue(200, b"[1, 2]", content_type="application/json")
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "non-object" in response.error["message"]


def test_nvd_contract_without_key_env_sends_no_headers(
    harness: ConnectorHarness, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    connector = harness.get("NVD")
    monkeypatch.setitem(connector._access, "authentication", {"required": False})
    harness.queue(200, _json_response(_nvd_payload()))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.ok
    _method, _target, headers = harness.request_log[-1]
    assert headers == {}


def test_nvd_vulnerability_item_shapes_fail_closed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review): item shapes that are not objects carrying
    a 'cve' object are malformed (they used to surface as not_found)."""
    payload = _nvd_payload()
    payload["vulnerabilities"] = [{"descriptions": []}]  # dict without a cve object
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "must be an object carrying a 'cve' object" in response.error["message"]
    assert harness.cache.snapshot() == {}

    payload["vulnerabilities"] = ["garbage"]  # non-object entry
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_nvd_missing_array_is_malformed_per_the_official_schema(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The official cve_api_json_2.0 schema marks ``vulnerabilities`` as
    required, and the live API sends it on empty answers too (verified
    2026-11-25: the no-match answer is the full envelope with
    ``vulnerabilities: []``). An envelope without the array does not follow
    the published schema: malformed, never a successful not-found."""
    empty = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
             "format": "NVD_CVE", "version": "2.0",
             "timestamp": "2026-11-25T00:00:00.000"}
    harness.queue(200, _json_response(empty))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-9999"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "vulnerabilities" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_incoherent_envelopes_are_malformed_and_not_cached(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review): envelopes that claim results without an
    array, mistype the array, or answer a different CVE than the one asked
    about are incoherent: malformed, never cached, never served as data."""
    # totalResults claims a result but the array is absent
    payload = _nvd_payload()
    del payload["vulnerabilities"]
    payload["totalResults"] = 1
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "totalResults" in response.error["message"]
    assert harness.cache.snapshot() == {}

    # the array is present but mistyped
    payload = _nvd_payload()
    payload["vulnerabilities"] = {"cve": _nvd_cve()}
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "must be an array" in response.error["message"]
    assert harness.cache.snapshot() == {}

    # the returned record answers a different CVE than the requested one
    payload = _nvd_payload("CVE-2026-5678")
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "do not match the requested id" in response.error["message"]
    assert harness.cache.snapshot() == {}


# ------------------------------------------- review round 2: NVD envelope
def test_nvd_empty_object_payload_is_malformed_not_not_found(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review round 2): ``{}`` used to pass the envelope
    check — no array and no ``totalResults`` read as a coherent empty
    answer — and surfaced as a successful NOT_FOUND. The official
    cve_api_json_2.0 schema requires the full envelope, so ``{}`` is
    malformed and is never cached."""
    harness.queue(200, _json_response({}))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "resultsPerPage" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_missing_required_envelope_fields_are_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Every field the official cve_api_json_2.0 schema marks required is
    checked on its own: resultsPerPage, startIndex, totalResults, format,
    version, timestamp and vulnerabilities (verified live 2026-11-25: the
    API sends all of them, also on empty answers)."""
    for field in ("resultsPerPage", "startIndex", "totalResults",
                  "format", "version", "timestamp", "vulnerabilities"):
        payload = _nvd_payload()
        del payload[field]
        harness.queue(200, _json_response(payload))
        response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}


def test_nvd_wrong_envelope_types_are_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The schema types are enforced: counts must be integers (booleans do
    not count as integers) and format/version/timestamp must be strings."""
    bad_values: dict[str, Any] = {
        "totalResults": "1",
        "resultsPerPage": True,
        "startIndex": 1.5,
        "format": 2,
        "version": None,
        "timestamp": "",
    }
    for field, value in bad_values.items():
        payload = _nvd_payload()
        payload[field] = value
        harness.queue(200, _json_response(payload))
        response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}


def test_nvd_empty_array_with_positive_total_results_is_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (#366 review round 2): ``vulnerabilities: []`` with a
    positive ``totalResults`` used to be classified NOT_FOUND because the
    coherence check only ran when the array was absent. An empty page that
    claims results is incoherent: malformed, never a successful
    not-found."""
    payload = _nvd_payload()
    payload["vulnerabilities"] = []
    payload["resultsPerPage"] = 0
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "totalResults" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_page_larger_than_total_results_is_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Pagination semantics: totalResults counts the whole result set and
    the page carries a slice of it, so no general equality is imposed — but
    a page can never carry more records than the total, and this
    single-id lookup never paginates, so an empty page must mean a zero
    total."""
    payload = _nvd_payload()
    payload["totalResults"] = 0
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "totalResults" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_valid_empty_answer_keeps_the_official_envelope(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The valid no-match answer is the live one (verified 2026-11-25 for
    an id NVD has no record for): the full envelope with an empty array and
    zero counts. It stays a typed NOT_FOUND and is never cached."""
    empty = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
             "format": "NVD_CVE", "version": "2.0",
             "timestamp": "2026-11-25T04:21:22.404", "vulnerabilities": []}
    harness.queue(200, _json_response(empty))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-1999-99999"})
    assert response.error is not None
    assert response.error["error"] == NOT_FOUND
    assert response.freshness is FreshnessState.NOT_FOUND
    assert "not evidence" in response.error["message"]
    assert harness.cache.snapshot() == {}


# ------------------------------------------- review round 2: EPSS envelope
def test_epss_bare_empty_data_is_malformed_not_not_found(
    harness: ConnectorHarness,
) -> None:
    """Regression (#366 review round 2): ``{"data": []}`` used to be
    accepted as a valid empty answer without checking any envelope
    metadata. A real empty answer (verified live 2026-11-25 for an id with
    no score) carries the full envelope with ``total: 0``; a bare array is
    malformed and is never cached."""
    harness.queue(200, _json_response({"data": []}))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2021-0001"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "status" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_incomplete_envelopes_are_malformed(
    harness: ConnectorHarness,
) -> None:
    """Every documented envelope field is required on its own (status,
    status-code, version, access, total, offset, limit), and status must be
    the documented success value 'OK'."""
    single = dict(_epss_payload())
    single["data"] = single["data"][:1]
    single["total"] = 1
    for field in ("status", "status-code", "version", "access",
                  "total", "offset", "limit"):
        payload = dict(single)
        del payload[field]
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}

    payload = dict(single)
    payload["status"] = "ERROR"
    harness.queue(200, _json_response(payload))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "status" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_envelope_types_and_status_code_are_checked(
    harness: ConnectorHarness,
) -> None:
    """Envelope metadata types are enforced (integers, not booleans) and a
    status-code that disagrees with the HTTP layer (the transport already
    rejects HTTP >= 400) is incoherent."""
    bad_values: list[tuple[str, Any]] = [
        ("status-code", 500),
        ("status-code", True),
        ("total", "2"),
        ("offset", 1.5),
        ("limit", None),
    ]
    for field, value in bad_values:
        payload = dict(_epss_payload())
        payload[field] = value
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], (field, value)
        assert harness.cache.snapshot() == {}


def test_epss_total_disagreeing_with_data_is_malformed(
    harness: ConnectorHarness,
) -> None:
    """Coherence: this lookup never paginates (bounded batches, default
    limit 100), so the whole answer must be in data and total must match
    its length exactly — a total above the page means truncated data, a
    total below it means invented rows."""
    for total in (2, 0):  # one entry is queued in both cases
        payload = dict(_epss_payload())
        payload["data"] = payload["data"][:1]
        payload["total"] = total
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "total" in response.error["message"]
        assert harness.cache.snapshot() == {}


def test_epss_duplicate_ids_in_data_are_malformed(
    harness: ConnectorHarness,
) -> None:
    """A repeated cve id inside data is incoherent (one score per id) and
    used to produce duplicated records; it is rejected closed."""
    payload = _epss_payload()
    payload["data"] = [payload["data"][0], dict(payload["data"][0])]
    payload["total"] = 2
    harness.queue(200, _json_response(payload))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "duplicate" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_offset_disagreeing_with_the_unpaginated_lookup_is_malformed(
    harness: ConnectorHarness,
) -> None:
    """The lookup sends no offset, so a page that starts away from zero
    does not answer the request."""
    payload = dict(_epss_payload())
    payload["data"] = payload["data"][:1]
    payload["total"] = 1
    payload["offset"] = 50
    harness.queue(200, _json_response(payload))
    response = harness.query(
        "FIRST-EPSS", "get_scores_by_cve", {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "offset" in response.error["message"]
    assert harness.cache.snapshot() == {}


# --------------------------------- review round 3: NVD envelope tightening
def test_nvd_timestamp_must_be_a_datetime(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7163929895): the schema types timestamp
    as date-time; a non-date string used to pass the envelope check."""
    payload = _nvd_payload()
    payload["timestamp"] = "not-a-date"
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "timestamp" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_timestamp_must_include_a_time_part(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """A bare date is not a date-time: the live API sends extended
    ISO-8601 with a time part (verified 2026-11-25), so a value without
    the 'T' separator is rejected without inventing a stricter
    convention than the provider itself uses."""
    payload = _nvd_payload()
    payload["timestamp"] = "2026-11-25"
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "timestamp" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_format_must_be_the_cve_api_value(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The official schema types format as a plain string (no enum), and
    the live CVE API 2.0 sends exactly 'NVD_CVE' (verified 2026-11-25):
    any other label does not answer this connector's contract."""
    payload = _nvd_payload()
    payload["format"] = "NVD_FEED"
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "format" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_version_must_be_the_cve_api_value(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Same contract check for the API version: the live CVE API 2.0 sends
    '2.0' (verified 2026-11-25)."""
    payload = _nvd_payload()
    payload["version"] = "1.0"
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "version" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_negative_counters_are_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Counts are non-negative integers by schema; booleans do not count
    as integers (bool subclasses int in Python)."""
    for field in ("resultsPerPage", "startIndex", "totalResults"):
        payload = _nvd_payload()
        payload[field] = -1
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}


def test_nvd_results_per_page_must_hold_the_page(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7163929895): resultsPerPage represents
    the received page, so a page with one record cannot declare zero (or
    any smaller) results-per-page."""
    payload = _nvd_payload()
    payload["resultsPerPage"] = 0
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "resultsPerPage" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_start_index_must_reflect_the_unpaginated_lookup(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """This connector filters a single CVE id and never sends pagination,
    so a page that starts away from the first record does not answer the
    request."""
    payload = _nvd_payload()
    payload["startIndex"] = 50
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "startIndex" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_total_results_must_match_the_single_id_page(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Operation-specific coherence: a single-cveId lookup without
    pagination receives the whole result set on one page, so totalResults
    must equal the page length (no general equality is imposed anywhere
    else — this is the condition of this specific operation)."""
    payload = _nvd_payload()
    payload["totalResults"] = 2
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "totalResults" in response.error["message"]
    assert harness.cache.snapshot() == {}


# ----------------------------- review round 3: NVD CVE object validation
def test_nvd_cve_record_required_fields_are_checked(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7164033105): the official cve_item
    definition requires id, published, lastModified, references and
    descriptions; a record missing one of them used to reach the shared
    normalizer (or silently degrade into an empty provenance field)."""
    for field in ("published", "lastModified", "references"):
        payload = _nvd_payload()
        del payload["vulnerabilities"][0]["cve"][field]
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}
    # wrong types hit the same rejection branch
    for field, value in (("published", 123), ("lastModified", ["x"]),
                         ("references", "not-an-array")):
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"][field] = value
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], (field, value)
        assert harness.cache.snapshot() == {}


def test_nvd_references_entries_must_carry_urls(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Each official reference object requires a url string."""
    payload = _nvd_payload()
    payload["vulnerabilities"][0]["cve"]["references"] = [{"source": "x"}]
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "references" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_descriptions_shapes_fail_closed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7164033105): descriptions is required
    with at least one {lang, value} entry. Missing, empty, non-object or
    half-filled entries used to produce either an untyped exception in
    the shared normalizer or a silently empty description — an invented
    claim that the CVE has no description."""
    shapes: list[Any] = [
        None,  # descriptions key removed
        [],
        ["a plain string"],
        [{"lang": "en"}],  # no value
        [{"lang": "en", "value": ""}],  # empty value
        [{"lang": "en", "value": 5}],  # non-string value
    ]
    for shape in shapes:
        payload = _nvd_payload()
        cve = payload["vulnerabilities"][0]["cve"]
        if shape is None:
            del cve["descriptions"]
        else:
            cve["descriptions"] = shape
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "descriptions" in response.error["message"], shape
        assert harness.cache.snapshot() == {}


def test_nvd_metrics_shapes_fail_closed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7164033105): the normalizer reads the
    four CVSS arrays as lists of objects with object cvssData; any other
    shape used to raise an untyped exception. Metrics is optional — but
    when present it must follow the schema."""
    shapes: list[Any] = [
        [],
        "metrics-as-string",
        {"cvssMetricV31": "entries-as-string"},
        {"cvssMetricV31": [1]},
        {"cvssMetricV31": [{"cvssData": "not-an-object"}]},
    ]
    for shape in shapes:
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"]["metrics"] = shape
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "metrics" in response.error["message"], shape
        assert harness.cache.snapshot() == {}


def test_nvd_configurations_shapes_fail_closed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (review comment 7164033105): the normalizer walks
    configurations → nodes → cpeMatch → criteria; every level must be the
    object/array the schema defines, and each match carries a criteria
    string. Malformed shapes used to raise untyped exceptions."""
    configs: list[Any] = [
        "configurations-as-string",
        [{"nodes": "nodes-as-string"}],
        [{"nodes": [1]}],
        [{"nodes": [{"cpeMatch": 1}]}],
        [{"nodes": [{"cpeMatch": ["x"]}]}],
        [{"nodes": [{"cpeMatch": [{"criteria": {"a": 1}}]}]}],
        [{"nodes": [{"cpeMatch": [{"criteria": ""}]}]}],
        [{"cpeMatch": [{"criteria": "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*"}]}],  # no nodes
    ]
    for shape in configs:
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"]["configurations"] = shape
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "configurations" in response.error["message"], shape
        assert harness.cache.snapshot() == {}


def test_nvd_minimal_schema_valid_record_still_normalizes(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """A schema-valid CVE record without the optional metrics and
    configurations still normalizes to the same public shape: the
    validation must not over-restrict legitimate provider answers (a
    record without metrics is not a claim that the CVE has no score)."""
    payload = _nvd_payload()
    cve = payload["vulnerabilities"][0]["cve"]
    del cve["metrics"]
    del cve["configurations"]
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.ok
    record = response.records[0]
    assert record["cve_id"] == "CVE-2026-1234"
    assert record["cvss_base_score"] is None
    assert json.loads(record["cpes_json"]) == []
    assert record["description"] == "A test vulnerability."


# ------------------------------- review round 3: audit-driven hardening
def test_json_body_with_extreme_nesting_is_typed_malformed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): json.loads raises RecursionError on
    deeply nested bodies — a subclass of RuntimeError, not of ValueError —
    so it escaped _json_payload untyped and broke the never-raise contract
    for every connector. It is now a typed MALFORMED_RESPONSE."""
    body = b"[" * 50000 + b"]" * 50000
    queries = {
        "NVD": ("get_cve_by_id", {"cveId": "CVE-2026-1234"}),
        "FIRST-EPSS": ("get_scores_by_cve", {"cve": "CVE-2026-1234"}),
        "CISA-KEV": ("get_catalog", {}),
    }
    for source_id, (operation, params) in queries.items():
        harness.queue(200, body)
        response = harness.query(source_id, operation, params)
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE, source_id
        assert harness.cache.snapshot() == {}


def test_nvd_references_url_must_be_a_string(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): the url check coerced with str(), so
    None, integers and objects passed as truthy strings and the response
    was cached. The schema requires a string."""
    for url in (None, 123, {"x": 1}, False):
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"]["references"] = [{"url": url}]
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "references" in response.error["message"], url
        assert harness.cache.snapshot() == {}


def test_nvd_published_and_last_modified_must_be_datetimes(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): the cve_item dates are date-time in the
    schema and flow into the record and the provenance; a non-date string
    used to be published as a fabricated date."""
    for field in ("published", "lastModified"):
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"][field] = "banana"
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert field in response.error["message"], field
        assert harness.cache.snapshot() == {}


def test_nvd_cvss_data_numeric_fields_are_typed(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): the normalizer surfaces baseScore,
    vectorString and baseSeverity into typed record columns (the local
    index stores baseScore as REAL); a wrong type or an out-of-range
    score used to be cached as data."""
    for cvss_data in ({"baseScore": {"a": 1}, "vectorString": 5},
                      {"baseScore": 99}, {"baseScore": "9.8"},
                      {"baseScore": True}):
        payload = _nvd_payload()
        payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
            "cvssData"] = cvss_data
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "metrics" in response.error["message"], cvss_data
        assert harness.cache.snapshot() == {}


def test_nvd_description_requires_english_entry(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): the shared normalizer only consumes
    'en' descriptions, so a schema-valid record without an 'en' entry used
    to be published as an invented empty description."""
    payload = _nvd_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "es", "value": "hola"}]
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "descriptions" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_duplicate_items_with_same_id_are_rejected(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Regression (audit round 3): a single-cveId answer carries at most
    one record; a second entry (even a well-formed duplicate) used to be
    silently ignored while its body was cached."""
    item = _nvd_payload()["vulnerabilities"][0]
    payload = _nvd_payload()
    payload["vulnerabilities"] = [item, dict(item)]
    payload["totalResults"] = 2
    payload["resultsPerPage"] = 2
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert harness.cache.snapshot() == {}


def test_nvd_timestamp_accepts_provider_variants(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Positive pin: ISO-8601 timestamps with a Z suffix, a numeric
    offset, 3- or 6-digit fractions (the live shape) and longer fractions
    must keep being accepted, on every supported Python version — the
    parser must not be stricter than the provider."""
    for timestamp in ("2026-11-25T04:20:56Z",
                      "2026-11-25T04:20:56.357",
                      "2026-11-25T04:20:56.357123",
                      "2026-11-25T04:20:56.3571234+05:30"):
        payload = _nvd_payload()
        payload["timestamp"] = timestamp
        harness.now += 7  # past the 6s pacing interval
        harness.cache.clear()  # each variant must be a fresh miss
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.ok, (timestamp, response.error)
        assert response.provenance is not None
        assert response.provenance.response_version == timestamp


def test_cve_id_regex_is_ascii_only(harness: ConnectorHarness) -> None:
    """Regression (audit round 3): `\\d` also matches Unicode digits in
    Python, so ids like CVE-૪૬૫૬-૫૪૫૫ passed the form validation. The
    schema's pattern is [0-9]."""
    response = harness.query("NVD", "get_cve_by_id",
                             {"cveId": "CVE-૪૬૫૬-૫૪૫૫"})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-٠٢٦٧-١٢٣٤"})
    assert response.error is not None
    assert response.error["error"] == PARAMETER_VALIDATION


def test_epss_data_dates_are_coherent(harness: ConnectorHarness) -> None:
    """Regression (audit round 3): one response is one EPSS model vintage;
    mixed dates would let the provenance claim whichever entry came
    first."""
    payload = dict(_epss_payload())
    payload["data"][0]["date"] = "2020-01-01"
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": ["CVE-2026-1234", "CVE-2026-5678"]})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "date" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_date_must_be_a_string(harness: ConnectorHarness) -> None:
    """Regression (audit round 3): the effective date feeds the provenance;
    a non-string value used to be coerced with str()."""
    payload = dict(_epss_payload())
    payload["data"] = payload["data"][:1]
    payload["total"] = 1
    payload["data"][0]["date"] = {"a": 1}
    harness.queue(200, _json_response(payload))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": "CVE-2026-1234"})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "date" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_epss_duplicate_ids_in_request_are_normalized(
    harness: ConnectorHarness,
) -> None:
    """Regression (audit round 3): a repeated id in the request produced a
    URL with the id twice; one lookup is one request."""
    harness.queue(200, _json_response({
        "status": "OK", "status-code": 200, "version": "1.0",
        "access": "public", "total": 1, "offset": 0, "limit": 100,
        "data": [{"cve": "CVE-2026-1234", "epss": "0.5",
                  "percentile": "0.5", "date": "2026-11-24"}]}))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": ["CVE-2026-1234", "CVE-2026-1234"]})
    assert response.ok
    method, target, _headers = harness.request_log[-1]
    assert target == "/data/v1/epss?cve=CVE-2026-1234"
    assert len(response.records) == 1


def test_nvd_corrupt_cached_body_refetches(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """A cached body corrupted after storage must be invalidated and
    refetched, never surfaced as data (same guarantee KEV already pins)."""
    harness.queue(200, _json_response(_nvd_payload()))
    harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.body = b"corrupted{"
    harness.now += 7  # past the 6s client pacing interval for NVD
    harness.queue(200, _json_response(_nvd_payload()))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.ok
    assert response.cache_state == "miss"


def test_epss_corrupt_cached_body_refetches(harness: ConnectorHarness) -> None:
    """Same corrupt-cache guarantee for FIRST-EPSS."""
    harness.queue(200, _json_response(_epss_payload()))
    harness.query("FIRST-EPSS", "get_scores_by_cve",
                  {"cve": ["CVE-2026-1234", "CVE-2026-5678"]})
    key = next(iter(harness.cache.snapshot()))
    entry = harness.cache.get(key)
    assert entry is not None
    entry.body = b"corrupted{"
    harness.now += 7
    harness.queue(200, _json_response(_epss_payload()))
    response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                             {"cve": ["CVE-2026-1234", "CVE-2026-5678"]})
    assert response.ok
    assert response.cache_state == "miss"


def test_kev_cache_key_matches_the_common_canonicalization(
    harness: ConnectorHarness,
) -> None:
    """Regression (audit round 3): get_catalog built its cache key by hand;
    it must stay byte-identical to the shared _cache_key canonicalization
    so get_catalog and lookup_cve keep sharing one entry."""
    assert harness.get("CISA-KEV")._cache_key("get_catalog", {}) == (
        "CISA-KEV|get_catalog|{}")


def test_kev_duplicate_cve_ids_are_malformed(harness: ConnectorHarness) -> None:
    """Regression (cycle 5): one membership row per id is coherent; a feed
    repeating a cveID used to be served with the first match winning."""
    payload = _kev_payload()
    payload["count"] = 3
    payload["vulnerabilities"] = [
        payload["vulnerabilities"][0], payload["vulnerabilities"][0],
        payload["vulnerabilities"][1]]
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "repeats cveID" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_kev_entry_dates_must_be_yyyy_mm_dd(
    harness: ConnectorHarness,
) -> None:
    """Regression (cycle 5): dateAdded/dueDate feed the membership record;
    a non-date string used to be copied as-is into the data."""
    payload = _kev_payload()
    payload["vulnerabilities"][0]["dateAdded"] = "back in february"
    harness.queue(200, _json_response(payload))
    response = harness.query("CISA-KEV", "get_catalog", {})
    assert response.error is not None
    assert response.error["error"] == MALFORMED_RESPONSE
    assert "dateAdded" in response.error["message"]
    assert harness.cache.snapshot() == {}


def test_nvd_timestamp_rejects_non_iso_shapes(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """Deterministic grammar (cycle 5): comma fractions, 12-digit
    fractions, a bare '.Z', a space separator and a lowercase 't' are not
    extended ISO-8601 date-times as the provider sends them — rejected on
    every Python version."""
    for timestamp in ("2026-11-25T04:20:56,357",
                      "2026-11-25T04:20:56.123456789012",
                      "2026-11-25T04:20:56.Z",
                      "2026-11-25 04:20:56",
                      "2026-11-25t04:20:56"):
        payload = _nvd_payload()
        payload["timestamp"] = timestamp
        harness.queue(200, _json_response(payload))
        response = harness.query(
            "NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "timestamp" in response.error["message"], timestamp
        assert harness.cache.snapshot() == {}


def test_nvd_timestamp_accepts_basic_offset_form(
    harness: ConnectorHarness, nvd_key: str,
) -> None:
    """The basic-offset form (+HHMM) is normalized before the semantic
    check, so acceptance does not depend on the Python version."""
    payload = _nvd_payload()
    payload["timestamp"] = "2026-11-25T04:20:56+0530"
    harness.queue(200, _json_response(payload))
    response = harness.query("NVD", "get_cve_by_id", {"cveId": "CVE-2026-1234"})
    assert response.ok
    assert response.provenance is not None
    assert response.provenance.response_version == "2026-11-25T04:20:56+0530"


def test_epss_date_must_be_yyyy_mm_dd(harness: ConnectorHarness) -> None:
    """The effective date is provenance: a non-date string used to be
    published as the response version."""
    for date in ("mañana", "2026-1-1", "2026/11/24"):
        payload = dict(_epss_payload())
        payload["data"] = payload["data"][:1]
        payload["total"] = 1
        payload["data"][0]["date"] = date
        harness.queue(200, _json_response(payload))
        response = harness.query("FIRST-EPSS", "get_scores_by_cve",
                                 {"cve": "CVE-2026-1234"})
        assert response.error is not None
        assert response.error["error"] == MALFORMED_RESPONSE
        assert "date" in response.error["message"], date
        assert harness.cache.snapshot() == {}
