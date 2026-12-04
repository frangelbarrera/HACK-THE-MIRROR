"""CISA KEV catalog connector (read-only, bounded, cache-backed).

Consults the public KEV JSON feed declared by the CISA-KEV registry contract
and exposes two operations: ``get_catalog`` (the bounded full listing) and
``lookup_cve`` (membership for one CVE). The envelope and every entry are
validated before anything is served or cached: a missing, mistyped or empty
``vulnerabilities`` array, a ``count`` that disagrees with the received
entries, or an entry without a valid ``cveID`` is a typed
MALFORMED_RESPONSE — never a successful empty catalog and never not_found.
A missing CVE in a valid catalog is reported as ``not_found`` with the
explicit caveat that KEV membership is a prioritization signal — absence is
never evidence that a vulnerability is not exploited. The cached feed body
replays through the same normalization as a live answer, so a stale hit is
labeled stale, never silently fresh.
"""
from __future__ import annotations

import re
from typing import Any

from intel.common import KEV_URL
from intel.connectors.base import ContractConnector
from intel.connectors.contract import (
    MALFORMED_RESPONSE,
    ConnectorResponse,
    FreshnessState,
    SourceQuery,
    error_payload,
)

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE | re.ASCII)
_KEV_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_KEV_FIELDS = ("vendorProject", "product", "vulnerabilityName", "dateAdded",
               "dueDate", "knownRansomwareCampaignUse", "requiredAction",
               "notes")


class KevConnector(ContractConnector):
    """Consults the CISA KEV JSON feed through the common interface."""

    source_id = "CISA-KEV"

    def _validate_params(self, query: SourceQuery) -> dict[str, Any]:
        if query.operation == "get_catalog":
            return {}
        cve_id = str(query.params.get("cveId", "")).strip().upper()
        if not _CVE_ID.fullmatch(cve_id):
            raise ValueError(
                "cveId must be a CVE identifier in the form CVE-YYYY-NNNN")
        return {"cveId": cve_id}

    def _run(self, query: SourceQuery, params: dict[str, Any]) -> ConnectorResponse:
        cache_key = self._cache_key("get_catalog", {})
        servable = self._servable_cached_entry(cache_key, query.allow_stale)
        if servable is not None:
            entry, state, cache_state = servable
            payload, error = self._json_payload(query, entry.body)
            if error is None:
                entries, entry_error = self._validated_entries(payload)
                if entry_error is None:
                    return self._response_from_catalog(
                        query, entries, entry.response_version,
                        entry.retrieved_at, state, cache_state)
            self._cache.invalidate(cache_key)  # an unusable body never lingers
        response, error = self._fetch(query, self._base_url)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        payload, error = self._json_payload(query, response.body)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        entries, entry_error = self._validated_entries(payload)
        if entry_error is not None:
            return self._error_response(
                query, entry_error["error"], entry_error["message"])
        version = self._catalog_version(payload)
        self._store_body(cache_key, response.body, response.content_type,
                         response.retrieved_at, version)
        return self._response_from_catalog(
            query, entries, version, response.retrieved_at,
            FreshnessState.FRESH, "miss")

    # ------------------------------------------------------------ helpers
    def _catalog_version(self, payload: dict[str, Any]) -> str | None:
        version = payload.get("catalogVersion")
        return str(version) if version else None

    def _validated_entries(
        self, payload: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        """Validate the envelope and every entry; invalid feeds fail closed.

        The catalog envelope must carry a non-empty ``vulnerabilities``
        array, ``count`` (when present) must agree with the received
        entries, and every entry must be an object with a valid ``cveID``.
        Anything else is MALFORMED_RESPONSE: a missing, mistyped or empty
        array must never surface as a successful empty catalog nor as
        not_found, and an invalid feed is never cached.
        """
        entries = payload.get("vulnerabilities")
        if not isinstance(entries, list):
            return [], error_payload(
                MALFORMED_RESPONSE,
                "CISA KEV feed envelope is invalid: 'vulnerabilities' must "
                "be an array; nothing was cached and no data was invented")
        if not entries:
            return [], error_payload(
                MALFORMED_RESPONSE,
                "CISA KEV feed carries an empty vulnerabilities array; the "
                "catalog is never empty, so this is rejected as malformed "
                "instead of becoming a successful empty catalog")
        count = payload.get("count")
        if count is not None and (isinstance(count, bool)
                                  or not isinstance(count, int)
                                  or count != len(entries)):
            return [], error_payload(
                MALFORMED_RESPONSE,
                f"CISA KEV feed envelope is incoherent: count {count!r} does "
                f"not match the {len(entries)} entries received; nothing "
                "was cached")
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                return [], error_payload(
                    MALFORMED_RESPONSE,
                    f"CISA KEV entry {index} is not an object; the feed is "
                    "rejected as malformed and nothing was cached")
            cve_id = entry.get("cveID")
            valid_id = (isinstance(cve_id, str)
                        and bool(_CVE_ID.fullmatch(cve_id.strip().upper())))
            if not valid_id:
                return [], error_payload(
                    MALFORMED_RESPONSE,
                    f"CISA KEV entry {index} has an invalid cveID {cve_id!r}; "
                    "the feed is rejected as malformed and nothing was cached")
            if str(cve_id).upper() in seen:
                return [], error_payload(
                    MALFORMED_RESPONSE,
                    f"CISA KEV entry {index} repeats cveID {cve_id!r}; one "
                    "membership row per id is coherent, two are not; the "
                    "feed is rejected as malformed and nothing was cached")
            seen.add(str(cve_id).upper())
            for field in ("dateAdded", "dueDate"):
                value = entry.get(field)
                if value is not None and (not isinstance(value, str) or not
                                          _KEV_DATE.fullmatch(value)):
                    return [], error_payload(
                        MALFORMED_RESPONSE,
                        f"CISA KEV entry {index} carries a {field!r} that is "
                        "not a YYYY-MM-DD date string; the feed is rejected "
                        "as malformed and nothing was cached")
        return entries, None

    def _response_from_catalog(
        self, query: SourceQuery, entries: list[dict[str, Any]],
        version: str | None, retrieved_at: str, state: FreshnessState,
        cache_state: str,
    ) -> ConnectorResponse:
        if query.operation == "get_catalog":
            bounded = entries[: self._results_bound(query, len(entries))]
            return self._catalog_response(
                query, [self._record(entry) for entry in bounded], version,
                retrieved_at, state, cache_state, total=len(entries))
        cve_id = str(query.params.get("cveId", "")).strip().upper()
        for entry in entries:
            if str(entry.get("cveID", "")).upper() == cve_id:
                return self._catalog_response(
                    query, [self._record(entry)], version, retrieved_at,
                    state, cache_state, total=1)
        return self._not_found_response(
            query,
            f"{cve_id} is not in the CISA KEV catalog as of "
            f"{version or retrieved_at}; KEV membership is a prioritization "
            "signal, so absence is NOT evidence that the vulnerability is "
            "not exploited")

    def _catalog_response(
        self, query: SourceQuery, records: list[dict[str, Any]],
        version: str | None, retrieved_at: str, state: FreshnessState,
        cache_state: str, *, total: int,
    ) -> ConnectorResponse:
        return ConnectorResponse(
            source_id=self.source_id, operation=query.operation,
            records=records,
            provenance=self._provenance(
                query, self._base_url, retrieved_at, version),
            freshness=state,
            cache_state=cache_state,
            coverage=f"{total} catalog entries available at catalogVersion "
                     f"{version or 'unknown'}; membership signals known "
                     "exploitation, absence proves nothing")

    def _record(self, entry: dict[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {
            "cve_id": str(entry.get("cveID", "")).upper(),
        }
        for field in _KEV_FIELDS:
            value = entry.get(field)
            if value is not None:
                record[self._snake(field)] = value
        return record

    def _results_bound(self, query: SourceQuery, total: int) -> int:
        limit = int(self._operations[query.operation]["max_results"])
        if query.max_records is not None:
            limit = min(limit, max(1, query.max_records))
        return min(total, limit)

    @staticmethod
    def _snake(name: str) -> str:
        return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def build_kev_connector(
    entry: dict[str, Any], *, transport: Any, cache: Any,
) -> KevConnector:
    """Factory registered for the CISA-KEV source id."""
    if entry.get("machine_readable_url") != KEV_URL:
        raise ValueError(
            "CISA-KEV contract machine_readable_url does not match the "
            "documented feed URL; refusing to guess an endpoint")
    return KevConnector(entry, transport=transport, cache=cache)
