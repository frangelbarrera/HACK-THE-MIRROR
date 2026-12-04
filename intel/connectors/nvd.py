"""NVD CVE API 2.0 connector (read-only, single-CVE on-demand).

Reuses the shared response normalizer shipped by the runtime
(``intel.common._to_record``, re-exported by ``intel.nvd_index.remote``) so
records from the common interface and from the existing MCP surface keep one
shape. The optional API key is
read from the ``NVD_API_KEY`` environment variable exactly as the registry
contract declares; it is transmitted as a header, never stored, printed or
included in any error payload. The envelope is validated against the
official cve_api_json_2.0 schema (all required fields, correct types,
coherent counts, a real date-time timestamp and the API's own
format/version values) before anything becomes data — a no-match answer is
the full envelope with an empty array and zero counts (verified live
2026-11-25) — and every returned CVE object is validated against the
official cve_item contract (required fields plus every nested structure the
shared normalizer walks) so a malformed record becomes a typed
``MALFORMED_RESPONSE``, never an untyped exception, a silently empty
description or a cache entry. Every returned record must answer the
requested CVE id or the response is rejected. ``not_found`` means NVD
answered and has no record for the id — which is not evidence that no
vulnerability exists.
"""
from __future__ import annotations

import os
import re
import urllib.parse
from datetime import datetime
from typing import Any

from intel.common import _to_record
from intel.connectors.base import ContractConnector
from intel.connectors.contract import (
    MALFORMED_RESPONSE,
    ConnectorResponse,
    FreshnessState,
    SourceQuery,
    error_payload,
)

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE | re.ASCII)
# Envelope fields the official cve_api_json_2.0 schema
# (csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema) marks as
# required; the live API sends every one of them on empty answers too
# (verified 2026-11-25: a no-match answer is the full envelope with
# "vulnerabilities": [] and zero counts).
_NVD_COUNT_FIELDS = ("resultsPerPage", "startIndex", "totalResults")
_NVD_TEXT_FIELDS = ("format", "version", "timestamp")
# The schema types format and version as plain strings — no enum — so the
# contract values come from the API itself, verified live 2026-11-25:
# every CVE API 2.0 answer carries format "NVD_CVE" and version "2.0".
_NVD_FORMAT = "NVD_CVE"
_NVD_VERSION = "2.0"
# The CVSS arrays the shared normalizer reads (first entry wins).
_NVD_METRIC_ARRAYS = (
    "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


_TIMESTAMP_SHAPE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?$")


def _iso_datetime_error(value: str) -> str | None:
    """Return a rejection reason unless ``value`` is an ISO-8601 date-time.

    The official schema types ``timestamp`` as ``date-time``; the live API
    sends extended ISO-8601 without a timezone offset (verified 2026-11-25:
    ``2026-11-25T04:20:56.357``). The accepted grammar is pinned exactly:
    uppercase 'T' separator (what the provider sends; the lowercase RFC
    3339 variant is not), a dot-separated fraction of 1-9 digits, and an
    optional offset as Z/z, +-HH:MM or +-HHMM (all normalized before the
    semantic check so acceptance never depends on the Python version —
    the original string is what gets stored; this only decides validity).
    A bare date, a comma fraction or a space separator is rejected.
    """
    match = _TIMESTAMP_SHAPE.fullmatch(value)
    if match is None:
        return ("an extended ISO-8601 date-time "
                "(YYYY-MM-DDTHH:MM:SS with an optional dot fraction of 1-9 "
                "digits and an optional Z or +-HH:MM/+-HHMM offset)")
    fraction, offset = match.groups()
    candidate = value[:19]
    if fraction:
        candidate += "." + fraction[:6].ljust(6, "0")
    if offset is None:
        pass
    elif offset in ("Z", "z"):
        candidate += "+00:00"
    elif ":" not in offset:
        candidate += f"{offset[:3]}:{offset[3:]}"
    else:
        candidate += offset
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return "an ISO-8601 date-time"
    return None


class NvdConnector(ContractConnector):
    """Single-CVE lookups against the NVD CVE API 2.0."""

    source_id = "NVD"

    def _validate_params(self, query: SourceQuery) -> dict[str, Any]:
        cve_id = str(query.params.get("cveId", "")).strip().upper()
        if not _CVE_ID.fullmatch(cve_id):
            raise ValueError(
                "cveId must be a CVE identifier in the form CVE-YYYY-NNNN")
        return {"cveId": cve_id}

    def _run(self, query: SourceQuery, params: dict[str, Any]) -> ConnectorResponse:
        cve_id = params["cveId"]
        cache_key = self._cache_key(query.operation, params)
        servable = self._servable_cached_entry(cache_key, query.allow_stale)
        if servable is not None:
            entry, state, cache_state = servable
            payload, error = self._json_payload(query, entry.body)
            if error is None:
                return self._response_from_payload(
                    query, payload, cve_id, cache_state=cache_state,
                    state=state, retrieved_at=entry.retrieved_at)
            self._cache.invalidate(cache_key)  # a corrupt body never lingers
        url = f"{self._base_url}?{urllib.parse.urlencode({'cveId': cve_id})}"
        response, error = self._fetch(query, url, headers=self._auth_headers())
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        payload, error = self._json_payload(query, response.body)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        result = self._response_from_payload(
            query, payload, cve_id, cache_state="miss",
            state=FreshnessState.FRESH, retrieved_at=response.retrieved_at)
        if result.ok:
            self._store_body(
                cache_key, response.body, response.content_type,
                response.retrieved_at, self._envelope_version(payload))
        return result

    # ------------------------------------------------------------ helpers
    def _auth_headers(self) -> dict[str, str]:
        key_env = str(
            self._access.get("authentication", {}).get("optional_key_env", ""))
        if not key_env:
            return {}
        api_key = os.environ.get(key_env, "").strip()
        if not api_key:
            return {}
        header = str(
            self._access["authentication"].get("key_header", "apiKey"))
        return {header: api_key}

    def _envelope_version(self, payload: dict[str, Any]) -> str | None:
        timestamp = payload.get("timestamp")
        return str(timestamp) if timestamp else None

    def _envelope_field_error(
        self, payload: dict[str, Any],
    ) -> dict[str, str] | None:
        """Check the required envelope fields and their schema types."""
        for field in _NVD_COUNT_FIELDS:
            value = payload.get(field)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD response envelope is malformed: '{field}' must be "
                    "a non-negative integer; nothing was cached and no "
                    "data was invented")
        for field in _NVD_TEXT_FIELDS:
            value = payload.get(field)
            if not isinstance(value, str) or not value:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD response envelope is malformed: '{field}' must be "
                    "a non-empty string; nothing was cached and no "
                    "data was invented")
        if payload["format"] != _NVD_FORMAT:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response envelope is malformed: 'format' must be "
                f"'{_NVD_FORMAT}' for the CVE API 2.0 (the official schema "
                "types it as a plain string, and the live API sends exactly "
                "this value — verified 2026-11-25); nothing was cached and "
                "no data was invented")
        if payload["version"] != _NVD_VERSION:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response envelope is malformed: 'version' must be "
                f"'{_NVD_VERSION}' for the CVE API 2.0 (the official schema "
                "types it as a plain string, and the live API sends exactly "
                "this value — verified 2026-11-25); nothing was cached and "
                "no data was invented")
        reason = _iso_datetime_error(payload["timestamp"])
        if reason is not None:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response envelope is malformed: 'timestamp' must be "
                f"{reason} (the official schema types it as date-time and "
                "the live API sends extended ISO-8601); nothing was cached "
                "and no data was invented")
        return None

    def _missing_array_error(self, total: int) -> dict[str, str]:
        if total != 0:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: totalResults {total} without "
                "a vulnerabilities array; nothing was cached and no data "
                "was invented")
        return error_payload(
            MALFORMED_RESPONSE,
            "NVD response is malformed: 'vulnerabilities' is required "
            "by the official cve_api_json_2.0 schema and the live API "
            "sends it on empty answers too (verified 2026-11-25); "
            "nothing was cached and no data was invented")

    def _page_coherence_error(
        self, payload: dict[str, Any], items: list[dict[str, Any]],
    ) -> dict[str, str] | None:
        """Coherence between the declared counters and the received page.

        ``totalResults`` counts the whole result set while
        ``resultsPerPage`` represents the received page, so no general
        equality is imposed between them — a page can never carry more
        records than either the total or its own page size. This connector
        filters a single CVE id and never paginates, so its specific
        conditions apply: the page must start at the first record and the
        whole result set must be on it (totalResults equals the page
        length; an empty page must mean a zero total).
        """
        total = payload["totalResults"]
        if len(items) > payload["resultsPerPage"]:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: the page carries more records "
                f"than resultsPerPage ({len(items)} > "
                f"{payload['resultsPerPage']}); resultsPerPage represents "
                "the received page, so a smaller page size cannot hold it; "
                "nothing was cached and no data was invented")
        if payload["startIndex"] != 0:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: startIndex "
                f"{payload['startIndex']} for a lookup that filters a "
                "single CVE id and never paginates, so it must start at "
                "the first record; nothing was cached and no data was "
                "invented")
        if len(items) > total:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: the page carries more records "
                f"than totalResults ({len(items)} > {total}); nothing was "
                "cached and no data was invented")
        if not items and total != 0:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: totalResults {total} with an "
                "empty vulnerabilities page; this lookup never paginates, "
                "so an empty first page cannot claim results; nothing was "
                "cached and no data was invented")
        if total != len(items):
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: totalResults {total} does "
                f"not match the {len(items)} records on the page; this "
                "lookup filters a single CVE id and never paginates, so "
                "the whole result set must be on this page; nothing was "
                "cached and no data was invented")
        if len(items) > 1:
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD response is incoherent: {len(items)} records for a "
                "single CVE id (the API returns at most one record per "
                "cveId); nothing was cached and no data was invented")
        return None

    def _vulnerability_items(
        self, payload: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        """Validate the envelope against the official NVD API 2.0 schema and
        separate a valid empty answer from a malformed one.

        The published schema marks resultsPerPage, startIndex, totalResults,
        format, version, timestamp and vulnerabilities as required, and the
        live API sends all of them on empty answers too (verified 2026-11-25:
        the no-match answer is the full envelope with an empty array and
        zero counts), so a payload missing any of them does not follow the
        published contract. Counter/page coherence (including this
        operation's own single-id, no-pagination conditions) is delegated
        to ``_page_coherence_error``. Anything malformed never becomes data
        or a cache entry.
        """
        error = self._envelope_field_error(payload)
        if error is not None:
            return [], error
        items = payload.get("vulnerabilities")
        if items is None:
            return [], self._missing_array_error(payload["totalResults"])
        if not isinstance(items, list):
            return [], error_payload(
                MALFORMED_RESPONSE,
                "NVD response is malformed: 'vulnerabilities' must be an "
                "array; nothing was cached and no data was invented")
        error = self._page_coherence_error(payload, items)
        if error is not None:
            return [], error
        for index, item in enumerate(items):
            if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
                return [], error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD vulnerability item {index} is malformed: every "
                    "item must be an object carrying a 'cve' object; nothing "
                    "was cached and no data was invented")
        return items, None

    def _cve_record_error(self, cve: dict[str, Any]) -> dict[str, str] | None:
        """Validate one CVE object before the shared normalizer consumes it.

        The official cve_item definition requires ``id``, ``published``,
        ``lastModified``, ``references`` and ``descriptions`` (the latter
        with at least one entry carrying ``lang`` and ``value``), and the
        shared ``intel.common._to_record`` normalizer walks
        ``metrics`` (the four CVSS arrays, their entries and their
        ``cvssData``) and ``configurations`` → ``nodes`` → ``cpeMatch`` →
        ``criteria``. Any missing or mistyped structure used to surface as
        an untyped exception inside the normalizer — or, worse, as a
        silently empty description or CPE list, an invented claim that the
        CVE has no such data. It is now a typed ``MALFORMED_RESPONSE`` and
        nothing is cached. Only the structures the schema requires and the
        normalizer consumes are checked: unknown fields stay untouched
        data, and optional structures (metrics, configurations) are only
        validated when the provider actually sends them.
        """
        for check in (self._cve_dates_error, self._references_error,
                      self._descriptions_error, self._metrics_error,
                      self._configurations_error):
            error = check(cve)
            if error is not None:
                return error
        return None

    def _cve_dates_error(self, cve: dict[str, Any]) -> dict[str, str] | None:
        """published/lastModified are required date-time strings.

        The official cve_item definition types both as date-time; a value
        that is not a real ISO-8601 date-time would flow into the record
        and the provenance as a fabricated date, so the same parser that
        guards the envelope timestamp guards these fields too (same
        effective-format rule: extended ISO-8601, offset optional).
        """
        for field in ("published", "lastModified"):
            value = cve.get(field)
            if not isinstance(value, str) or not value:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: '{field}' must be a "
                    "non-empty string (required by the official cve_item "
                    "definition); nothing was cached and no data was "
                    "invented")
            reason = _iso_datetime_error(value)
            if reason is not None:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: '{field}' must be "
                    f"{reason} (the official cve_item definition types it "
                    "as date-time); nothing was cached and no data was "
                    "invented")
        return None

    def _references_error(self, cve: dict[str, Any]) -> dict[str, str] | None:
        """references is a required array of objects carrying a url."""
        references = cve.get("references")
        if not isinstance(references, list):
            return error_payload(
                MALFORMED_RESPONSE,
                "NVD CVE record is malformed: 'references' must be an "
                "array (required by the official cve_item definition); "
                "nothing was cached and no data was invented")
        for index, reference in enumerate(references):
            if not isinstance(reference, dict) or not isinstance(
                    reference.get("url"), str) or not reference["url"]:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'references[{index}]' must "
                    "be an object carrying a non-empty 'url' string "
                    "(required by the official reference definition); "
                    "nothing was cached and no data was invented")
        return None

    def _descriptions_error(
        self, cve: dict[str, Any],
    ) -> dict[str, str] | None:
        """descriptions is required with at least one {lang, value} entry."""
        descriptions = cve.get("descriptions")
        if not isinstance(descriptions, list) or not descriptions:
            return error_payload(
                MALFORMED_RESPONSE,
                "NVD CVE record is malformed: 'descriptions' must be an "
                "array with at least one entry (required by the official "
                "cve_item definition); an absent array is not a claim "
                "that the CVE has no description; nothing was cached and "
                "no data was invented")
        for index, entry in enumerate(descriptions):
            if not isinstance(entry, dict):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'descriptions[{index}]' "
                    "must be an object; nothing was cached and "
                    "no data was invented")
            if not isinstance(entry.get("lang"), str) or not entry["lang"] \
                    or not isinstance(entry.get("value"), str) or not entry["value"]:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'descriptions[{index}]' "
                    "must carry non-empty 'lang' and 'value' "
                    "strings; nothing was cached and no data was invented")
        if not any(entry.get("lang") == "en" for entry in descriptions):
            return error_payload(
                MALFORMED_RESPONSE,
                "NVD CVE record is malformed: 'descriptions' must include "
                "at least one 'en' entry (the language the shared "
                "normalizer consumes); a record without one would be "
                "published as an invented empty description; nothing was "
                "cached and no data was invented")
        return None

    def _metrics_error(self, cve: dict[str, Any]) -> dict[str, str] | None:
        """metrics is optional, but when present it must follow the schema.

        The normalizer reads the four CVSS arrays as lists of objects whose
        ``cvssData`` is an object; any other shape raises an untyped
        exception there, so it is rejected here first.
        """
        if "metrics" not in cve:
            return None
        metrics = cve["metrics"]
        if not isinstance(metrics, dict):
            return error_payload(
                MALFORMED_RESPONSE,
                "NVD CVE record is malformed: 'metrics' must be an "
                "object when present; nothing was cached and no data "
                "was invented")
        for field in _NVD_METRIC_ARRAYS:
            entries = metrics.get(field)
            if entries is None:
                continue
            if not isinstance(entries, list):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'metrics.{field}' "
                    "must be an array when present; nothing was cached "
                    "and no data was invented")
            for index, metric in enumerate(entries):
                if not isinstance(metric, dict):
                    return error_payload(
                        MALFORMED_RESPONSE,
                        f"NVD CVE record is malformed: 'metrics.{field}"
                        f"[{index}]' must be an object; nothing was "
                        "cached and no data was invented")
                if metric.get("cvssData") is not None and \
                        not isinstance(metric["cvssData"], dict):
                    return error_payload(
                        MALFORMED_RESPONSE,
                        f"NVD CVE record is malformed: 'metrics.{field}"
                        f"[{index}].cvssData' must be an object when "
                        "present; nothing was cached and no data was "
                        "invented")
                error = self._cvss_fields_error(field, index, metric)
                if error is not None:
                    return error
        return None

    def _cvss_fields_error(
        self, field: str, index: int, metric: dict[str, Any],
    ) -> dict[str, str] | None:
        """Type/range-check the cvss fields the normalizer reads.

        ``intel.common._first_cvss`` reads ``baseScore``,
        ``vectorString`` and ``baseSeverity`` from ``cvssData`` (falling
        back to the metric object itself) and surfaces them into the
        record as typed columns (the local index stores baseScore as
        REAL), so a wrong type or an out-of-range score must be rejected
        here instead of being cached as data. Values are checked when
        present; the external CVSS subschema's required-key rules stay
        out of this connector's minimal contract.
        """
        data = metric.get("cvssData")
        if not isinstance(data, dict):
            data = metric
        score = data.get("baseScore")
        if score is not None:
            if isinstance(score, bool) or not isinstance(score, (int, float)):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'metrics.{field}"
                    f"[{index}].cvssData.baseScore' must be a number when "
                    "present; nothing was cached and no data was invented")
            if not 0.0 <= score <= 10.0:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'metrics.{field}"
                    f"[{index}].cvssData.baseScore' {score} is outside "
                    "the [0, 10] CVSS range; nothing was cached and no "
                    "data was invented")
        vector = data.get("vectorString")
        if vector is not None and not isinstance(vector, str):
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD CVE record is malformed: 'metrics.{field}"
                f"[{index}].cvssData.vectorString' must be a string when "
                "present; nothing was cached and no data was invented")
        severity = metric.get("baseSeverity") or data.get("baseSeverity")
        if severity is not None and not isinstance(severity, str):
            return error_payload(
                MALFORMED_RESPONSE,
                f"NVD CVE record is malformed: 'metrics.{field}"
                f"[{index}].baseSeverity' must be a string when present; "
                "nothing was cached and no data was invented")
        return None

    def _configurations_error(
        self, cve: dict[str, Any],
    ) -> dict[str, str] | None:
        """configurations is optional, but the walked chain is strict.

        The normalizer walks configurations → nodes → cpeMatch → criteria;
        the official config/node definitions require ``nodes`` and
        ``cpeMatch`` arrays, and every match carries a ``criteria`` string.
        Any other shape raises an untyped exception there, so it is
        rejected here first.
        """
        if "configurations" not in cve:
            return None
        configurations = cve["configurations"]
        if not isinstance(configurations, list):
            return error_payload(
                MALFORMED_RESPONSE,
                "NVD CVE record is malformed: 'configurations' must be "
                "an array when present; nothing was cached and no data "
                "was invented")
        for index, config in enumerate(configurations):
            if not isinstance(config, dict):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'configurations[{index}]' "
                    "must be an object; nothing was cached "
                    "and no data was invented")
            nodes = config.get("nodes")
            if not isinstance(nodes, list):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: 'configurations[{index}].nodes' "
                    "must be an array (required by "
                    "the official config definition); nothing was "
                    "cached and no data was invented")
            error = self._cpe_nodes_error(index, nodes)
            if error is not None:
                return error
        return None

    def _cpe_nodes_error(
        self, config_index: int, nodes: list[Any],
    ) -> dict[str, str] | None:
        """Walk one configuration's nodes → cpeMatch → criteria chain."""
        for node_index, node in enumerate(nodes):
            prefix = (f"'configurations[{config_index}]."
                      f"nodes[{node_index}]'")
            if not isinstance(node, dict):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: {prefix} must be an "
                    "object; nothing was cached and no data was "
                    "invented")
            matches = node.get("cpeMatch")
            if not isinstance(matches, list):
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"NVD CVE record is malformed: {prefix} must carry a "
                    "'cpeMatch' array (required by the official "
                    "node definition); nothing was cached and no "
                    "data was invented")
            for match_index, match in enumerate(matches):
                match_path = f"{prefix}.cpeMatch[{match_index}]"
                if not isinstance(match, dict):
                    return error_payload(
                        MALFORMED_RESPONSE,
                        f"NVD CVE record is malformed: {match_path} "
                        "must be an object; nothing was cached "
                        "and no data was invented")
                criteria = match.get("criteria")
                if not isinstance(criteria, str) or not criteria:
                    return error_payload(
                        MALFORMED_RESPONSE,
                        f"NVD CVE record is malformed: {match_path} "
                        "must carry a non-empty 'criteria' string "
                        "(required by the official cpe_match "
                        "definition); nothing was cached and no "
                        "data was invented")
        return None

    def _response_from_payload(
        self, query: SourceQuery, payload: dict[str, Any], cve_id: str, *,
        cache_state: str, state: FreshnessState, retrieved_at: str,
    ) -> ConnectorResponse:
        items, error = self._vulnerability_items(payload)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        if not items:
            return self._not_found_response(
                query,
                "NVD answered but has no CVE record for the requested id; "
                "NVD absence is not evidence that no vulnerability exists "
                "(records can also be rejected or awaiting analysis)")
        for item in items:
            item_id = str(item["cve"].get("id", "")).upper()
            if item_id != cve_id:
                return self._error_response(
                    query, MALFORMED_RESPONSE,
                    f"NVD returned CVE records that do not match the "
                    f"requested id {cve_id}; the response does not answer "
                    "the request and nothing was cached")
            record_error = self._cve_record_error(item["cve"])
            if record_error is not None:
                return self._error_response(
                    query, record_error["error"], record_error["message"])
        try:
            # Defense in depth: the validation above pins every structure
            # the normalizer walks, so a data-shape exception here cannot
            # come from validated input — it is still contained (typed
            # MALFORMED_RESPONSE, nothing cached) instead of escaping as
            # an untyped crash. Genuine connector bugs keep propagating
            # through the connector's own error paths.
            record = _to_record(items[0]["cve"], retrieved_at)
        except (TypeError, KeyError, AttributeError, IndexError,
                ValueError):  # pragma: no cover - inputs are validated above
            return self._error_response(
                query, MALFORMED_RESPONSE,
                "NVD CVE record has a shape the shared normalizer cannot "
                "consume; nothing was cached and no data was invented")
        if record is None:  # pragma: no cover - ids were checked above
            return self._error_response(
                query, MALFORMED_RESPONSE,
                "NVD returned a record without a usable CVE id; nothing was "
                "cached and no data was invented")
        return ConnectorResponse(
            source_id=self.source_id, operation=query.operation,
            records=[record],
            provenance=self._provenance(
                query, self._base_url, retrieved_at,
                self._envelope_version(payload),
                published=record.get("published"),
                modified=record.get("last_modified")),
            freshness=state,
            cache_state=cache_state,
            coverage=self._limitations_coverage())


def build_nvd_connector(
    entry: dict[str, Any], *, transport: Any, cache: Any,
) -> NvdConnector:
    """Factory registered for the NVD source id."""
    return NvdConnector(entry, transport=transport, cache=cache)
