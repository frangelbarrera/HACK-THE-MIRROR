"""FIRST EPSS data API connector (read-only, lookup-only).

Registers the official per-CVE EPSS data API (verified live 2026-11-24) under
the new approved ``FIRST-EPSS`` source id. The API is documented for lookup,
not bulk access, so this connector only answers small bounded batches: the
``cve`` parameter is capped by the documented 2000-character limit. The
documented envelope (status, status-code, version, access, total, offset,
limit) is validated before anything becomes data — a real empty answer
keeps the full envelope with ``total`` 0 (verified live 2026-11-25), so a
bare ``{"data": []}`` is malformed, not a legitimate absence — and every
data entry must carry a well-formed cve id belonging to the requested set,
without duplicates, with finite ``epss``/``percentile`` values inside
[0, 1] and one shared effective ``date`` (a mixed-vintage answer is
incoherent); incoherent responses are rejected as malformed and never
cached.
An EPSS score is a predictive probability — every response carries the
limitations saying it must never be presented as confirmation of
exploitation, and an absent score is reported as absent, not as zero risk.
"""
from __future__ import annotations

import math
import re
import urllib.parse
from typing import Any

from intel.connectors.base import ContractConnector
from intel.connectors.contract import (
    MALFORMED_RESPONSE,
    ConnectorResponse,
    FreshnessState,
    SourceQuery,
    error_payload,
)

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE | re.ASCII)
_MAX_CVE_PARAM_CHARS = 2000  # documented limit including commas
_MAX_BATCH_IDS = 50
_EPSS_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Envelope fields of the documented EPSS data API response (verified live
# 2026-11-25: status, status-code, version, access, total, offset, limit
# and data; an empty answer keeps the full envelope with total 0 and an
# empty data array).
_EPSS_COUNT_FIELDS = ("status-code", "total", "offset", "limit")
_EPSS_TEXT_FIELDS = ("version", "access")


class EpssConnector(ContractConnector):
    """EPSS score lookups through the common interface."""

    source_id = "FIRST-EPSS"

    def _validate_params(self, query: SourceQuery) -> dict[str, Any]:
        raw = query.params.get("cve")
        ids: list[str]
        if isinstance(raw, (list, tuple)):
            ids = [str(item).strip().upper() for item in raw]
        else:
            single = str(raw or "").strip().upper()
            ids = [single] if single else []
        ids = [cve_id for cve_id in ids if cve_id]
        ids = list(dict.fromkeys(ids))  # a repeated id is one lookup, not two
        if not ids:
            raise ValueError("cve must be one CVE id or a list of CVE ids")
        for cve_id in ids:
            if not _CVE_ID.fullmatch(cve_id):
                raise ValueError(
                    f"invalid CVE id {cve_id!r}; expected the form CVE-YYYY-NNNN")
        if len(ids) > _MAX_BATCH_IDS:
            raise ValueError(
                f"batch too large: at most {_MAX_BATCH_IDS} CVE ids per lookup")
        joined = ",".join(ids)
        if len(joined) > _MAX_CVE_PARAM_CHARS:
            raise ValueError(
                "batch too large: the cve parameter is limited to "
                f"{_MAX_CVE_PARAM_CHARS} characters including commas")
        return {"cve": sorted(joined.split(","))}

    def _run(self, query: SourceQuery, params: dict[str, Any]) -> ConnectorResponse:
        ids = params["cve"]
        cache_key = self._cache_key(query.operation, params)
        servable = self._servable_cached_entry(cache_key, query.allow_stale)
        if servable is not None:
            entry, state, cache_state = servable
            payload, error = self._json_payload(query, entry.body)
            if error is None:
                return self._response_from_payload(
                    query, payload, ids, retrieved_at=entry.retrieved_at,
                    state=state, cache_state=cache_state)
            self._cache.invalidate(cache_key)  # a corrupt body never lingers
        url = f"{self._base_url}?{urllib.parse.urlencode({'cve': ','.join(ids)})}"
        response, error = self._fetch(query, url)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        payload, error = self._json_payload(query, response.body)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        result = self._response_from_payload(
            query, payload, ids, retrieved_at=response.retrieved_at,
            state=FreshnessState.FRESH, cache_state="miss")
        if result.ok:
            self._store_body(
                cache_key, response.body, response.content_type,
                response.retrieved_at, self._score_date(payload))
        return result

    # ------------------------------------------------------------ helpers
    def _score_date(self, payload: dict[str, Any]) -> str | None:
        data = payload.get("data")
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and item.get("date"):
                    return str(item["date"])
        return None

    def _epss_envelope_error(
        self, payload: dict[str, Any],
    ) -> dict[str, str] | None:
        """Validate the documented envelope before any score becomes data.

        The EPSS data API answers with a fixed envelope (verified live
        2026-11-25): ``status`` 'OK' with ``status-code`` 200 on success,
        ``version``/``access`` strings and the ``total``/``offset``/``limit``
        pagination counters. An empty answer keeps that full envelope with
        ``total`` 0, so a bare ``{"data": []}`` without metadata is not a
        legitimate empty answer. This lookup never paginates (bounded
        batches, default limit 100), so the whole answer must be in
        ``data``, ``offset`` must be 0 and ``total`` must match the page
        length exactly — a larger total means truncated data, a smaller one
        means invented rows.
        """
        status = payload.get("status")
        if not isinstance(status, str) or status != "OK":
            return error_payload(
                MALFORMED_RESPONSE,
                "EPSS response envelope is malformed: 'status' must be the "
                "documented success value 'OK'; nothing was cached and no "
                "data was invented")
        for field in _EPSS_COUNT_FIELDS:
            value = payload.get(field)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"EPSS response envelope is malformed: '{field}' must be "
                    "a non-negative integer; nothing was cached and no "
                    "data was invented")
        for field in _EPSS_TEXT_FIELDS:
            value = payload.get(field)
            if not isinstance(value, str) or not value:
                return error_payload(
                    MALFORMED_RESPONSE,
                    f"EPSS response envelope is malformed: '{field}' must be "
                    "a non-empty string; nothing was cached and no "
                    "data was invented")
        if payload["status-code"] != 200:
            return error_payload(
                MALFORMED_RESPONSE,
                f"EPSS response envelope is incoherent: 'status-code' "
                f"{payload['status-code']} with HTTP 200 (the transport "
                "already rejects HTTP >= 400); nothing was cached and no "
                "data was invented")
        if payload["offset"] != 0:
            return error_payload(
                MALFORMED_RESPONSE,
                f"EPSS response envelope is incoherent: 'offset' "
                f"{payload['offset']} but this lookup never paginates, so "
                "the answer must start at the first page; nothing was "
                "cached and no data was invented")
        data = payload.get("data")
        if not isinstance(data, list):
            return error_payload(
                MALFORMED_RESPONSE,
                "EPSS response is malformed: 'data' must be an array; "
                "nothing was cached and no data was invented")
        if payload["total"] != len(data):
            return error_payload(
                MALFORMED_RESPONSE,
                f"EPSS response envelope is incoherent: 'total' "
                f"{payload['total']} does not match the {len(data)} data "
                "entries (this lookup never paginates, so a mismatch means "
                "truncated or invented rows); nothing was cached and no "
                "data was invented")
        return None

    def _entry_date_error(
        self, item: dict[str, Any], cve_id: str,
        dates: set[str | None],
    ) -> str | None:
        """Type-check one entry's effective date and collect it.

        The date is provenance (the model vintage the score belongs to):
        a non-string value is never coerced, and all entries of one
        response must share the same vintage.
        """
        date = item.get("date")
        if date is not None and (not isinstance(date, str)
                                 or not _EPSS_DATE.fullmatch(date)):
            return (
                f"EPSS entry for {cve_id} carries a 'date' that is not a "
                "YYYY-MM-DD date string; the score's effective date is "
                "provenance, not decoration; failing closed instead of "
                "coercing it")
        dates.add(date if date else None)
        return None

    def _score_fields(
        self, item: dict[str, Any], cve_id: str,
    ) -> tuple[float, float, str | None]:
        """Parse and range-check one entry's epss/percentile pair.

        An EPSS score is a probability: both values must parse, be finite
        and stay inside [0, 1]. On error the returned message explains the
        rejection and the scores are never used.
        """
        try:
            score = float(str(item.get("epss")))
            percentile = float(str(item.get("percentile")))
        except (TypeError, ValueError):
            return 0.0, 0.0, (
                f"EPSS entry for {cve_id} has unparseable score fields; "
                "failing closed instead of guessing")
        if not (math.isfinite(score) and math.isfinite(percentile)
                and 0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0):
            return 0.0, 0.0, (
                f"EPSS entry for {cve_id} has a non-finite score or a "
                "score/percentile outside the [0, 1] range; failing "
                "closed instead of guessing")
        return score, percentile, None

    def _entry_record(
        self, item: Any, requested: set[str], returned: set[str],
        dates: set[str | None],
    ) -> tuple[str, float, float, str | None, str | None]:
        """Validate one data entry; return its record fields or a reason.

        On error the message explains the typed rejection and the other
        returned values are meaningless (the response is malformed and is
        never cached).
        """
        if not isinstance(item, dict):
            return "", 0.0, 0.0, None, (
                "EPSS response contains a non-object data entry")
        cve_id = str(item.get("cve", "")).upper()
        if not _CVE_ID.fullmatch(cve_id):
            return "", 0.0, 0.0, None, (
                f"EPSS data entry has an invalid cve id {cve_id!r}; "
                "failing closed instead of guessing")
        if cve_id in returned:
            return "", 0.0, 0.0, None, (
                f"EPSS data contains a duplicate entry for {cve_id}; "
                "one score per id is coherent, two are not; failing "
                "closed instead of guessing")
        if cve_id not in requested:
            return "", 0.0, 0.0, None, (
                f"EPSS returned a score for {cve_id}, which was not "
                "requested; the response does not answer the request "
                "and nothing was cached")
        score, percentile, message = self._score_fields(item, cve_id)
        if message is not None:
            return "", 0.0, 0.0, None, message
        date_error = self._entry_date_error(item, cve_id, dates)
        if date_error is not None:
            return "", 0.0, 0.0, None, date_error
        return cve_id, score, percentile, item.get("date"), None

    def _response_from_payload(
        self, query: SourceQuery, payload: dict[str, Any], ids: list[str], *,
        retrieved_at: str, state: FreshnessState, cache_state: str,
    ) -> ConnectorResponse:
        error = self._epss_envelope_error(payload)
        if error is not None:
            return self._error_response(query, error["error"], error["message"])
        requested = set(ids)
        records: list[dict[str, Any]] = []
        returned: set[str] = set()
        dates: set[str | None] = set()
        for item in payload["data"]:
            cve_id, score, percentile, date, message = self._entry_record(
                item, requested, returned, dates)
            if message is not None:
                return self._error_response(query, MALFORMED_RESPONSE, message)
            records.append({
                "cve_id": cve_id,
                "epss_score": score,
                "epss_percentile": percentile,
                "epss_date": date,
            })
            returned.add(cve_id)
        if len(dates) > 1:
            return self._error_response(
                query, MALFORMED_RESPONSE,
                "EPSS data entries carry different effective dates; one "
                "response is one model vintage, so mixed dates would let "
                "the provenance claim whichever came first; nothing was "
                "cached and no data was invented")
        if not records:
            return self._not_found_response(
                query,
                "EPSS returned no scores for the requested ids; an absent "
                "score is not evidence of absence of exploitation risk")
        missing = [cve_id for cve_id in ids if cve_id not in returned]
        coverage = (
            "EPSS estimates the probability of exploitation within 30 days; "
            "it is a prediction, never confirmation of exploitation")
        if missing:
            shown = ", ".join(missing[:5])
            more = "" if len(missing) <= 5 else f" (+{len(missing) - 5} more)"
            coverage += (
                f"; no score published for: {shown}{more} (absence of a score "
                "is not evidence of absence)")
        return ConnectorResponse(
            source_id=self.source_id, operation=query.operation,
            records=records,
            provenance=self._provenance(
                query, self._base_url, retrieved_at, self._score_date(payload)),
            freshness=state,
            cache_state=cache_state,
            coverage=coverage)


def build_epss_connector(
    entry: dict[str, Any], *, transport: Any, cache: Any,
) -> EpssConnector:
    """Factory registered for the FIRST-EPSS source id."""
    return EpssConnector(entry, transport=transport, cache=cache)
