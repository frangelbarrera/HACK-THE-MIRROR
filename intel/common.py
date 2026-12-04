"""Dependency-free leaf module shared by ``intel.connectors`` and ``intel.nvd_index``.

This module is the bottom of the ``intel`` package: it imports only the
standard library and must never import ``intel.connectors``, ``intel.nvd_index``
or any other first-party package. It exists so the connector layer and the
local-index layer can share the pinned feed endpoints and the canonical NVD
CVE API 2.0 response normalizer without either side reaching into the other's
package (audit finding P1.5 / repo finding R-17).

- ``KEV_URL`` / ``EPSS_URL``: the single pinned download endpoints for the
  CISA KEV catalog and the FIRST EPSS score feed. ``intel.nvd_index.sync``
  re-exports them (the synchronizer downloads both feeds),
  ``intel.nvd_index.remote`` re-exports them (the bounded remote caches key
  on them) and ``intel.connectors.kev`` consumes ``KEV_URL`` to refuse any
  contract whose ``machine_readable_url`` differs from the documented feed.
- ``_to_record``: the canonical NVD CVE API 2.0 → record normalizer, moved
  verbatim from ``intel.nvd_index.remote`` (which re-exports it) so records
  produced by the existing MCP surface and by the NVD connector keep exactly
  one shape. ``_first_cvss`` is its CVSS-metrics helper, moved with it.
"""
from __future__ import annotations

import json
from typing import Any

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def _first_cvss(metrics: dict[str, Any]) -> tuple[str | None, float | None, str | None, str | None]:
    for version, field in (("4.0", "cvssMetricV40"), ("3.1", "cvssMetricV31"),
                           ("3.0", "cvssMetricV30"), ("2.0", "cvssMetricV2")):
        entries = metrics.get(field) or []
        if not entries:
            continue
        metric = entries[0]
        data = metric.get("cvssData", metric)
        return (
            version,
            data.get("baseScore"),
            data.get("vectorString"),
            metric.get("baseSeverity") or data.get("baseSeverity"),
        )
    return None, None, None, None


def _to_record(cve: dict[str, Any], retrieved_at: str) -> dict[str, Any] | None:
    cve_id = str(cve.get("id", "")).upper()
    if not cve_id:
        return None
    descriptions = [
        str(item.get("value", ""))
        for item in cve.get("descriptions", [])
        if item.get("lang") == "en"
    ]
    version, score, vector, severity = _first_cvss(cve.get("metrics", {}))
    cpes: list[str] = []
    seen: set[str] = set()
    truncated = False
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if not criteria or criteria in seen:
                    continue
                if len(cpes) == 50:
                    truncated = True
                    break
                seen.add(criteria)
                cpes.append(criteria)
            if truncated:
                break
        if truncated:
            break
    return {
        "cve_id": cve_id,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": " ".join(descriptions)[:800],
        "cvss_version": version,
        "cvss_base_score": score,
        "cvss_vector": vector,
        "severity": severity,
        "kev": False,
        "kev_date_added": None,
        "epss_score": None,
        "epss_percentile": None,
        "cpes_json": json.dumps(cpes),
        "cpes_truncated": int(truncated),
        "source": "nvd-api-2.0",
        "source_retrieved_at": retrieved_at,
    }
