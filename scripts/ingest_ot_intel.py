"""Offline normalizer for CVE JSON 5 and CISA KEV snapshots.

No network access, tool installation or command execution occurs here.
"""
from __future__ import annotations

import argparse
import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import yaml


def _first_text(items: list[dict[str, Any]], lang: str = "en") -> str:
    for item in items:
        if item.get("lang") == lang and item.get("value"):
            return str(item["value"]).strip()
    return ""


def normalize_cve(record: dict[str, Any], reviewed_at: str) -> dict[str, Any]:
    meta = record.get("cveMetadata", {})
    cna = record.get("containers", {}).get("cna", {})
    cve_id = str(meta.get("cveId", ""))
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("input is not a published CVE JSON 5 record")
    affected = []
    for product in cna.get("affected", []):
        versions = [
            {
                "version": v.get("version"),
                "less_than": v.get("lessThan"),
                "less_than_or_equal": v.get("lessThanOrEqual"),
                "version_type": v.get("versionType"),
            }
            for v in product.get("versions", [])
            if v.get("status") == "affected"
        ]
        if versions:
            affected.append({
                "vendor": product.get("vendor"),
                "product": product.get("product"),
                "platforms": product.get("platforms", []),
                "versions": versions,
            })
    references = sorted({
        str(ref["url"]) for ref in cna.get("references", [])
        if isinstance(ref, dict) and str(ref.get("url", "")).startswith("https://")
    })
    cwes = sorted({
        desc["cweId"]
        for problem in cna.get("problemTypes", [])
        for desc in problem.get("descriptions", [])
        if desc.get("cweId")
    })
    return {
        "schema_version": 1,
        "cve_id": cve_id,
        "title": cna.get("title") or cve_id,
        "record_type": "imported_cve_json_5_metadata",
        "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "reviewed_at": reviewed_at,
        "description": _first_text(cna.get("descriptions", [])),
        "affected_products": affected,
        "cwe": cwes,
        "source_metrics": cna.get("metrics", []),
        "references": references,
        "applicability_policy": (
            "Imported version expressions are metadata only. A reviewer must "
            "confirm exact vendor/model/version semantics before creating an "
            "active posture predicate."
        ),
        "execution_policy": {
            "exploit_content_included": False,
            "automatic_device_actions": False,
            "permitted_automation": "metadata import, inventory matching review and clone-only simulation",
        },
    }


def normalize_kev(data: dict[str, Any], reviewed_at: str) -> dict[str, Any]:
    catalog = data.get("vulnerabilities")
    if not isinstance(catalog, list):
        raise ValueError("KEV snapshot must contain a vulnerabilities list")
    items = []
    for entry in catalog:
        cve = str(entry.get("cveID", ""))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        items.append({
            "cve_id": cve,
            "vendor": entry.get("vendorProject"),
            "product": entry.get("product"),
            "name": entry.get("vulnerabilityName"),
            "date_added": entry.get("dateAdded"),
            "due_date": entry.get("dueDate"),
            "required_action": entry.get("requiredAction"),
            "known_ransomware_use": entry.get("knownRansomwareCampaignUse"),
            "notes": entry.get("notes"),
        })
    return {
        "schema_version": 1,
        "catalog": "CISA Known Exploited Vulnerabilities",
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "reviewed_at": reviewed_at,
        "count": len(items),
        "vulnerabilities": sorted(items, key=lambda item: item["cve_id"]),
        "source": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    }


def _load(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected JSON object")
    return data


def _validate_reviewed_at(value: str) -> str:
    try:
        parsed = date.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("--reviewed-at must be a valid ISO date in YYYY-MM-DD format") from exc
    if parsed.isoformat() != value:
        raise ValueError("--reviewed-at must be a valid ISO date in YYYY-MM-DD format")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cve-json", type=Path)
    parser.add_argument("--kev-json", type=Path)
    parser.add_argument("--reviewed-at", required=True, help="Review date YYYY-MM-DD")
    parser.add_argument("--output-dir", type=Path, help="Write YAML here; otherwise print to stdout")
    args = parser.parse_args()
    if not args.cve_json and not args.kev_json:
        parser.error("provide --cve-json and/or --kev-json")
    try:
        reviewed_at = _validate_reviewed_at(args.reviewed_at)
    except ValueError as exc:
        parser.error(str(exc))
    records = []
    if args.cve_json:
        record = normalize_cve(_load(args.cve_json), reviewed_at)
        records.append((record["cve_id"] + ".yaml", record))
    if args.kev_json:
        record = normalize_kev(_load(args.kev_json), reviewed_at)
        records.append(("cisa-kev-snapshot.yaml", record))
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for filename, record in records:
            target = args.output_dir / filename
            target.write_text(yaml.safe_dump(record, sort_keys=False, allow_unicode=True), encoding="utf-8")
            print(target)
    else:
        for filename, record in records:
            print(f"# {filename}")
            print(yaml.safe_dump(record, sort_keys=False, allow_unicode=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
