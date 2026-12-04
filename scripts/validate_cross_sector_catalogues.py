"""Validate the cross-sector catalogue and evidence-ledger contract."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

REQUIRED_POLICY_FIELDS = {
    "exhaustive_claim",
    "no_exploit_code_no_payloads_no_credentials",
    "port_match_confirms_vulnerability",
    "protocol_presence_does_not_imply_enabled_or_exposed",
    "authorizes_active_testing",
    "counts_summed_across_record_classes",
    "promotion_to_curated_knowledge_requires_separate_review",
    "unverifiable_facts_remain_UNKNOWN",
}
REQUIRED_FILES = ("catalogue.yaml", "evidence_ledger.jsonl")


def _parse_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"line {line_number}: JSONL record is not an object")
        records.append(value)
    return records


def validate_domain(domain: Path) -> list[str]:
    errors: list[str] = []
    for filename in REQUIRED_FILES:
        path = domain / filename
        if not path.is_file():
            errors.append(f"{domain}: missing {filename}")

    catalogue_path = domain / "catalogue.yaml"
    if catalogue_path.is_file():
        try:
            document = yaml.safe_load(catalogue_path.read_text(encoding="utf-8"))
            if not isinstance(document, dict):
                errors.append(f"{catalogue_path}: root must be a mapping")
            else:
                policy = document.get("policy")
                if not isinstance(policy, dict):
                    errors.append(f"{catalogue_path}: policy must be a mapping")
                else:
                    missing = REQUIRED_POLICY_FIELDS - set(policy)
                    if missing:
                        errors.append(
                            f"{catalogue_path}: missing policy fields: {', '.join(sorted(missing))}"
                        )
                sources = document.get("sources")
                if not isinstance(sources, list):
                    errors.append(f"{catalogue_path}: sources must be a list")
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{catalogue_path}: YAML parse error: {exc}")

    ledger_path = domain / "evidence_ledger.jsonl"
    if ledger_path.is_file():
        try:
            _parse_jsonl(ledger_path)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{ledger_path}: JSONL parse error: {exc}")

    return errors


def validate_root(root: Path) -> list[str]:
    if not root.is_dir():
        return [f"root does not exist or is not a directory: {root}"]
    errors: list[str] = []
    domains = sorted(path for path in root.iterdir() if path.is_dir())
    if not domains:
        errors.append(f"no domain directories found under {root}")
    for domain in domains:
        errors.extend(validate_domain(domain))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=Path("research/cti/cross-sector"),
        help="cross-sector root directory (default: research/cti/cross-sector)",
    )
    args = parser.parse_args(argv)
    errors = validate_root(args.root)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAIL: {len(errors)} error(s)")
        return 1
    domain_count = sum(1 for path in args.root.iterdir() if path.is_dir())
    print(f"PASS: validated {domain_count} cross-sector domain(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
