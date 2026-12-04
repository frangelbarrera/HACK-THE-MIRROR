"""Read-only listing and integrity verification for a local CSAF revision store."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from knowledge.csaf_store import inspect_csaf_store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("store_dir", type=Path, help="local CSAF revision store directory")
    parser.add_argument(
        "--format", choices=("text", "json"), default="text",
        help="report format (default: text)",
    )
    args = parser.parse_args(argv)

    report = inspect_csaf_store(args.store_dir)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    else:
        summary = report["summary"]
        print(
            f"CSAF store verification: {report['status']} "
            f"(advisories={summary['advisory_count']}, "
            f"revisions={summary['revision_count']}, "
            f"errors={summary['error_count']}, warnings={summary['warning_count']})"
        )
        for advisory in report["advisories"]:
            print(
                f"\n{advisory['publisher_namespace']} :: {advisory['advisory_id']} "
                f"[{advisory['identity_sha256']}]"
            )
            for revision in advisory["revisions"]:
                print(
                    f"  - version={revision['version']} "
                    f"sha256={revision['source_sha256']} [verified]"
                )
                print(f"    {revision['path']}")
        for item in report["findings"]:
            print(
                f"{item['level']} {item['code']} {item['path']}: {item['message']}"
            )
        print(f"\nScope: {report['verification_scope']}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
