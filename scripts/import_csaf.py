"""Import a local CSAF 2.0 JSON advisory into a deterministic indexed JSON record."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from knowledge.csaf import (
    CSAF_MAX_SOURCE_BYTES,
    CSAFImportError,
    import_csaf_document,
    load_csaf_json_bytes,
    serialize_csaf_import,
)
from knowledge.csaf_store import store_csaf_revision


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local CSAF 2.0 JSON document")
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", "-o", type=Path, help="write indexed JSON to this path; default: stdout")
    destination.add_argument(
        "--store-dir", type=Path,
        help="append this advisory revision to an immutable local revision store",
    )
    parser.add_argument(
        "--check-only", action="store_true",
        help="validate and print an import summary without writing a record",
    )
    parser.add_argument(
        "--retrieved-at", default=None,
        help="operator-reported RFC 3339 retrieval time (requires --source-url and --store-dir)",
    )
    parser.add_argument(
        "--source-url", default=None,
        help="operator-reported HTTPS advisory URL (requires --retrieved-at and --store-dir)",
    )
    args = parser.parse_args(argv)
    try:
        if (args.retrieved_at is None) != (args.source_url is None):
            raise CSAFImportError("--retrieved-at and --source-url must be supplied together")
        if args.retrieved_at is not None and not args.store_dir:
            raise CSAFImportError("--retrieved-at and --source-url require --store-dir")
        with args.input.open("rb") as source_stream:
            source_bytes = source_stream.read(CSAF_MAX_SOURCE_BYTES + 1)
        source_document = load_csaf_json_bytes(source_bytes, str(args.input))
        imported = import_csaf_document(source_document)
        if args.check_only and args.store_dir:
            raise CSAFImportError("--check-only cannot be combined with --store-dir")
        if args.store_dir:
            captured_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            result = store_csaf_revision(
                imported,
                args.store_dir,
                source_bytes=source_bytes,
                captured_at=captured_at,
                source_name=args.input.name,
                retrieved_at=args.retrieved_at,
                source_url=args.source_url,
            )
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
            return 0
        if args.check_only:
            print(json.dumps({
                "status": "PASS",
                "advisory_id": imported["advisory_id"],
                "product_count": imported["integrity"]["product_count"],
                "product_group_count": imported["integrity"]["product_group_count"],
                "relationship_count": imported["integrity"]["relationship_count"],
                "vulnerability_count": imported["integrity"]["vulnerability_count"],
                "automatic_applicability": False,
            }, ensure_ascii=False, sort_keys=True))
            return 0
        payload = serialize_csaf_import(imported)
        if args.output:
            if args.output.resolve() == args.input.resolve():
                raise CSAFImportError("output path must not overwrite the input CSAF document")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload, encoding="utf-8")
            print(args.output)
        else:
            sys.stdout.write(payload)
        return 0
    except (ValueError, OSError) as exc:
        print(f"CSAF import failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
