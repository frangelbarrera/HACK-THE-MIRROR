from __future__ import annotations

import pytest

from knowledge.csaf import CSAF_MAX_BRANCH_DEPTH, CSAFImportError, import_csaf_document


def _document_with_branch_depth(depth: int) -> dict:
    branch = {
        "category": "product_version",
        "name": "1.0",
        "product": {"product_id": "PID-1", "name": "Controller 1.0"},
    }
    for index in range(depth - 1):
        branch = {
            "category": "product_name",
            "name": f"Nested product {index}",
            "branches": [branch],
        }

    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "publisher": {
                "category": "vendor",
                "name": "Example",
                "namespace": "https://example.invalid",
            },
            "title": "Depth boundary test",
            "tracking": {
                "id": "EXAMPLE-DEPTH-1",
                "status": "final",
                "version": "1",
                "initial_release_date": "2026-01-01T00:00:00Z",
                "current_release_date": "2026-01-01T00:00:00Z",
                "revision_history": [
                    {
                        "date": "2026-01-01T00:00:00Z",
                        "number": "1",
                        "summary": "Initial release",
                    }
                ],
            },
        },
        "product_tree": {"branches": [branch]},
    }


def test_product_tree_accepts_the_documented_maximum_branch_depth():
    assert CSAF_MAX_BRANCH_DEPTH == 25
    imported = import_csaf_document(_document_with_branch_depth(CSAF_MAX_BRANCH_DEPTH))

    assert imported["integrity"]["product_count"] == 1
    assert len(imported["products"][0]["branch_path"]) == CSAF_MAX_BRANCH_DEPTH


def test_product_tree_rejects_branch_depth_above_documented_maximum():
    with pytest.raises(CSAFImportError, match="branch depth limit of 25"):
        import_csaf_document(_document_with_branch_depth(CSAF_MAX_BRANCH_DEPTH + 1))
