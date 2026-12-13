"""Unit tests for Step 8 capability inventory checker and Forge manifest checker."""

import json
from pathlib import Path

from scripts.check_inventory import INVENTORY_JSON, validate_inventory
from scripts.check_manifest import check_manifest


def test_real_capability_inventory_passes_validation() -> None:
    data = json.loads(INVENTORY_JSON.read_text(encoding="utf-8"))
    assert validate_inventory(data) == []


def test_capability_inventory_checker_catches_missing_tests_and_paths() -> None:
    bad = {
        "capabilities": [
            {
                "id": "BAD-1",
                "module": "M1",
                "name": "No test",
                "status": "working",
                "summary": "Claimed working without test",
                "tests": [],
                "docs": [],
                "make_targets": [],
            },
            {
                "id": "BAD-2",
                "module": "M1",
                "name": "Missing refs",
                "status": "partial",
                "summary": "References nonexistent files",
                "tests": ["tests/unit/does_not_exist.py::test_nope"],
                "docs": ["docs/does_not_exist.md"],
                "make_targets": ["nonexistent-target"],
            },
        ]
    }
    errors = validate_inventory(bad)
    assert any("BAD-1" in e and "no test reference" in e for e in errors)
    assert any("BAD-2" in e and "test reference not found" in e for e in errors)
    assert any("BAD-2" in e and "doc file not found" in e for e in errors)
    assert any("BAD-2" in e and "Makefile target not found" in e for e in errors)


def test_real_forge_manifest_passes_and_bad_manifest_fails(tmp_path: Path) -> None:
    assert check_manifest() == []

    bad_manifest = tmp_path / "manifest.yml"
    bad_manifest.write_text(
        "remotes:\n"
        "  - key: odin-backend\n"
        "    baseUrl: ${REMOTE_BASE_URL}\n"
        "permissions:\n"
        "  scopes:\n"
        "    - read:jira-work\n"
        "    - write:jira-work\n"
        "  external:\n"
        "    fetch:\n"
        "      backend:\n"
        "        - address: '*.example.com'\n",
        encoding="utf-8",
    )
    errs = check_manifest(bad_manifest)
    assert any("Disallowed write/manage scope" in e for e in errs)
    assert any("Wildcard" in e for e in errs)
