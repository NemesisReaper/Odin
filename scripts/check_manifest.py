#!/usr/bin/env python3
"""Verify `apps/forge/manifest.yml` against approved least-privilege scopes & remote rules.

Checks:
- Scopes match the exact approved 4-scope list (no write/manage scopes).
- Exactly one remote (`odin-backend`) with `baseUrl: ${REMOTE_BASE_URL}`.
- No wildcard egress (`*`) anywhere under `permissions.external`.
"""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "apps" / "forge" / "manifest.yml"

APPROVED_SCOPES = [
    "read:jira-work",
    "read:page:confluence",
    "read:confluence-content.summary",
    "read:app-user-token",
]


def check_manifest(path: Path = MANIFEST_PATH) -> list[str]:
    errors: list[str] = []
    if not path.is_file():
        return [f"Manifest not found: {path}"]

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    perms = data.get("permissions") or {}
    scopes = list(perms.get("scopes") or [])

    if sorted(scopes) != sorted(APPROVED_SCOPES):
        errors.append(f"Scopes mismatch: got {scopes}, expected exactly {APPROVED_SCOPES}")

    for s in scopes:
        lower = str(s).lower()
        if lower.startswith(("write:", "manage:", "delete:", "admin:")):
            errors.append(f"Disallowed write/manage scope present: {s}")

    remotes = list(data.get("remotes") or [])
    if len(remotes) != 1:
        errors.append(f"Expected exactly 1 remote, found {len(remotes)}")
    else:
        r0 = remotes[0]
        if r0.get("key") != "odin-backend":
            errors.append(f"Unexpected remote key: {r0.get('key')!r}")
        if r0.get("baseUrl") != "${REMOTE_BASE_URL}":
            errors.append(
                f"Remote baseUrl must be '${{REMOTE_BASE_URL}}', got {r0.get('baseUrl')!r}"
            )

    # Check external permissions for wildcards or non-remote URLs.
    ext = perms.get("external") or {}
    ext_text = yaml.safe_dump(ext)
    if "*" in ext_text:
        errors.append("Wildcard '*' is forbidden in permissions.external")

    fetch_backend = (ext.get("fetch") or {}).get("backend") or []
    if fetch_backend != [{"remote": "odin-backend"}]:
        errors.append(
            "permissions.external.fetch.backend must reference only odin-backend; "
            f"got {fetch_backend}"
        )

    return errors


def main() -> int:
    errors = check_manifest()
    if errors:
        print("Manifest check FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"Manifest check OK ({len(APPROVED_SCOPES)} approved scopes, 1 remote, no wildcards).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
