#!/usr/bin/env python3
"""Verify `docs/product/capability-inventory.json` against the real repo and optionally
regenerate `docs/product/capability-inventory.md` and the README top summary.

Exit non-zero if:
- Any `working` or `partial` capability references a test file, test function, doc file, or
  Makefile target that does not exist.
- Any `working` capability has zero test references.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_JSON = ROOT / "docs" / "product" / "capability-inventory.json"
INVENTORY_MD = ROOT / "docs" / "product" / "capability-inventory.md"
README_MD = ROOT / "README.md"
MAKEFILE = ROOT / "Makefile"

_MAKE_TARGET_RE = re.compile(r"^([a-zA-Z0-9_-]+)\s*:", re.M)


def _load_make_targets() -> set[str]:
    if not MAKEFILE.is_file():
        return set()
    return set(_MAKE_TARGET_RE.findall(MAKEFILE.read_text(encoding="utf-8")))


def _test_ref_exists(ref: str) -> bool:
    if "::" not in ref:
        return False
    file_part, func_name = ref.split("::", 1)
    test_file = ROOT / file_part
    if not test_file.is_file():
        return False
    content = test_file.read_text(encoding="utf-8")
    return bool(re.search(rf"^\s*(?:async\s+)?def\s+{re.escape(func_name)}\s*\(", content, re.M))


def validate_inventory(data: dict) -> list[str]:
    errors: list[str] = []
    make_targets = _load_make_targets()
    caps = data.get("capabilities") or []
    if not caps:
        errors.append("Inventory has no capabilities")
        return errors

    for cap in caps:
        cid = cap.get("id", "<missing-id>")
        status = cap.get("status")
        if status not in ("working", "partial", "roadmap"):
            errors.append(f"{cid}: invalid status {status!r}")
            continue
        tests = cap.get("tests") or []
        docs = cap.get("docs") or []
        targets = cap.get("make_targets") or []

        if status == "working" and not tests:
            errors.append(f"{cid}: marked 'working' but has no test reference")

        if status in ("working", "partial"):
            for tref in tests:
                if not _test_ref_exists(tref):
                    errors.append(f"{cid}: test reference not found: {tref}")
            for dref in docs:
                if not (ROOT / dref).is_file():
                    errors.append(f"{cid}: doc file not found: {dref}")
            for mref in targets:
                if mref not in make_targets:
                    errors.append(f"{cid}: Makefile target not found: {mref}")

    return errors


def render_inventory_markdown(data: dict) -> str:
    caps = data["capabilities"]
    counts = {"working": 0, "partial": 0, "roadmap": 0}
    for c in caps:
        counts[c["status"]] += 1

    lines: list[str] = [
        "# ContextGuard (`odin`) — Honest Capability Inventory",
        "",
        "> Generated from `docs/product/capability-inventory.json` "
        "and verified by `scripts/check_inventory.py`.",
        "",
        "## Summary Counts",
        "",
        "| Status | Count |",
        "| :--- | ---: |",
        f"| `working` (verified by tests/demos) | {counts['working']} |",
        f"| `partial` (implemented with documented limits) | {counts['partial']} |",
        f"| `roadmap` (not yet implemented) | {counts['roadmap']} |",
        f"| **Total tracked capabilities** | **{len(caps)}** |",
        "",
        "### Merged Duplicates",
        *[f"- {m}" for m in data.get("merged_duplicates", [])],
        "",
        "### Modules",
        *[f"- {m}" for m in data.get("modules", [])],
        "",
        "### Honest Limits",
        *[f"- {lim}" for lim in data.get("honest_limits", [])],
        "",
        "## Capability Matrix",
        "",
        "| ID | Module | Capability | Status | What Actually Exists | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for c in caps:
        ev_parts: list[str] = []
        ev_parts.extend(f"`{t}`" for t in c.get("tests", []))
        ev_parts.extend(f"`make {m}`" for m in c.get("make_targets", []))
        ev_parts.extend(f"`{d}`" for d in c.get("docs", []))
        ev_str = "; ".join(ev_parts) if ev_parts else "—"
        lines.append(
            f"| {c['id']} | {c['module']} | {c['name']} "
            f"| `{c['status']}` | {c['summary']} | {ev_str} |"
        )

    lines.append("")
    return "\n".join(lines)


def render_readme_summary(data: dict) -> str:
    caps = data["capabilities"]
    counts = {"working": 0, "partial": 0, "roadmap": 0}
    for c in caps:
        counts[c["status"]] += 1

    limits_md = "\n".join(f"- {lim}" for lim in data.get("honest_limits", []))
    return (
        "<!-- INVENTORY:START -->\n"
        "**ContextGuard (`odin`)** is a deterministic engineering-intelligence and "
        "agent-governance Forge app for software teams using Jira and Confluence. "
        "It gives engineering leads tenant-isolated evidence, exclusive agent write leases "
        "with fencing tokens, continuous decision drift detection, static blast-radius "
        "analysis, and requirements traceability.\n\n"
        "- **Install link**: `<INSTALL_LINK_PLACEHOLDER>` *(populated upon production deploy)*\n"
        "- **Full inventory**: see "
        "[docs/product/capability-inventory.md](docs/product/capability-inventory.md)\n\n"
        "| Capability Status | Count |\n"
        "| :--- | ---: |\n"
        f"| Working (tested & verified) | {counts['working']} |\n"
        f"| Partial (scoped / pending prod config) | {counts['partial']} |\n"
        f"| Roadmap (not yet built) | {counts['roadmap']} |\n\n"
        "**Honest Limits**\n"
        f"{limits_md}\n"
        "<!-- INVENTORY:END -->"
    )


def update_readme(data: dict) -> None:
    block = render_readme_summary(data)
    text = README_MD.read_text(encoding="utf-8") if README_MD.is_file() else "# odin\n\n"
    if "<!-- INVENTORY:START -->" in text and "<!-- INVENTORY:END -->" in text:
        new_text = re.sub(
            r"<!-- INVENTORY:START -->.*?<!-- INVENTORY:END -->",
            block,
            text,
            flags=re.S,
        )
    else:
        lines = text.splitlines(keepends=True)
        if lines and lines[0].startswith("#"):
            new_text = lines[0] + "\n" + block + "\n\n" + "".join(lines[1:])
        else:
            new_text = block + "\n\n" + text
    README_MD.write_text(new_text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate & generate capability inventory docs")
    parser.add_argument("--generate", action="store_true", help="Regenerate inventory MD & README")
    args = parser.parse_args()

    data = json.loads(INVENTORY_JSON.read_text(encoding="utf-8"))
    errors = validate_inventory(data)
    if errors:
        print("Capability inventory validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if args.generate:
        INVENTORY_MD.write_text(render_inventory_markdown(data), encoding="utf-8")
        update_readme(data)
        print(f"Generated {INVENTORY_MD.relative_to(ROOT)} and updated README.md.")

    print(f"Capability inventory OK ({len(data['capabilities'])} entries verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
