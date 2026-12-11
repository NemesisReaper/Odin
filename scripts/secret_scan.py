#!/usr/bin/env python3
"""Lightweight secret scanner for tracked repo files and git history (`make audit`)."""

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("atlassian_api_token", re.compile(r"\bATATT3x[A-Za-z0-9_\-=]{20,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("forge_api_token_env", re.compile(r"FORGE_API_TOKEN\s*=\s*['\"]?[A-Za-z0-9_\-]{20,}")),
]

ALLOWLIST_PATH_PREFIXES = (
    "tests/",
    "scripts/secret_scan.py",
)


def _scan_text(source: str, content: str) -> list[str]:
    findings: list[str] = []
    for name, pat in PATTERNS:
        for match in pat.finditer(content):
            snippet = match.group(0)[:24] + "..."
            findings.append(f"{source}: matched {name} ({snippet})")
    return findings


def scan_working_tree() -> list[str]:
    findings: list[str] = []
    tracked = subprocess.check_output(
        ["git", "ls-files"],  # noqa: S607
        cwd=str(REPO_ROOT),
        text=True,
    ).splitlines()
    for rel in tracked:
        if rel.startswith(ALLOWLIST_PATH_PREFIXES):
            continue
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(_scan_text(rel, text))
    return findings


def scan_git_history() -> list[str]:
    findings: list[str] = []
    log_out = subprocess.check_output(
        ["git", "log", "--all", "-p", "--", ".", ":!tests/*", ":!scripts/secret_scan.py"],  # noqa: S607
        cwd=str(REPO_ROOT),
        text=True,
        errors="replace",
    )
    current_commit = "unknown"
    for line in log_out.splitlines():
        if line.startswith("commit "):
            current_commit = line.split()[1][:10]
        elif line.startswith("+") and not line.startswith("+++"):
            for name, pat in PATTERNS:
                if pat.search(line):
                    findings.append(f"git:{current_commit}: matched {name}")
    return findings


def main() -> int:
    findings = scan_working_tree() + scan_git_history()
    if findings:
        print("SECRET SCAN FAILED:", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("secret-scan: OK (0 secrets found in tracked files and git history).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
