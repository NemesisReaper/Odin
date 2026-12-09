#!/usr/bin/env python3
"""odin-gate: enforced write boundary CLI (git pre-commit hook, CI check, controlled patcher).

Honest security scope: this gate enforces ONLY writes that pass through `odin-gate validate`,
a git pre-commit hook / CI check, or `odin-gate apply-patch`. Direct filesystem writes that
bypass this gate are NOT prevented.
"""

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

import httpx


def _git_diff_paths(repo_dir: Path, *, staged: bool) -> list[str]:
    cmd = ["git", "-C", str(repo_dir), "diff", "--name-only"]
    if staged:
        cmd.append("--cached")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {proc.stderr.strip()}")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def validate_paths(
    *,
    api_url: str,
    token: str,
    lease_id: str,
    fencing_token: int,
    repo: str,
    paths: list[str],
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict]:
    if not paths:
        return True, {"allow": True, "code": "ok", "paths": []}
    url = f"{api_url.rstrip('/')}/v1/agent/validate-write"
    with httpx.Client(timeout=10.0, transport=transport) as client:
        resp = client.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={
                "lease_id": lease_id,
                "fencing_token": fencing_token,
                "repo": repo,
                "paths": paths,
            },
        )
    try:
        body = resp.json()
    except ValueError:
        body = {"error": {"code": "source_unavailable", "message": f"HTTP {resp.status_code}"}}
    return resp.status_code == 200 and body.get("allow") is True, body


def _require_env() -> tuple[str, str, str, int, str]:
    api_url = os.environ.get("ODIN_API_URL", "http://localhost:8000")
    repo = os.environ.get("ODIN_REPO", "odin")
    token = os.environ.get("ODIN_EXECUTION_TOKEN", "").strip()
    lease_id = os.environ.get("ODIN_LEASE_ID", "").strip()
    ft_raw = os.environ.get("ODIN_FENCING_TOKEN", "").strip()
    if not token or not lease_id or not ft_raw.isdigit():
        raise ValueError(
            "ODIN_EXECUTION_TOKEN, ODIN_LEASE_ID, and numeric ODIN_FENCING_TOKEN are required"
        )
    return api_url, repo, token, int(ft_raw), lease_id


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        api_url, env_repo, token, fencing_token, lease_id = _require_env()
    except ValueError as exc:
        print(f"odin-gate error: {exc}", file=sys.stderr)
        return 2

    repo = args.repo or env_repo
    if args.paths:
        paths = list(args.paths)
    else:
        paths = _git_diff_paths(Path(args.repo_dir), staged=args.staged)

    if not paths:
        print("odin-gate: no changed paths to validate")
        return 0

    ok, body = validate_paths(
        api_url=args.api_url or api_url,
        token=token,
        lease_id=lease_id,
        fencing_token=fencing_token,
        repo=repo,
        paths=paths,
    )
    if ok:
        print(f"odin-gate ALLOW ({len(paths)} path(s), fencing_token={fencing_token})")
        return 0

    err = body.get("error", {}) if isinstance(body, dict) else {}
    code = err.get("code", "permission_denied")
    msg = err.get("message", "Write blocked by odin-gate")
    print(f"odin-gate DENY [{code}]: {msg}", file=sys.stderr)
    return 1


def cmd_install_hook(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    hooks_dir = repo_dir / ".git" / "hooks"
    if not hooks_dir.exists():
        print(f"odin-gate error: {hooks_dir} does not exist (not a git repo?)", file=sys.stderr)
        return 2

    gate_script = Path(__file__).resolve()
    python_bin = args.python_bin or sys.executable
    hook_path = hooks_dir / "pre-commit"
    hook_body = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'exec "{python_bin}" "{gate_script}" validate --staged --repo-dir "{repo_dir}"\n'
    )
    hook_path.write_text(hook_body, encoding="utf-8")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"odin-gate: installed pre-commit hook at {hook_path}")
    return 0


def cmd_apply_patch(args: argparse.Namespace) -> int:
    """Controlled patcher: validates with odin-gate BEFORE writing; refuses on denial."""
    try:
        api_url, env_repo, token, fencing_token, lease_id = _require_env()
    except ValueError as exc:
        print(f"odin-gate error: {exc}", file=sys.stderr)
        return 2

    repo = args.repo or env_repo
    rel_path = args.path
    ok, body = validate_paths(
        api_url=args.api_url or api_url,
        token=token,
        lease_id=lease_id,
        fencing_token=fencing_token,
        repo=repo,
        paths=[rel_path],
    )
    if not ok:
        err = body.get("error", {}) if isinstance(body, dict) else {}
        code = err.get("code", "permission_denied")
        msg = err.get("message", "Patch blocked by odin-gate")
        print(f"odin-gate apply-patch DENY [{code}]: {msg}", file=sys.stderr)
        return 1

    repo_root = Path(args.repo_dir).resolve()
    dest = (repo_root / rel_path).resolve()
    if not str(dest).startswith(str(repo_root) + os.sep):
        print("odin-gate apply-patch DENY [invalid_scope]: path escapes repo root", file=sys.stderr)
        return 1

    content = (
        Path(args.content_file).read_text(encoding="utf-8")
        if args.content_file
        else (args.content or "")
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    print(f"odin-gate apply-patch ALLOW: wrote {rel_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="odin-gate", description="ContextGuard write gate CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate staged/changed paths against active lease")
    p_val.add_argument("--api-url", default=None)
    p_val.add_argument("--repo", default=None)
    p_val.add_argument("--repo-dir", default=".")
    p_val.add_argument("--staged", action="store_true")
    p_val.add_argument("--paths", nargs="*", default=None)
    p_val.set_defaults(func=cmd_validate)

    p_hook = sub.add_parser("install-hook", help="Install git pre-commit hook")
    p_hook.add_argument("--repo-dir", default=".")
    p_hook.add_argument("--python-bin", default=None)
    p_hook.set_defaults(func=cmd_install_hook)

    p_patch = sub.add_parser("apply-patch", help="Validate then write a file")
    p_patch.add_argument("--api-url", default=None)
    p_patch.add_argument("--repo", default=None)
    p_patch.add_argument("--repo-dir", default=".")
    p_patch.add_argument("--path", required=True)
    p_patch.add_argument("--content", default=None)
    p_patch.add_argument("--content-file", default=None)
    p_patch.set_defaults(func=cmd_apply_patch)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
