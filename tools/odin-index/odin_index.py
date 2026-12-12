#!/usr/bin/env python3
"""Local CLI indexer (`odin-index`) for Python and TypeScript/JavaScript repositories.

Runs on the developer machine or in CI. Uploads ONLY structural graph metadata (paths,
symbols, edges, line numbers, declared architecture) — NEVER source code or comments.

Usage:
  odin-index snapshot --repo . --commit HEAD --repo-id <UUID> [--out snap.json] [--upload URL]
  odin-index diff --repo . --base <SHA> --head <SHA> --repo-id <UUID> [--upload URL]
"""

import argparse
import json
import os
import sys
from pathlib import Path
from uuid import UUID

import httpx
from odin_dependency_analysis import IndexerLimits, index_diff, index_repository


def _upload_snapshot(api_url: str, payload: dict, token: str) -> None:
    url = f"{api_url.rstrip('/')}/v1/ingest/snapshots"
    resp = httpx.post(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=30.0,
    )
    if resp.status_code >= 300:
        print(f"ERROR: upload failed ({resp.status_code}): {resp.text}", file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(resp.json(), indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="odin-index",
        description="ContextGuard static dependency graph indexer (Python & TS/JS)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("snapshot", "diff"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".", help="Path to local git repository")
        p.add_argument(
            "--repo-id",
            default=os.environ.get("ODIN_REPO_ID", "00000000-0000-0000-0000-000000000000"),
            help="Logical repository UUID registered in odin",
        )
        p.add_argument("--max-files", type=int, default=2000)
        p.add_argument("--max-nodes", type=int, default=20000)
        p.add_argument("--max-edges", type=int, default=50000)
        p.add_argument("--max-file-bytes", type=int, default=512 * 1024)
        p.add_argument("--out", help="Write snapshot JSON to file")
        p.add_argument(
            "--upload", help="Upload snapshot to odin API base URL (uses ODIN_INGEST_TOKEN)"
        )
        if name == "snapshot":
            p.add_argument("--commit", default="HEAD", help="Git commit SHA or ref")
            p.add_argument("--parent", default=None, help="Optional parent commit SHA")
        else:
            p.add_argument("--base", required=True, help="Base commit SHA")
            p.add_argument("--head", default="HEAD", help="Head commit SHA")

    args = parser.parse_args(argv)
    limits = IndexerLimits(
        max_files=args.max_files,
        max_nodes=args.max_nodes,
        max_edges=args.max_edges,
        max_file_bytes=args.max_file_bytes,
    )
    repo_path = Path(args.repo).resolve()
    repo_id = UUID(args.repo_id)

    if args.cmd == "snapshot":
        snap = index_repository(
            repo_path,
            repository_id=repo_id,
            commit_sha=args.commit,
            parent_sha=args.parent,
            limits=limits,
        )
    else:
        snap = index_diff(
            repo_path,
            repository_id=repo_id,
            base_sha=args.base,
            head_sha=args.head,
            limits=limits,
        )

    payload = snap.model_dump(mode="json")
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(
            f"odin-index: wrote {len(snap.nodes)} nodes, {len(snap.edges)} edges "
            f"(truncated={snap.truncated}, skipped={len(snap.skipped_files)}) -> {args.out}"
        )
    elif not args.upload:
        print(json.dumps(payload, indent=2))

    if args.upload:
        token = os.environ.get("ODIN_INGEST_TOKEN", "").strip()
        if not token:
            print(
                "ERROR: ODIN_INGEST_TOKEN environment variable is required for --upload",
                file=sys.stderr,
            )
            return 1
        _upload_snapshot(args.upload, payload, token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
