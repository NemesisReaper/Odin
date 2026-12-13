#!/usr/bin/env python3
"""External smoke check (`make smoke-prod PUBLIC_URL=https://...`).

Hits `/health`, `/ready`, and one unauthenticated negative check (`/v1/whoami` -> 401),
exiting non-zero on any failure.
"""

import argparse
import os
import sys

import httpx


def run_smoke(public_url: str, *, insecure_tls: bool = False) -> int:
    base = public_url.rstrip("/")
    with httpx.Client(verify=not insecure_tls, timeout=60.0) as client:
        r0 = client.head(f"{base}/health")
        if r0.status_code != 200:
            print(f"FAIL HEAD /health: {r0.status_code}", file=sys.stderr)
            return 1
        print("OK   HEAD /health -> 200")

        r1 = client.get(f"{base}/health")
        if r1.status_code != 200 or r1.json().get("status") != "ok":
            print(f"FAIL /health: {r1.status_code} {r1.text}", file=sys.stderr)
            return 1
        print(f"OK   /health -> {r1.json()}")

        r2 = client.get(f"{base}/ready")
        if r2.status_code != 200 or not r2.json().get("ready"):
            print(f"FAIL /ready: {r2.status_code} {r2.text}", file=sys.stderr)
            return 1
        print("OK   /ready  -> ready=True")

        r3 = client.get(f"{base}/v1/whoami")
        err_code = (
            r3.json().get("error", {}).get("code")
            if r3.headers.get("content-type", "").startswith("application/json")
            else None
        )
        if r3.status_code != 401 or err_code != "unauthenticated":
            print(f"FAIL /v1/whoami (negative auth): {r3.status_code} {r3.text}", file=sys.stderr)
            return 1
        print(f"OK   /v1/whoami (unauthenticated) -> 401 {err_code}")

    print("smoke-prod: PASSED.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test deployed odin endpoint")
    parser.add_argument("public_url", nargs="?", default=os.environ.get("PUBLIC_URL", ""))
    parser.add_argument("--insecure-tls", action="store_true")
    args = parser.parse_args()
    if not args.public_url:
        print(
            "ERROR: PUBLIC_URL is required (e.g. make smoke-prod PUBLIC_URL=https://...)",
            file=sys.stderr,
        )
        return 1
    return run_smoke(args.public_url, insecure_tls=args.insecure_tls)


if __name__ == "__main__":
    raise SystemExit(main())
