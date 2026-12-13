#!/usr/bin/env python3
"""Build a throwaway 2-commit git repo demonstrating hidden dependencies and rule violations.

Layout:
  odin-architecture.yml   Declares `contracts`, `auth-service`, `api-gateway`;
                          api-gateway may depend ONLY on `contracts`.
  packages/contracts/claims_schema.py
  services/auth_service/claims.py       (builds sub, scope, tier)
  services/api_gateway/middleware.py    (clean in Commit 1; imports auth_service in Commit 2)

Commit 1 (base): clean architecture, zero violations.
Commit 2 (head, message references KAN-1): modifies `build_claims` and plants the hidden
dependency + forbidden_import violation `api-gateway -> auth-service`.
"""

import argparse
import subprocess
from pathlib import Path

ARCH_YML = """components:
  - name: contracts
    paths:
      - "packages/contracts/**"
    owner: platform-arch
  - name: auth-service
    paths:
      - "services/auth_service/**"
    owner: auth-team
  - name: api-gateway
    paths:
      - "services/api_gateway/**"
    owner: edge-team

allowed_deps:
  api-gateway:
    - contracts
  auth-service:
    - contracts

rules:
  - id: no-gateway-to-auth-internals
    kind: forbidden_import
    severity: high
    from_component: api-gateway
    to_component: auth-service
    description: "api-gateway must depend only on contracts, never auth-service internals"
"""


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(repo),
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()


def create_demo_repo(target_dir: Path) -> tuple[str, str]:
    """Create the 2-commit demo repo at `target_dir` and return `(base_sha, head_sha)`."""
    target_dir.mkdir(parents=True, exist_ok=True)
    _git(target_dir, "init", "-b", "main")
    _git(target_dir, "config", "user.email", "demo@odin.local")
    _git(target_dir, "config", "user.name", "Odin Demo")

    (target_dir / "odin-architecture.yml").write_text(ARCH_YML, encoding="utf-8")

    (target_dir / "packages" / "contracts").mkdir(parents=True, exist_ok=True)
    (target_dir / "packages" / "contracts" / "__init__.py").write_text("", encoding="utf-8")
    (target_dir / "packages" / "contracts" / "claims_schema.py").write_text(
        '"""Shared public claim keys."""\n\n'
        'REQUIRED_CLAIMS = ("sub", "scope", "tier")\n\n'
        "def validate_claim_keys(claims: dict) -> bool:\n"
        "    return all(k in claims for k in REQUIRED_CLAIMS)\n",
        encoding="utf-8",
    )

    (target_dir / "services" / "auth_service").mkdir(parents=True, exist_ok=True)
    (target_dir / "services" / "auth_service" / "__init__.py").write_text("", encoding="utf-8")
    (target_dir / "services" / "auth_service" / "claims.py").write_text(
        "from packages.contracts.claims_schema import validate_claim_keys\n\n"
        "def build_claims(sub: str, scope: str) -> dict:\n"
        '    claims = {"sub": sub, "scope": scope, "tier": "standard"}\n'
        "    assert validate_claim_keys(claims)\n"
        "    return claims\n",
        encoding="utf-8",
    )

    (target_dir / "services" / "api_gateway").mkdir(parents=True, exist_ok=True)
    (target_dir / "services" / "api_gateway" / "__init__.py").write_text("", encoding="utf-8")
    (target_dir / "services" / "api_gateway" / "middleware.py").write_text(
        "from packages.contracts.claims_schema import validate_claim_keys\n\n"
        "def verify_request_claims(claims: dict) -> bool:\n"
        "    return validate_claim_keys(claims)\n",
        encoding="utf-8",
    )
    (target_dir / "services" / "api_gateway" / "router.py").write_text(
        "from services.api_gateway.middleware import verify_request_claims\n\n"
        "def handle_api_request(claims: dict) -> int:\n"
        "    return 200 if verify_request_claims(claims) else 401\n",
        encoding="utf-8",
    )

    _git(target_dir, "add", ".")
    _git(target_dir, "commit", "-m", "chore: initial clean architecture")
    base_sha = _git(target_dir, "rev-parse", "HEAD")

    # Commit 2 (KAN-1): modify claims builder AND plant hidden dependency / rule violation.
    (target_dir / "services" / "auth_service" / "claims.py").write_text(
        "from packages.contracts.claims_schema import validate_claim_keys\n\n"
        'def build_claims(sub: str, scope: str, tier: str = "pro") -> dict:\n'
        '    claims = {"sub": sub, "scope": scope, "tier": tier}\n'
        "    assert validate_claim_keys(claims)\n"
        "    return claims\n",
        encoding="utf-8",
    )
    (target_dir / "services" / "api_gateway" / "middleware.py").write_text(
        "from packages.contracts.claims_schema import validate_claim_keys\n"
        "from services.auth_service.claims import build_claims\n\n"
        "def verify_request_claims(claims: dict) -> bool:\n"
        "    return validate_claim_keys(claims)\n\n"
        "def mint_gateway_fallback(sub: str) -> dict:\n"
        '    return build_claims(sub, "read", tier="fallback")\n',
        encoding="utf-8",
    )

    (target_dir / "services" / "auth_service" / "revocation.py").write_text(
        '"""Revocation check for refresh tokens (KAN-1#AC2 implementation, no test yet)."""\n\n'
        "def is_token_revoked(token_id: str, revoked_ids: set[str]) -> bool:\n"
        "    return token_id in revoked_ids\n",
        encoding="utf-8",
    )
    (target_dir / "tests").mkdir(parents=True, exist_ok=True)
    (target_dir / "tests" / "test_claims.py").write_text(
        "import pytest\n"
        "from services.auth_service.claims import build_claims\n\n"
        '@pytest.mark.covers("KAN-1#AC1")\n'
        "def test_refresh_token_expiry_claims() -> None:\n"
        '    claims = build_claims("u1", "read")\n'
        '    assert claims["sub"] == "u1"\n\n'
        '@pytest.mark.covers("KAN-1#AC4")\n'
        "def test_existing_access_tokens_continue_to_work() -> None:\n"
        '    claims = build_claims("u1", "read")\n'
        '    assert claims["scope"] == "read"\n',
        encoding="utf-8",
    )

    _git(target_dir, "add", ".")
    _git(
        target_dir,
        "commit",
        "-m",
        "KAN-1: update token claims tier and add gateway fallback",
    )
    head_sha = _git(target_dir, "rev-parse", "HEAD")
    return base_sha, head_sha


def main() -> int:
    parser = argparse.ArgumentParser(description="Create ContextGuard demo git repo")
    parser.add_argument("target_dir", type=Path, help="Output directory for demo repo")
    args = parser.parse_args()
    base_sha, head_sha = create_demo_repo(args.target_dir)
    print(f"Created demo repo at {args.target_dir}\n  base={base_sha}\n  head={head_sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
