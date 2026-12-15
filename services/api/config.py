"""Runtime configuration, read from environment variables (see .env.example).

Supports separate `development` and `production` modes via `ODIN_ENV`.
In `production` mode, `validate_production_settings()` refuses to start if insecure
dev defaults, missing secrets, or non-HTTPS / localhost / trycloudflare URLs are detected.
"""

from functools import lru_cache
from urllib.parse import urlparse

from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

DEFAULT_FORGE_JWKS_URL = "https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json"

INSECURE_DEFAULT_PASSWORDS = frozenset(
    {
        "",
        "change-me-locally",
        "odin",
        "postgres",
        "password",
        "changeme",
        "dev",
        "secret",
    }
)

FORBIDDEN_PROD_HOSTS = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",  # noqa: S104 - forbidden hostname list, not a bind address
    "::1",
    "trycloudflare.com",
    "ngrok.io",
    "example.com",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    odin_env: str = "development"  # "development" | "production"
    process_role: str = "api"  # "all" | "api" | "worker"
    public_base_url: str = ""
    metrics_token: str = ""
    enable_mcp_public: bool = False

    database_url: str = "postgresql+psycopg://odin_app:change-me-locally@localhost:5432/odin"
    db_pool_size: int = 3
    db_max_overflow: int = 2
    db_connect_timeout_seconds: int = 3

    # Trusted app id. Taken from apps/forge/manifest.yml (`app.id`), NEVER from a token.
    forge_app_id: str = ""
    forge_jwks_url: str = DEFAULT_FORGE_JWKS_URL

    # Isolated Cloud: JWKS URL template containing `{IC_LABEL}`. Atlassian provides the
    # domain/path when an app is onboarded to Isolated Cloud. Unset => tokens carrying an
    # `icLabel` claim are rejected.
    # TODO(verify): real template value (only provided during IC onboarding).
    forge_ic_jwks_url_template: str | None = None

    # JWKS cache: keys are refreshed after this TTL, or immediately (rate limited) when a
    # token presents an unknown `kid` (key rotation).
    jwks_cache_ttl_seconds: int = 3600
    jwks_min_refresh_interval_seconds: int = 30
    # Allowed clock skew when checking exp/nbf/iat.
    jwt_leeway_seconds: int = 10

    # Evidence contract: reject full-document payloads over this excerpt limit.
    evidence_max_excerpt_chars: int = 4000

    # Atlassian outbound client & refresh budgets (total < 20s for 25s Forge UI limit).
    atlassian_call_timeout_seconds: float = 5.0
    atlassian_refresh_budget_seconds: float = 18.0
    atlassian_max_response_bytes: int = 2 * 1024 * 1024
    atlassian_max_retries: int = 3

    # Freshness, worker & readiness settings.
    freshness_stale_after_seconds: int = 3600
    worker_poll_interval_seconds: float = 1.0
    worker_reconcile_interval_seconds: float = 300.0
    worker_heartbeat_max_age_seconds: int = 120
    # Single-process (PROCESS_ROLE=all) periodic sweep interval (900s default; 10s for demos).
    sweep_interval_seconds: float = 900.0

    # Agent governance settings.
    agent_token_default_ttl_seconds: int = 1800
    agent_token_max_ttl_seconds: int = 7200
    lease_default_ttl_seconds: int = 300
    lease_max_ttl_seconds: int = 900
    execution_heartbeat_timeout_seconds: int = 300
    anomaly_max_denials: int = 5
    anomaly_window_seconds: int = 300

    # Rate limits, request caps & timeouts.
    # Authenticated Forge traffic is keyed by verified tenant + principal (NOT source IP,
    # since Forge Remote traffic arrives from shared Atlassian egress IPs).
    # Unauthenticated routes use a generous per-IP ceiling.
    rate_limit_enabled: bool = True
    rate_limit_unauth_per_ip_per_minute: int = 240
    rate_limit_per_tenant_per_minute: int = 180
    rate_limit_mutation_per_tenant_per_minute: int = 60
    rate_limit_per_principal_per_minute: int = 120
    rate_limit_mutation_per_principal_per_minute: int = 45
    rate_limit_refresh_per_tenant_per_hour: int = 60
    rate_limit_mcp_per_tenant_per_minute: int = 90
    # Comma-separated CIDRs whose X-Forwarded-For header is trusted (e.g. Caddy's compose subnet).
    # Empty by default: client-supplied X-Forwarded-For is NEVER trusted from untrusted peers.
    trusted_proxy_cidrs: str = ""
    request_max_bytes: int = 1_048_576
    request_timeout_seconds: float = 24.0

    # Uninstall & data deletion.
    deletion_grace_period_days: int = 30
    # Disabled in production by default until live jira:adminPage endpoint OAuth user-token
    # forwarding is verified end-to-end (`TODO(verify)`).
    allow_self_service_delete_in_prod: bool = False

    # Calibration & outcome verification settings.
    min_calibration_n: int = 10
    outcome_self_verify_cooloff_seconds: int = 300

    log_level: str = "INFO"

    @property
    def is_production(self) -> bool:
        return self.odin_env.strip().lower() == "production"

    @property
    def effective_worker_heartbeat_max_age_seconds(self) -> int:
        if self.process_role.strip().lower() == "all":
            return max(
                self.worker_heartbeat_max_age_seconds,
                int(self.sweep_interval_seconds * 1.5) + 60,
            )
        return self.worker_heartbeat_max_age_seconds


def validate_production_settings(settings: Settings) -> list[str]:
    """Validate settings in production mode. Returns errors (and raises if non-empty)."""
    if not settings.is_production:
        return []

    errors: list[str] = []

    if not settings.forge_app_id or not settings.forge_app_id.startswith(
        "ari:cloud:ecosystem::app/"
    ):
        errors.append("FORGE_APP_ID must be a valid Atlassian Forge app ARI in production")

    # Database URL hygiene: must use odin_app and non-default password.
    try:
        db_url = make_url(settings.database_url)
        if db_url.username != "odin_app":
            errors.append(
                f"DATABASE_URL must connect as least-privilege role 'odin_app', "
                f"got {db_url.username!r}"
            )
        pw = (db_url.password or "").strip()
        if pw.lower() in INSECURE_DEFAULT_PASSWORDS or len(pw) < 12:
            errors.append(
                "DATABASE_URL password is missing, too short (<12 chars), or a dev default"
            )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DATABASE_URL is invalid: {exc}")

    # Public base URL: must be HTTPS and must not be localhost or trycloudflare.com.
    if not settings.public_base_url:
        errors.append("PUBLIC_BASE_URL is required in production")
    else:
        parsed = urlparse(settings.public_base_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https":
            errors.append(f"PUBLIC_BASE_URL must use https:// (got {parsed.scheme!r})")
        if not host or any(
            host == forbidden or host.endswith(f".{forbidden}")
            for forbidden in FORBIDDEN_PROD_HOSTS
        ):
            errors.append(f"PUBLIC_BASE_URL host {host!r} is forbidden in production")

    # Metrics token must be set and high-entropy.
    token = settings.metrics_token.strip()
    if token.lower() in INSECURE_DEFAULT_PASSWORDS or len(token) < 16:
        errors.append("METRICS_TOKEN must be set (>=16 chars, non-default) in production")

    if not settings.rate_limit_enabled:
        errors.append("RATE_LIMIT_ENABLED must be true in production")

    if errors:
        raise RuntimeError(
            "Refusing to start in production mode due to insecure configuration:\n- "
            + "\n- ".join(errors)
        )
    return []


@lru_cache
def get_settings() -> Settings:
    return Settings()
