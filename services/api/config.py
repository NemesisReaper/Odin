"""Runtime configuration, read from environment variables (see .env.example)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_FORGE_JWKS_URL = "https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://odin_app:change-me-locally@localhost:5432/odin"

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

    # Freshness & worker settings.
    freshness_stale_after_seconds: int = 3600
    worker_poll_interval_seconds: float = 1.0
    worker_reconcile_interval_seconds: float = 300.0

    # Agent governance settings.
    agent_token_default_ttl_seconds: int = 1800
    agent_token_max_ttl_seconds: int = 7200
    lease_default_ttl_seconds: int = 300
    lease_max_ttl_seconds: int = 900
    execution_heartbeat_timeout_seconds: int = 300
    anomaly_max_denials: int = 5
    anomaly_window_seconds: int = 300

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
