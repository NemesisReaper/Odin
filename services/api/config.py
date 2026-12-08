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

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
