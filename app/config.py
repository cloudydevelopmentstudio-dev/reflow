"""Runtime configuration, read from REFLOW_* environment variables.

Defaults are safe for local development only: with REFLOW_ENV set to anything other than
"dev", startup fails unless real secrets are provided.
"""
from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT = "dev-only-jwt-secret-change-me-32-bytes!"  # noqa: S105
_DEV_WEBHOOK = "whsec_dev_only"  # noqa: S105


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="REFLOW_")

    env: str = "dev"
    database_url: str = "sqlite+aiosqlite:///./reflow.db"
    jwt_secret: str = _DEV_JWT
    jwt_issuer: str = "reflow"
    access_token_ttl_s: int = 15 * 60
    refresh_token_ttl_s: int = 30 * 24 * 3600
    webhook_secret: str = _DEV_WEBHOOK
    webhook_tolerance_s: int = 300
    auth_rate_per_min: int = 10
    outbox_max_attempts: int = 5
    reservation_ttl_s: int = 15 * 60
    jwt_audience: str = "reflow-api"
    max_failed_logins: int = 5
    lockout_s: int = 15 * 60
    max_body_bytes: int = 64 * 1024
    allowed_hosts: list[str] = ["*"]

    @model_validator(mode="after")
    def _no_dev_secrets_outside_dev(self):
        if self.env != "dev" and (self.jwt_secret == _DEV_JWT or self.webhook_secret == _DEV_WEBHOOK):
            raise ValueError("set REFLOW_JWT_SECRET and REFLOW_WEBHOOK_SECRET outside dev")
        if len(self.jwt_secret) < 32:
            raise ValueError("REFLOW_JWT_SECRET must be at least 32 bytes")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
