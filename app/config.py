"""Settings, read from environment variables or .env."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    product_name: str = "Vigil"
    environment: Literal["development", "production"] = "production"
    # Each process only needs its own URL
    api_database_url: SecretStr | None = None
    worker_database_url: SecretStr | None = None

    jwt_secret: SecretStr | None = Field(default=None, min_length=32)
    access_token_minutes: int = 15
    session_days: int = 7
    cors_origins: list[str] = ["http://localhost:5173"]
    public_api_url: str = "http://localhost:8000"

    aws_principal_account_id: str = Field(default="", pattern=r"^(\d{12})?$")
    scan_interval_hours: int = Field(default=24, ge=1)

    @field_validator("cors_origins")
    @classmethod
    def no_wildcard(cls, value: list[str]) -> list[str]:
        # Cookies are sent cross-origin, so every origin must be named
        if "*" in value:
            raise ValueError("list each allowed origin instead of using *")
        return value

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
