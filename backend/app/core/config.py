from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_ENV, env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "CyberGuard AI"
    sbom_max_upload_bytes: int = Field(default=5 * 1024 * 1024, ge=1, le=10 * 1024 * 1024)
    postgres_host: str = "127.0.0.1"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = "cyberguard"
    postgres_user: str = "cyberguard"
    postgres_password: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
    investigation_llm_provider: Literal["disabled", "openai", "anthropic"] = "disabled"
    investigation_llm_model: str | None = None
    investigation_llm_api_key: SecretStr | None = None

    @property
    def database_url(self) -> URL:
        password = self.postgres_password
        return URL.create(
            "postgresql+psycopg",
            username=self.postgres_user,
            password=password.get_secret_value() if password else None,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
