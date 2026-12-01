"""Runtime configuration for the enclave API."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXGUARD_")

    enable_api_docs: bool = False
    database_url: SecretStr | None = None
    ingest_credentials_file: Path | None = None
