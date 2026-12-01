"""Runtime configuration for the enclave API."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXGUARD_")

    enable_api_docs: bool = False
