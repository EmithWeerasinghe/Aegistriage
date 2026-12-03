"""Application configuration via environment variables."""

from functools import lru_cache
from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for AegisTriage backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AegisTriage"
    app_version: str = "1.0.0"
    database_url: str = "sqlite:///./data/aegistriage.db"

    triage_mode: Literal["gemini", "ollama", "mock"] = "mock"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"

    prefilter_min_level: int = 5
    dedup_window_seconds: int = 300
    context_window_minutes: int = 15

    cors_origins: list[str] = ["*"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
