"""Configuración centralizada del motor mediante variables de entorno (.env)."""

from functools import lru_cache
from typing import Literal, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Parámetros de ejecución, proveedor LLM y límites operativos del motor."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="sec-agent-engine")
    app_version: str = Field(default="0.1.0")

    # Proveedor cognitivo (Módulo 4)
    llm_provider: Literal["gemini", "ollama", "heuristic"] = Field(default="gemini")
    llm_model: str = Field(default="gemini-2.5-flash")
    gemini_api_key: Optional[str] = Field(default=None)
    ollama_base_url: str = Field(default="http://localhost:11434")
    max_react_steps_per_param: int = Field(default=5, ge=1, le=20)

    # Motor HTTP y calibración (Módulo 2)
    http_timeout_seconds: float = Field(default=10.0, gt=0.0)
    http_max_concurrency: int = Field(default=5, ge=1, le=50)
    baseline_samples: int = Field(default=3, ge=1, le=10)

    # Verificadores (Módulo 3)
    sqli_sleep_seconds: float = Field(default=4.0, gt=0.0)
    enable_playwright: bool = Field(default=True)


@lru_cache
def get_settings() -> Settings:
    """Retorna la instancia cacheada de configuración."""
    return Settings()
