from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", ".env.db"), extra="ignore")

    # Comma-separated list of keys that client apps use to call the gateway.
    gateway_api_keys: str = Field(..., min_length=16)

    # Upstream LLM: any OpenAI-compatible base URL (Ollama exposes /v1).
    backend_base_url: str = "http://127.0.0.1:11434/v1"
    backend_api_key: str = ""  # sent upstream; never the client's key
    default_model: str = "llama3.2:1b"
    backend_timeout_s: float = 60.0

    max_body_bytes: int = 64 * 1024
    database_url: str = ""
    redis_url: str = "redis://127.0.0.1:6379/0"

    @field_validator("gateway_api_keys")
    @classmethod
    def _keys_not_blank(cls, v: str) -> str:
        keys = [k.strip() for k in v.split(",") if k.strip()]
        if not keys or any(len(k) < 16 for k in keys):
            raise ValueError("each gateway API key must be at least 16 characters")
        return v

    @property
    def api_keys(self) -> list[str]:
        return [k.strip() for k in self.gateway_api_keys.split(",") if k.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
