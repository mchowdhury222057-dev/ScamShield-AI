from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Shared secret with the backend (header X-Internal-Service-Key)
    internal_service_key: str = Field(min_length=16)

    # Screenshot / OCR
    max_upload_bytes: int = 10 * 1024 * 1024
    max_image_pixels: int = 40_000_000
    ocr_fallback_threshold: float = 75.0
    ocr_languages: str = "eng"
    tesseract_cmd: str | None = None

    # Statistical spam/scam classifier (app/ml) — adds an `ml_spam_pattern` red flag at P(spam) >= threshold
    ml_enabled: bool = True
    ml_threshold: float = Field(0.55, ge=0.05, le=0.99)

    # Optional LLM for the Risk Advisor (Anthropic). Without a key the advisor runs on offline playbooks.
    advisor_llm_api_key: str | None = None
    advisor_llm_model: str = "claude-haiku-5-5"
    advisor_llm_timeout: float = 10.0

    enable_docs: bool = True
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
