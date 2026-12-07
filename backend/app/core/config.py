import os
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(
            ".env",
            "backend/.env",
            os.path.join(os.path.dirname(__file__), "../../../.env"),
            os.path.join(os.path.dirname(__file__), "../../.env"),
        ),
        env_file_encoding="utf-8",
        extra="ignore"
    )

    PROJECT_NAME: str = "Explainable Multi-Agent IDS"
    PROJECT_VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    DEBUG: bool = True
    SECRET_KEY: str = "ids-secret-key-development-only"

    # Database
    DATABASE_URL: str = "sqlite:///./backend/app.db"

    # Storage Paths
    BASE_DIR: str = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../"))
    UPLOAD_DIR: str = os.path.join(BASE_DIR, "data", "uploads")
    SAMPLES_DIR: str = os.path.join(BASE_DIR, "data", "samples")
    MODEL_DIR: str = os.path.join(BASE_DIR, "artifacts", "models")
    REPORT_DIR: str = os.path.join(BASE_DIR, "artifacts", "reports")

    # AI / LLM Configuration
    AI_PROVIDER: str = "local"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    OLLAMA_BASE_URL: str = "http://localhost:11434/v1"
    OLLAMA_MODEL: str = "llama3.2"
    USE_LOCAL_FALLBACK: bool = True

    # ScamAdviser Domain Reputation Intelligence
    SCAMADVISER_API_KEY: str = ""
    SCAMADVISER_BASE_URL: str = "https://api.scamadviser.cloud/v2"
    SCAMADVISER_TIMEOUT_SEC: float = 12.0
    SCAMADVISER_CACHE_TTL_HOURS: int = 24

    # Google Safe Browsing API v5
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_BASE_URL: str = "https://safebrowsing.googleapis.com/v5"
    GOOGLE_SAFE_BROWSING_TIMEOUT_SEC: float = 10.0
    GOOGLE_SAFE_BROWSING_CACHE_TTL_HOURS: int = 24

    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]


settings = Settings()

# Ensure critical directories exist
os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
os.makedirs(settings.SAMPLES_DIR, exist_ok=True)
os.makedirs(settings.MODEL_DIR, exist_ok=True)
os.makedirs(settings.REPORT_DIR, exist_ok=True)
