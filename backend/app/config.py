"""Configuration settings for TrustBoundary."""

import os
from pathlib import Path
from dotenv import load_dotenv
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent.parent
ENV_FILE = BASE_DIR / ".env"

if ENV_FILE.exists():
    load_dotenv(ENV_FILE)


class Settings(BaseModel):
    GROQ_API_KEY: str = Field(default_factory=lambda: os.getenv("GROQ_API_KEY", ""))
    GROQ_MODEL: str = Field(default_factory=lambda: os.getenv("GROQ_MODEL", "openai/gpt-oss-20b"))
    DATABASE_URL: str = Field(default_factory=lambda: os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'trustboundary.db'}"))
    LOG_LEVEL: str = Field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))
    PORT: int = Field(default_factory=lambda: int(os.getenv("PORT", 8000)))
    PROJECT_NAME: str = "TrustBoundary"
    API_V1_STR: str = "/api/v1"
    DEFAULT_TEMPERATURE: float = 0.1


settings = Settings()
