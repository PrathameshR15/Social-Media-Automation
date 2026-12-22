import os
# pyrefly: ignore[missing-import]
from pydantic_settings import BaseSettings
from typing import Optional

_BASE_SENTIMENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_DB_PATH = os.path.join(_BASE_SENTIMENT_DIR, "social_sentiment.db").replace("\\", "/")

class Settings(BaseSettings):
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    
    # Database Settings (isolated inside sentiment_analysis/)
    DATABASE_URL: str = f"sqlite:///{_DEFAULT_DB_PATH}"
    
    # Apify Settings
    APIFY_API_TOKEN: str = "your_apify_api_token_here"
    APIFY_TOKEN: Optional[str] = None
    
    class Config:
        env_file = ".env"
        extra = "ignore"

settings = Settings()
