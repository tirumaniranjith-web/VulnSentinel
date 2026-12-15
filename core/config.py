"""Centralized configuration for VulnSentinel using Pydantic Settings."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "VulnSentinel"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    debug: bool = False
    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "json"

    # API Server
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
        ]
    )

    # Database (defaults to local SQLite; override with PostgreSQL URL in .env / Docker)
    database_url: str = "sqlite:///./data/vulnsentinel.db"
    sql_echo: bool = False

    # Redis & Celery
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"

    # Authentication & RBAC
    local_no_auth_mode: bool = True
    secret_key: str = "change-this-to-a-long-random-secret-key-at-least-32-chars"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    default_admin_email: str = "admin@vulnsentinel.local"
    default_admin_username: str = "admin"
    default_admin_password: str = "ChangeMeNow!123"

    # Storage & Execution Controls
    artifact_storage_dir: Path = Path("./data/artifacts")
    upload_storage_dir: Path = Path("./data/uploads")
    scan_work_dir: Path = Path("./data/workspaces")
    report_storage_dir: Path = Path("./data/reports")
    default_scan_timeout_seconds: int = 900
    docker_enabled: bool = True
    docker_network_default: str = "none"
    allow_private_network_targets: bool = True
    use_inprocess_runner: bool = True

    # External Tool Integrations (optional, used only when configured)
    burp_api_url: str | None = None
    burp_api_key: str | None = None
    burp_proxy_url: str | None = None
    mobsf_api_url: str | None = None
    mobsf_api_key: str | None = None
    zap_api_url: str | None = None
    zap_api_key: str | None = None
    zap_proxy_url: str | None = None
    scan_upstream_proxy_url: str | None = None
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def ensure_directories(self) -> None:
        """Create required local storage directories if absent."""
        self.artifact_storage_dir.mkdir(parents=True, exist_ok=True)
        self.upload_storage_dir.mkdir(parents=True, exist_ok=True)
        self.scan_work_dir.mkdir(parents=True, exist_ok=True)
        self.report_storage_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
