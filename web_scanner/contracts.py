"""Interfaces and scan configuration schemas for Web Application Security assessments."""

from abc import ABC, abstractmethod
from pydantic import BaseModel, Field

from core.authorization import ScanProfile


class WebScanConfig(BaseModel):
    """Typed configuration for web DAST/SAST assessments."""

    target_url: str
    profile: ScanProfile = "standard"
    selected_scanners: list[str] = Field(default_factory=lambda: ["zap", "nuclei", "katana"])
    custom_headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    auth_token: str | None = None
    max_crawl_depth: int = Field(default=3, ge=1, le=10)
    high_impact_authorized: bool = False
    authorization_reference: str | None = None


class WebScannerEngine(ABC):
    """Contract implemented by the Phase 2 Web Application Scanner Engine."""

    @abstractmethod
    def supported_tools(self) -> list[str]:
        """Return identifiers of integrated web scanner adapters."""

    @abstractmethod
    def build_execution_plan(self, config: WebScanConfig) -> list[str]:
        """Determine ordered scanner execution pipeline for the selected profile."""
