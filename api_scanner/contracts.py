"""Interfaces and schemas for API security assessments (REST, GraphQL, OpenAPI)."""

from abc import ABC, abstractmethod
from typing import Literal
from pydantic import BaseModel, Field

from core.authorization import ScanProfile

ApiSpecFormat = Literal["openapi", "swagger", "postman", "graphql", "json_collection"]


class ApiScanConfig(BaseModel):
    """Typed configuration for API and BOLA/BFLA assessments."""

    base_url: str
    spec_format: ApiSpecFormat = "openapi"
    spec_location: str | None = None
    profile: ScanProfile = "standard"
    selected_scanners: list[str] = Field(default_factory=lambda: ["schemathesis", "offat", "nuclei"])
    auth_profiles: list[dict[str, str]] = Field(default_factory=list)
    high_impact_authorized: bool = False
    authorization_reference: str | None = None


class ApiScannerEngine(ABC):
    """Contract implemented by the Phase 3 API Security Engine."""

    @abstractmethod
    def supported_tools(self) -> list[str]:
        """Return identifiers of integrated API scanner adapters."""
