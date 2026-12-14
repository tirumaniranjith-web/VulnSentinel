"""Interfaces and schemas for Windows, Linux, .NET, and Electron thick client assessments."""

from abc import ABC, abstractmethod
from typing import Literal
from pydantic import BaseModel, Field

ThickClientArtifactType = Literal["exe", "dll", "msi", "dotnet", "electron", "linux_elf"]


class ThickClientScanConfig(BaseModel):
    """Typed configuration for safe static and isolated runtime binary analysis."""

    artifact_type: ThickClientArtifactType
    binary_path: str
    selected_scanners: list[str] = Field(default_factory=lambda: ["winchecksec", "capa", "floss", "yara"])
    allow_isolated_runtime: bool = False
    isolation_profile: Literal["docker_none", "sandbox_vm"] = "docker_none"
    authorization_reference: str | None = None


class ThickClientScannerEngine(ABC):
    """Contract implemented by the Phase 5 Thick Client Security Engine."""

    @abstractmethod
    def supported_tools(self) -> list[str]:
        """Return integrated static and binary analysis adapters."""
