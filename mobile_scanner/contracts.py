"""Interfaces and schemas for Android and iOS security assessments."""

from abc import ABC, abstractmethod
from typing import Literal
from pydantic import BaseModel, Field

MobilePlatform = Literal["android", "ios"]
MobilePackageType = Literal["apk", "aab", "ipa", "extracted", "source"]


class MobileScanConfig(BaseModel):
    """Typed configuration separating static package analysis and dynamic runtime hooks."""

    platform: MobilePlatform
    package_type: MobilePackageType
    artifact_path: str
    selected_scanners: list[str] = Field(default_factory=lambda: ["mobsf", "jadx", "apkleaks"])
    enable_dynamic_analysis: bool = False
    device_id: str | None = None
    authorization_reference: str | None = None


class MobileScannerEngine(ABC):
    """Contract implemented by the Phase 4 Mobile Security Engine."""

    @abstractmethod
    def supported_tools(self, platform: MobilePlatform) -> list[str]:
        """Return integrated static and dynamic mobile tools for the target OS."""
