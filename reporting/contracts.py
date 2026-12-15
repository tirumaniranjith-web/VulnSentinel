"""Interfaces and configuration schemas for VAPT report generation."""

from abc import ABC, abstractmethod
from datetime import date
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

ReportFormat = Literal["docx", "pdf", "json", "csv"]
ReportTemplateType = Literal[
    "web_vapt",
    "api_assessment",
    "android_vapt",
    "ios_vapt",
    "thick_client_assessment",
    "consolidated_vapt",
]


class ReportConfig(BaseModel):
    """Configurable metadata for CERT-In-style VAPT reports."""

    project_id: UUID
    target_id: UUID | None = None
    assessment_id: UUID | None = None
    template_type: ReportTemplateType
    format: ReportFormat
    client_name: str
    organization_name: str
    assessment_start_date: date | None = None
    assessment_end_date: date | None = None
    report_version: str = "1.0"
    prepared_by: str
    reviewed_by: str | None = None
    confidentiality_classification: str = "CONFIDENTIAL"
    logo_path: str | None = None


class ReportGenerator(ABC):
    """Contract implemented by Phase 7 DOCX/PDF/JSON/CSV report builders."""

    @abstractmethod
    def render(self, config: ReportConfig, output_dir: Path) -> Path:
        """Render report from persisted assessment data into output_dir."""
