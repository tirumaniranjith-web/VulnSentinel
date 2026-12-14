"""Typed models for evidence artifacts collected during assessments."""

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

EvidenceArtifactType = Literal[
    "http_request",
    "http_response",
    "screenshot",
    "log",
    "tool_raw_output",
    "binary_metadata",
    "frida_trace",
]


class EvidenceMetadata(BaseModel):
    """Metadata describing a persisted evidence artifact."""

    finding_id: UUID | None = None
    scan_job_id: UUID | None = None
    artifact_type: EvidenceArtifactType
    storage_path: str
    sha256_digest: str
    mime_type: str
    size_bytes: int
    redacted: bool = False
    extra: dict[str, Any] = Field(default_factory=dict)
