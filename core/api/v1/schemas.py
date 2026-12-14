"""Pydantic API request and response schemas for v1 endpoints."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreateRequest(BaseModel):
    email: str
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8)
    full_name: str | None = None
    roles: list[str] = Field(default_factory=lambda: ["viewer"])


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    username: str
    full_name: str | None
    is_active: bool
    is_superuser: bool
    roles: list[str] = Field(default_factory=list)
    created_at: datetime


class ProjectCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    client_name: str = Field(min_length=2, max_length=200)
    organization_name: str | None = None
    description: str | None = None
    slug: str | None = None


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    slug: str
    client_name: str
    organization_name: str | None
    description: str | None
    status: str
    created_at: datetime


class ScopeRuleCreateRequest(BaseModel):
    rule_type: Literal["include", "exclude"]
    pattern_type: Literal["domain", "cidr", "url_prefix", "package_id", "file_hash"]
    pattern: str = Field(min_length=1)
    notes: str | None = None


class ScopeRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    rule_type: str
    pattern_type: str
    pattern: str
    notes: str | None
    created_at: datetime


class TargetCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    asset_type: Literal["web", "api", "android", "ios", "thick_client"]
    uri_or_identifier: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    name: str
    asset_type: str
    uri_or_identifier: str
    metadata_json: dict[str, Any]
    is_active: bool
    created_at: datetime


class AssessmentCreateRequest(BaseModel):
    project_id: UUID
    target_id: UUID
    name: str = Field(min_length=2, max_length=255)
    assessment_type: Literal["web", "api", "android", "ios", "thick_client", "consolidated"]
    profile: Literal["quick", "standard", "deep"] = "standard"
    high_impact_authorized: bool = False
    authorization_reference: str | None = None


class AssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    target_id: UUID | None
    name: str
    assessment_type: str
    profile: str
    status: str
    high_impact_authorized: bool
    authorization_reference: str | None
    progress_pct: int
    created_at: datetime


class ScannerStatusResponse(BaseModel):
    name: str
    display_name: str
    category: str
    execution_mode: str
    binary_or_image: str
    available: bool
    status: str
    version: str | None
    message: str
    checked_at: datetime
