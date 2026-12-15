"""Abstract scanner integration interfaces and execution contracts."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from core.authorization import AuthorizationRequest, ScanProfile, validate_scan_authorization
from core.scope import ScopePolicy

ExecutionMode = Literal["subprocess", "docker"]
ScannerCategory = Literal[
    "web", "api", "mobile_android", "mobile_ios", "thick_client", "sast", "secrets", "network"
]


@dataclass(frozen=True, slots=True)
class ScannerMetadata:
    """Declarative metadata for a registered security tool."""

    name: str
    display_name: str
    category: ScannerCategory
    execution_mode: ExecutionMode
    binary_or_image: str
    version_args: tuple[str, ...] = ("--version",)
    supported_profiles: tuple[ScanProfile, ...] = ("quick", "standard", "deep")
    requires_high_impact_auth: bool = False
    priority: int = 100
    notes: str = ""


@dataclass(frozen=True, slots=True)
class ScannerHealthStatus:
    """Real-time availability and version probe result for a scanner tool."""

    name: str
    display_name: str
    category: str
    execution_mode: ExecutionMode
    binary_or_image: str
    available: bool
    status: Literal["ready", "missing", "docker_unavailable", "error"]
    version: str | None = None
    message: str = ""
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(slots=True)
class ScanContext:
    """Immutable execution context passed into every ScannerAdapter."""

    assessment_id: UUID
    scan_job_id: UUID
    project_id: UUID
    target_identifier: str
    asset_type: str
    profile: ScanProfile
    scope_policy: ScopePolicy
    actor_roles: frozenset[str]
    work_dir: Path
    timeout_seconds: int = 900
    high_impact_authorized: bool = False
    authorization_reference: str | None = None
    auth_config: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class RawScannerOutput:
    """Captured raw execution output and artifact paths from a real tool run."""

    scanner_name: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    artifact_paths: list[Path] = field(default_factory=list)
    parsed_records: list[dict[str, Any]] = field(default_factory=list)


class ScannerAdapter(ABC):
    """Base interface implemented by all concrete scanner adapters."""

    @abstractmethod
    def metadata(self) -> ScannerMetadata:
        """Return static descriptor for this scanner adapter."""

    @abstractmethod
    def check_health(self) -> ScannerHealthStatus:
        """Verify whether the underlying binary or Docker image is actually available."""

    def validate_context(self, context: ScanContext) -> None:
        """Enforce scope policy and high-impact scan authorization before execution."""
        meta = self.metadata()
        context.scope_policy.assert_in_scope(context.target_identifier)
        validate_scan_authorization(
            AuthorizationRequest(
                profile=context.profile,
                high_impact_authorized=context.high_impact_authorized,
                authorization_reference=context.authorization_reference,
                actor_roles=context.actor_roles,
                requires_high_impact_tool=meta.requires_high_impact_auth,
            )
        )

    @abstractmethod
    def execute(self, context: ScanContext) -> RawScannerOutput:
        """Execute the real scanner against the validated ScanContext."""
