"""Domain exceptions for VulnSentinel."""


class VulnSentinelError(Exception):
    """Base exception for all VulnSentinel domain errors."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str, *, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class AuthenticationError(VulnSentinelError):
    status_code = 401
    error_code = "authentication_failed"


class PermissionDeniedError(VulnSentinelError):
    status_code = 403
    error_code = "permission_denied"


class ResourceNotFoundError(VulnSentinelError):
    status_code = 404
    error_code = "resource_not_found"


class ConflictError(VulnSentinelError):
    status_code = 409
    error_code = "conflict"


class ScopeViolationError(VulnSentinelError):
    status_code = 403
    error_code = "scope_violation"


class AuthorizationRequiredError(VulnSentinelError):
    status_code = 403
    error_code = "high_impact_authorization_required"


class ScannerExecutionError(VulnSentinelError):
    status_code = 502
    error_code = "scanner_execution_error"


class ValidationError(VulnSentinelError):
    status_code = 422
    error_code = "validation_error"
