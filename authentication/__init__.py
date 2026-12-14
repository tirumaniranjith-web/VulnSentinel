"""Authentication and RBAC package for VulnSentinel."""

from authentication.rbac import DEFAULT_ROLE_DEFINITIONS, Principal, get_current_principal, require_permission
from authentication.security import create_access_token, decode_access_token, hash_password, verify_password

__all__ = [
    "DEFAULT_ROLE_DEFINITIONS",
    "Principal",
    "create_access_token",
    "decode_access_token",
    "get_current_principal",
    "hash_password",
    "require_permission",
    "verify_password",
]
