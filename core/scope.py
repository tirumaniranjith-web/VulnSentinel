"""Scope policy evaluation and enforcement for assessment targets."""

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Iterable, Literal
from urllib.parse import urlparse

from core.exceptions import ScopeViolationError

RuleType = Literal["include", "exclude"]
PatternType = Literal["domain", "cidr", "url_prefix", "package_id", "file_hash"]


@dataclass(frozen=True, slots=True)
class ScopeRuleSpec:
    """In-memory representation of a project scope rule."""

    rule_type: RuleType
    pattern_type: PatternType
    pattern: str


def _extract_host(target_identifier: str) -> str | None:
    """Extract hostname or IP from URL or bare host string."""
    parsed = urlparse(target_identifier)
    if parsed.scheme and parsed.hostname:
        return parsed.hostname.lower()
    if "://" not in target_identifier and "/" not in target_identifier and ":" not in target_identifier:
        return target_identifier.lower().strip()
    if "://" not in target_identifier:
        parsed_with_scheme = urlparse(f"https://{target_identifier}")
        if parsed_with_scheme.hostname:
            return parsed_with_scheme.hostname.lower()
    return None


def _is_restricted_internal_host(host: str) -> bool:
    """Block loopback, link-local, and cloud metadata addresses by default."""
    if host in {"localhost", "metadata.google.internal"}:
        return True
    try:
        ip = ip_address(host)
        return ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_multicast
    except ValueError:
        return False


def _matches_rule(target_identifier: str, rule: ScopeRuleSpec) -> bool:
    """Return True if target_identifier matches the given rule."""
    pattern = rule.pattern.strip()
    if not pattern:
        return False

    if rule.pattern_type == "url_prefix":
        return target_identifier.lower().startswith(pattern.lower())

    if rule.pattern_type == "package_id":
        return target_identifier.strip().lower() == pattern.lower()

    if rule.pattern_type == "file_hash":
        return target_identifier.strip().lower() == pattern.lower()

    host = _extract_host(target_identifier)
    if not host:
        return False

    if rule.pattern_type == "domain":
        normalized_pattern = pattern.lower().lstrip(".")
        if normalized_pattern.startswith("*."):
            suffix = normalized_pattern[2:]
            return host == suffix or host.endswith(f".{suffix}")
        return host == normalized_pattern

    if rule.pattern_type == "cidr":
        try:
            target_ip = ip_address(host)
            network = ip_network(pattern, strict=False)
            return target_ip in network
        except ValueError:
            return False

    return False


class ScopePolicy:
    """Fail-closed scope validator enforcing include/exclude rules and safe defaults."""

    def __init__(
        self,
        rules: Iterable[ScopeRuleSpec],
        *,
        allow_private_networks: bool = False,
    ) -> None:
        self.rules = list(rules)
        self.allow_private_networks = allow_private_networks
        self.includes = [r for r in self.rules if r.rule_type == "include"]
        self.excludes = [r for r in self.rules if r.rule_type == "exclude"]

    def assert_in_scope(self, target_identifier: str) -> None:
        """Raise ScopeViolationError if target_identifier is outside authorized scope."""
        normalized = target_identifier.strip()
        if not normalized:
            raise ScopeViolationError("Target identifier cannot be empty.")

        if not self.includes:
            raise ScopeViolationError(
                "No include scope rules defined for project; failing closed.",
                details={"target": normalized},
            )

        host = _extract_host(normalized)
        if host and not self.allow_private_networks and _is_restricted_internal_host(host):
            # Only allow private/loopback host if explicitly matched by an include rule
            # AND allow_private_networks is enabled.
            raise ScopeViolationError(
                f"Target host '{host}' resolves to a restricted private/loopback/metadata range.",
                details={"target": normalized, "host": host},
            )

        for rule in self.excludes:
            if _matches_rule(normalized, rule):
                raise ScopeViolationError(
                    f"Target '{normalized}' matched explicit exclude rule '{rule.pattern}'.",
                    details={"target": normalized, "rule": rule.pattern},
                )

        if not any(_matches_rule(normalized, rule) for rule in self.includes):
            raise ScopeViolationError(
                f"Target '{normalized}' does not match any authorized include scope rule.",
                details={"target": normalized},
            )
