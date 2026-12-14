"""Dedicated BOLA/IDOR and BFLA multi-account authorization comparison engine."""

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass(frozen=True, slots=True)
class AccountCredential:
    """Explicitly authorized test account profile for cross-account comparisons."""

    label: str
    role: str
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class AccessComparisonResult:
    """Comparison outcome for an endpoint tested across multiple authorization contexts."""

    check_type: str  # bola | bfla
    method: str
    url: str
    owner_status: int
    peer_status: int
    vulnerable: bool
    evidence_summary: str


def verify_bola_access(
    client: httpx.Client,
    *,
    method: str,
    url: str,
    owner: AccountCredential,
    unauthorized_peer: AccountCredential,
) -> AccessComparisonResult:
    """Compare owner vs unauthorized peer access on an object-scoped API endpoint."""
    owner_resp = client.request(method, url, headers=owner.headers)
    peer_resp = client.request(method, url, headers=unauthorized_peer.headers)

    # Vulnerable when owner succeeds (2xx) AND unauthorized peer also gets 2xx with non-empty matching resource
    both_2xx = 200 <= owner_resp.status_code < 300 and 200 <= peer_resp.status_code < 300
    similar_body = bool(peer_resp.text.strip()) and (
        abs(len(owner_resp.content) - len(peer_resp.content)) <= max(32, int(len(owner_resp.content) * 0.25))
    )
    vulnerable = both_2xx and similar_body

    return AccessComparisonResult(
        check_type="bola",
        method=method.upper(),
        url=url,
        owner_status=owner_resp.status_code,
        peer_status=peer_resp.status_code,
        vulnerable=vulnerable,
        evidence_summary=(
            f"Owner ({owner.label}) HTTP {owner_resp.status_code} ({len(owner_resp.content)}B) vs "
            f"Peer ({unauthorized_peer.label}) HTTP {peer_resp.status_code} ({len(peer_resp.content)}B)"
        ),
    )


def verify_bfla_access(
    client: httpx.Client,
    *,
    method: str,
    url: str,
    privileged_account: AccountCredential,
    low_priv_account: AccountCredential,
    payload: dict[str, Any] | None = None,
) -> AccessComparisonResult:
    """Compare privileged vs low-privilege role execution of an administrative function."""
    priv_resp = client.request(method, url, headers=privileged_account.headers, json=payload)
    low_resp = client.request(method, url, headers=low_priv_account.headers, json=payload)

    vulnerable = (200 <= priv_resp.status_code < 300) and (200 <= low_resp.status_code < 300)
    return AccessComparisonResult(
        check_type="bfla",
        method=method.upper(),
        url=url,
        owner_status=priv_resp.status_code,
        peer_status=low_resp.status_code,
        vulnerable=vulnerable,
        evidence_summary=(
            f"Privileged ({privileged_account.role}) HTTP {priv_resp.status_code} vs "
            f"Low-Privilege ({low_priv_account.role}) HTTP {low_resp.status_code}"
        ),
    )
