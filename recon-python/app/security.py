"""Security utilities for domain validation and SSRF prevention."""

from __future__ import annotations

import ipaddress
import re

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_BLOCKED_EXACT_HOSTS = frozenset({"localhost", "localhost.localdomain"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")


class SSRFBlockedError(Exception):
    """Raised when an IP address resolves to a private or non-routable range."""


def normalize_and_validate_domain(domain: str) -> str:
    """Normalize a user-supplied domain and enforce strict public FQDN rules."""
    if not isinstance(domain, str):
        raise ValueError("Domain must be a string.")

    cleaned = domain.strip()
    if not cleaned:
        raise ValueError("Domain must not be empty.")

    # Strip URL scheme if a user pastes a full URL.
    cleaned = _SCHEME_RE.sub("", cleaned)

    # Strip path, query string, or fragment.
    cleaned = re.split(r"[/?#]", cleaned, maxsplit=1)[0].strip()

    # Strip trailing root dot and normalize case.
    cleaned = cleaned.rstrip(".").lower()

    if not cleaned:
        raise ValueError("Domain must not be empty.")

    if any(ch.isspace() for ch in cleaned) or "@" in cleaned or ":" in cleaned or "[" in cleaned or "]" in cleaned:
        raise ValueError(f"Invalid hostname format: {domain!r}")

    # Reject raw IPv4/IPv6 literals before FQDN checks.
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP addresses are not permitted; provide a domain name: {cleaned}")

    if cleaned in _BLOCKED_EXACT_HOSTS or cleaned.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Local or internal hostnames are not permitted: {cleaned}")

    if len(cleaned) > 253 or "." not in cleaned:
        raise ValueError(f"Domain must be a valid FQDN: {cleaned}")

    labels = cleaned.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError(f"Invalid domain label {label!r} in {cleaned}")

    if not _TLD_RE.match(labels[-1]):
        raise ValueError(f"Invalid top-level domain {labels[-1]!r} in {cleaned}")

    return cleaned


def is_ip_public(ip_str: str) -> bool:
    """Return True only if ip_str is a valid, globally routable IPv4 or IPv6 address."""
    if not isinstance(ip_str, str):
        return False

    candidate = ip_str.strip()
    if not candidate:
        return False

    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) so IPv4 private checks apply.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False

    return True


def assert_safe_ip(ip_str: str) -> str:
    """Verify ip_str is a public IP address, otherwise raise SSRFBlockedError."""
    if not is_ip_public(ip_str):
        raise SSRFBlockedError(f"Blocked non-public or invalid IP address: {ip_str!r}")
    return str(ipaddress.ip_address(ip_str.strip()))
