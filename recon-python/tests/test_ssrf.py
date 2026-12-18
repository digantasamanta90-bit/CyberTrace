"""Unit tests for SSRF IP blocking and domain normalization guards."""

import pytest

from app.security import (
    SSRFBlockedError,
    assert_safe_ip,
    is_ip_public,
    normalize_and_validate_domain,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.0.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.42",
        "fc00::1",
        "fd12:3456:789a::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "100.64.0.1",
        "240.0.0.1",
        "not-an-ip",
        "",
    ],
)
def test_non_public_ips_are_blocked(ip: str) -> None:
    """Loopback, RFC1918, metadata, multicast, reserved, and invalid IPs must be rejected."""
    assert is_ip_public(ip) is False
    with pytest.raises(SSRFBlockedError):
        assert_safe_ip(ip)


@pytest.mark.parametrize(
    "ip",
    [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "2606:4700:4700::1111",
    ],
)
def test_public_ips_are_allowed(ip: str) -> None:
    """Globally routable IPv4 and IPv6 addresses must pass the SSRF guard."""
    assert is_ip_public(ip) is True
    assert assert_safe_ip(ip) == ip


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://sub.example.edu/login?next=/dash#top", "sub.example.edu"),
        ("http://EXAMPLE.ORG.", "example.org"),
        ("my-app-01.co.uk", "my-app-01.co.uk"),
    ],
)
def test_domain_normalization_valid_cases(raw: str, expected: str) -> None:
    """Valid FQDNs and URLs are normalized cleanly to lowercase hostnames."""
    assert normalize_and_validate_domain(raw) == expected


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "   ",
        "localhost",
        "api.localhost",
        "printer.local",
        "db.internal",
        "intranet",
        "127.0.0.1",
        "192.168.1.1",
        "::1",
        "http://169.254.169.254/latest/meta-data",
        "example.com:8080",
        "user@example.com",
        "-bad.example.com",
        "bad-.example.com",
        "double..dot.com",
        "exa mple.com",
        "domain.123",
    ],
)
def test_domain_validation_rejects_unsafe_or_malformed_inputs(bad_domain: str) -> None:
    """IPs, internal hostnames, and malformed domains must raise ValueError."""
    with pytest.raises(ValueError):
        normalize_and_validate_domain(bad_domain)
