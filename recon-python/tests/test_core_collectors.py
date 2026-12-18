"""Offline mocked unit tests for DNS, RDAP/WHOIS, and SSL/TLS collectors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
import pytest

from app.collectors.dns_collector import collect_dns
from app.collectors.rdap_collector import collect_rdap
from app.collectors.tls_collector import collect_tls, parse_der_certificate
from app.security import SSRFBlockedError


def _generate_self_signed_der(
    *,
    common_name: str = "example.com",
    san_names: list[str] | None = None,
    days_valid: int = 30,
    expired: bool = False,
) -> bytes:
    """Create a real in-memory DER-encoded self-signed X.509 certificate."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    if expired:
        not_before = now - timedelta(days=60)
        not_after = now - timedelta(days=5)
    else:
        not_before = now - timedelta(days=1)
        not_after = now + timedelta(days=days_valid)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CyberTrace Test Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )

    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_names]),
            critical=False,
        )

    cert = builder.sign(private_key=private_key, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# DNS Collector Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_dns_parses_records_flags_and_filters_private_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DNS collector parses records, detects SPF/DMARC, and filters private IPs."""

    class FakeResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers: list[str] = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            assert self.nameservers == ["1.1.1.1", "8.8.8.8"]
            assert self.timeout == 3.0
            assert self.lifetime == 4.0

            if qname == "_dmarc.example.com" and rdtype == "TXT":
                return [SimpleNamespace(strings=[b"v=DMARC1; p=reject"])]

            mapping = {
                "A": [
                    SimpleNamespace(address="93.184.216.34"),
                    SimpleNamespace(address="10.0.0.5"),
                ],
                "AAAA": [
                    SimpleNamespace(address="2606:2800:220:1:248:1893:25c8:1946"),
                    SimpleNamespace(address="::1"),
                ],
                "MX": [SimpleNamespace(preference=10, exchange="mail.example.com.")],
                "TXT": [SimpleNamespace(strings=[b"v=spf1 ", b"include:_spf.example.com ~all"])],
                "NS": [SimpleNamespace(target="ns1.example.com.")],
                "SOA": [
                    SimpleNamespace(
                        mname="ns1.example.com.",
                        rname="hostmaster.example.com.",
                        serial=2026121801,
                    )
                ],
            }
            if rdtype == "CNAME":
                raise dns.resolver.NoAnswer()
            return mapping[rdtype]

    monkeypatch.setattr(dns.asyncresolver, "Resolver", FakeResolver)

    result = await collect_dns("HTTPS://Example.COM/path")

    assert result.domain == "example.com"
    assert result.a_records == ["93.184.216.34"]
    assert result.aaaa_records == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert result.public_ips == [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ]
    assert "10.0.0.5" not in result.public_ips
    assert "::1" not in result.public_ips
    assert result.mx_records == ["10 mail.example.com"]
    assert result.ns_records == ["ns1.example.com"]
    assert result.soa_records == ["ns1.example.com hostmaster.example.com 2026121801"]
    assert result.has_spf is True
    assert result.has_dmarc is True
    assert any("10.0.0.5" in w for w in result.warnings)
    assert any("::1" in w for w in result.warnings)


@pytest.mark.asyncio
async def test_collect_dns_handles_timeouts_and_nxdomain_without_crashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeouts and NXDOMAIN produce empty lists and warnings instead of exceptions."""

    class FailingResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers: list[str] = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            if rdtype == "A":
                raise dns.resolver.NXDOMAIN()
            if rdtype == "TXT":
                raise dns.resolver.LifetimeTimeout()
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.asyncresolver, "Resolver", FailingResolver)

    result = await collect_dns("missing.example.com")

    assert result.public_ips == []
    assert result.has_spf is False
    assert result.has_dmarc is False
    assert any("NXDOMAIN" in w for w in result.warnings)
    assert any("timed out" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# RDAP + WHOIS Fallback Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_rdap_parses_primary_rdap_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Primary RDAP JSON response populates registrar, dates, nameservers, and DNSSEC."""
    rdap_payload = {
        "status": ["client transfer prohibited"],
        "secureDNS": {"delegationSigned": True},
        "nameservers": [
            {"ldhName": "NS1.EXAMPLE.COM."},
            {"ldhName": "ns2.example.com"},
        ],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:44Z"},
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"],
                    ],
                ],
            }
        ],
    }

    request = httpx.Request("GET", "https://rdap.org/domain/example.com")
    fake_response = httpx.Response(200, json=rdap_payload, request=request)

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, headers: dict | None = None):
            assert url == "https://rdap.org/domain/example.com"
            assert headers is not None and "CyberTrace-OSINT" in headers["User-Agent"]
            return fake_response

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    result = await collect_rdap("example.com")

    assert result.source == "rdap"
    assert result.registrar == "RESERVED-Internet Assigned Numbers Authority"
    assert result.created_date == "1995-08-14T04:00:00Z"
    assert result.updated_date == "2026-08-14T07:01:44Z"
    assert result.expires_date == "2027-08-13T04:00:00Z"
    assert result.nameservers == ["ns1.example.com", "ns2.example.com"]
    assert result.status == ["client transfer prohibited"]
    assert result.dnssec is True


@pytest.mark.asyncio
async def test_collect_rdap_falls_back_to_whois_and_handles_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RDAP 404 falls back to python-whois, and handles double failure cleanly."""
    request = httpx.Request("GET", "https://rdap.org/domain/example.com")
    not_found_response = httpx.Response(404, request=request)

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, headers: dict | None = None):
            return not_found_response

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    fake_whois = SimpleNamespace(
        registrar="Fallback Registrar LLC",
        creation_date=datetime(2020, 1, 2, tzinfo=timezone.utc),
        updated_date=None,
        expiration_date=datetime(2028, 1, 2, tzinfo=timezone.utc),
        name_servers={"NS1.FALLBACK.NET", "ns2.fallback.net"},
        status="ok",
        dnssec="unsigned",
    )
    monkeypatch.setattr("app.collectors.rdap_collector.whois.whois", lambda _d: fake_whois)

    fallback_res = await collect_rdap("example.com")
    assert fallback_res.source == "whois_fallback"
    assert fallback_res.registrar == "Fallback Registrar LLC"
    assert fallback_res.dnssec is False
    assert sorted(fallback_res.nameservers) == ["ns1.fallback.net", "ns2.fallback.net"]
    assert any("HTTP 404" in w for w in fallback_res.warnings)

    def _raise_whois(_domain: str):
        raise OSError("Port 43 blocked")

    monkeypatch.setattr("app.collectors.rdap_collector.whois.whois", _raise_whois)
    unavailable_res = await collect_rdap("example.com")
    assert unavailable_res.source == "unavailable"
    assert any("Port 43 blocked" in w for w in unavailable_res.warnings)


# ---------------------------------------------------------------------------
# SSL/TLS Inspector Tests
# ---------------------------------------------------------------------------


def test_parse_der_certificate_valid_and_expired() -> None:
    """DER certificate parser extracts SANs, self-signed flag, and expiry math."""
    der_valid = _generate_self_signed_der(
        common_name="test.example.com",
        san_names=["test.example.com", "api.example.com"],
        days_valid=45,
        expired=False,
    )
    parsed = parse_der_certificate(der_valid)

    assert parsed["subject_cn"] == "test.example.com"
    assert parsed["issuer_cn"] == "test.example.com"
    assert parsed["issuer_org"] == "CyberTrace Test Org"
    assert parsed["is_self_signed"] is True
    assert parsed["is_expired"] is False
    assert parsed["days_until_expiry"] >= 44
    assert parsed["san_domains"] == ["test.example.com", "api.example.com"]
    assert len(parsed["sha256_fingerprint"]) == 64

    der_expired = _generate_self_signed_der(
        common_name="expired.example.com",
        san_names=["expired.example.com"],
        expired=True,
    )
    parsed_expired = parse_der_certificate(der_expired)
    assert parsed_expired["is_expired"] is True
    assert parsed_expired["days_until_expiry"] < 0


@pytest.mark.asyncio
async def test_collect_tls_falls_back_to_unverified_cert_fetch_on_self_signed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Untrusted/self-signed certs fall back to read-only CERT_NONE fetch for inspection."""
    der_bytes = _generate_self_signed_der(
        common_name="selfsigned.example.com",
        san_names=["selfsigned.example.com"],
    )

    fake_ssl_obj = MagicMock()
    fake_ssl_obj.getpeercert.return_value = der_bytes
    fake_ssl_obj.version.return_value = "TLSv1.3"
    fake_ssl_obj.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    fake_writer = MagicMock()
    fake_writer.get_extra_info.return_value = fake_ssl_obj
    fake_writer.close = MagicMock()
    fake_writer.wait_closed = AsyncMock()

    call_count = 0

    async def fake_open_connection(*, host, port, server_hostname, **kwargs):
        nonlocal call_count
        call_count += 1
        assert host == "93.184.216.34"
        assert server_hostname == "selfsigned.example.com"
        assert "ssl" in kwargs
        if call_count == 1:
            raise ssl.SSLCertVerificationError("self-signed certificate")
        return MagicMock(), fake_writer

    monkeypatch.setattr("app.collectors.tls_collector.asyncio.open_connection", fake_open_connection)

    result = await collect_tls("selfsigned.example.com", resolved_ip="93.184.216.34")

    assert call_count == 2
    assert result.available is True
    assert result.is_trusted is False
    assert result.is_self_signed is True
    assert result.protocol_version == "TLSv1.3"
    assert result.cipher_suite == "TLS_AES_256_GCM_SHA384"
    assert result.san_domains == ["selfsigned.example.com"]
    assert result.verification_error is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("private_ip", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"])
async def test_collect_tls_blocks_ssrf_before_socket_open(
    monkeypatch: pytest.MonkeyPatch,
    private_ip: str,
) -> None:
    """Private/loopback/metadata IPs raise SSRFBlockedError before any socket opens."""
    mock_open = AsyncMock()
    monkeypatch.setattr("app.collectors.tls_collector.asyncio.open_connection", mock_open)

    with pytest.raises(SSRFBlockedError):
        await collect_tls("example.com", resolved_ip=private_ip)

    mock_open.assert_not_called()


@pytest.mark.asyncio
async def test_collect_tls_handles_timeout_gracefully(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Closed/timed-out port 443 returns available=False with a warning."""

    async def fake_timeout(*args, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr("app.collectors.tls_collector.asyncio.open_connection", fake_timeout)

    result = await collect_tls("example.com", resolved_ip="93.184.216.34")
    assert result.available is False
    assert any("unavailable" in w for w in result.warnings)
