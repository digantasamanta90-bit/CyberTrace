"""Offline mocked unit tests for subdomain, IP/ASN, and tech collectors."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
import pytest

from app.collectors.ip_asn_collector import collect_ip_asn
from app.collectors.subdomain_collector import collect_subdomains
from app.collectors.tech_collector import collect_tech
from app.security import SSRFBlockedError


# ---------------------------------------------------------------------------
# Subdomain Collector Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_subdomains_cleans_dedupes_caps_detects_wildcard_and_filters_private_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """crt.sh output is cleaned, deduplicated, capped, wildcard-checked, and SSRF-filtered."""
    crt_payload = [
        {"name_value": "*.api.example.com\napi.example.com\ndev.example.com"},
        {"name_value": "Example.COM\nevil.com\nnotexample.com"},
        {"name_value": "staging.example.com."},
        {"name_value": "wc.example.com"},
    ]
    req = httpx.Request("GET", "https://crt.sh/?q=%.example.com&output=json")
    ok_resp = httpx.Response(200, json=crt_payload, request=req)

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, params=None, headers=None):
            return ok_resp

    class FakeResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            # Canary wildcard check returns 1.2.3.4
            if qname.startswith("_ct-wc-check-8f2k9."):
                if rdtype == "A":
                    return [SimpleNamespace(address="1.2.3.4")]
                raise dns.resolver.NoAnswer()

            # Sorted discovered candidates:
            # api.example.com, dev.example.com, staging.example.com, wc.example.com
            # Capped at max_resolve=3 -> api, dev, staging
            if qname == "api.example.com":
                if rdtype == "A":
                    return [
                        SimpleNamespace(address="93.184.216.34"),
                        SimpleNamespace(address="10.0.0.9"),
                    ]
                raise dns.resolver.NoAnswer()
            if qname == "dev.example.com":
                if rdtype == "CNAME":
                    return [SimpleNamespace(target="dev-app.herokuapp.com.")]
                raise dns.resolver.NoAnswer()
            if qname == "staging.example.com":
                if rdtype == "A":
                    # Matches wildcard IP with no CNAME
                    return [SimpleNamespace(address="1.2.3.4")]
                raise dns.resolver.NoAnswer()
            raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(dns.asyncresolver, "Resolver", FakeResolver)

    res = await collect_subdomains("example.com", max_resolve=3)

    assert res.source == "crt.sh"
    assert res.total_discovered == 4
    assert res.resolved_checked == 3
    assert res.wildcard_detected is True
    assert res.wildcard_ips == ["1.2.3.4"]
    assert [s.hostname for s in res.subdomains] == [
        "api.example.com",
        "dev.example.com",
        "staging.example.com",
    ]

    api_entry, dev_entry, staging_entry = res.subdomains
    assert api_entry.public_ips == ["93.184.216.34"]
    assert "10.0.0.9" not in api_entry.public_ips
    assert api_entry.is_live is True
    assert dev_entry.cnames == ["dev-app.herokuapp.com"]
    assert dev_entry.is_live is True
    assert staging_entry.matches_wildcard is True
    assert staging_entry.is_live is False
    assert any("capped" in w.lower() for w in res.warnings)
    assert any("10.0.0.9" in w for w in res.warnings)
    assert any("Wildcard DNS" in w for w in res.warnings)


@pytest.mark.asyncio
async def test_collect_subdomains_retries_502_and_falls_back_to_hackertarget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """502 from crt.sh retries once and falls back to HackerTarget hostsearch."""
    crt_calls = 0

    async def no_sleep(_secs: float) -> None:
        return None

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, params=None, headers=None):
            nonlocal crt_calls
            if "crt.sh" in url:
                crt_calls += 1
                req = httpx.Request("GET", url)
                return httpx.Response(502, request=req)
            req = httpx.Request("GET", url)
            body = (
                "API count exceeded - Increase Quota with Membership\n"
                "app.example.com,93.184.216.34\n"
                "other.org,1.1.1.1\n"
            )
            return httpx.Response(200, text=body, request=req)

    class EmptyResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            if qname == "app.example.com" and rdtype == "A":
                return [SimpleNamespace(address="93.184.216.34")]
            raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr("app.collectors.subdomain_collector.asyncio.sleep", no_sleep)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(dns.asyncresolver, "Resolver", EmptyResolver)

    res = await collect_subdomains("example.com")

    assert crt_calls == 2
    assert res.source == "hackertarget"
    assert [s.hostname for s in res.subdomains] == ["app.example.com"]
    assert res.subdomains[0].source == "hackertarget"
    assert res.subdomains[0].is_live is True


# ---------------------------------------------------------------------------
# IP/ASN Collector Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_ip_asn_cymru_dedupes_caches_and_flags_cdn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Team Cymru parses IPv4 & IPv6, deduplicates IPs, caches ASNs, and flags CDNs."""
    queried_names: list[str] = []

    class FakeResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            queried_names.append(qname)
            if qname == "12.44.21.104.origin.asn.cymru.com":
                return [SimpleNamespace(strings=[b"13335 | 104.21.0.0/16 | US | arin | 2020-01-01"])]
            if qname == "13.44.21.104.origin.asn.cymru.com":
                return [SimpleNamespace(strings=[b"13335 | 104.21.0.0/16 | US | arin | 2020-01-01"])]
            if qname == "AS13335.asn.cymru.com":
                return [SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])]
            if qname.endswith(".origin6.asn.cymru.com"):
                return [SimpleNamespace(strings=[b"15169 | 2001:4860:4860::/48 | US | arin | 2012-01-01"])]
            if qname == "AS15169.asn.cymru.com":
                return [SimpleNamespace(strings=[b"15169 | US | arin | 2000-03-30 | GOOGLE, US"])]
            raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.asyncresolver, "Resolver", FakeResolver)

    ip_map, warnings = await collect_ip_asn(
        ["104.21.44.12", "104.21.44.12", "104.21.44.13", "2001:4860:4860::8888", "127.0.0.1"]
    )

    assert len(ip_map) == 3
    assert "127.0.0.1" not in ip_map
    assert any("127.0.0.1" in w for w in warnings)

    # Deduplicated: 104.21.44.12 queried once; AS13335 org cached
    assert queried_names.count("12.44.21.104.origin.asn.cymru.com") == 1
    assert queried_names.count("AS13335.asn.cymru.com") == 1

    cf = ip_map["104.21.44.12"]
    assert cf.asn == "AS13335"
    assert cf.org == "CLOUDFLARENET, US"
    assert cf.is_cdn is True
    assert cf.source == "team_cymru"

    gg = ip_map["2001:4860:4860::8888"]
    assert gg.version == 6
    assert gg.asn == "AS15169"
    assert gg.is_cdn is False


@pytest.mark.asyncio
async def test_collect_ip_asn_falls_back_to_rdap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falls back to rdap.org/ip/{ip} when Team Cymru returns no records."""

    class FailingResolver:
        def __init__(self, configure: bool = True) -> None:
            self.nameservers = []
            self.timeout = 0.0
            self.lifetime = 0.0

        async def resolve(self, qname: str, rdtype: str):
            raise dns.resolver.NXDOMAIN()

    rdap_ip_payload = {
        "name": "NET-93-184-216-0",
        "country": "US",
        "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
        "entities": [
            {
                "vcardArray": [
                    "vcard",
                    [["fn", {}, "text", "Edgecast Inc."]],
                ]
            }
        ],
    }

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, headers=None):
            req = httpx.Request("GET", url)
            return httpx.Response(200, json=rdap_ip_payload, request=req)

    monkeypatch.setattr(dns.asyncresolver, "Resolver", FailingResolver)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    ip_map, warnings = await collect_ip_asn(["93.184.216.34"])

    assert warnings == []
    info = ip_map["93.184.216.34"]
    assert info.source == "rdap"
    assert info.org == "Edgecast Inc."
    assert info.country == "US"
    assert info.bgp_prefix == "93.184.216.0/24"
    assert info.is_cdn is True


# ---------------------------------------------------------------------------
# Tech Fingerprinter Collector Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_tech_detects_stack_versions_and_security_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Detects server, framework, CMS, script versions, cookies, and security headers."""
    html_body = """
    <!doctype html>
    <html>
      <head>
        <title>  Demo Portal  </title>
        <meta name="generator" content="WordPress 6.5.2" />
        <script src="https://cdn.example.com/assets/jquery-3.7.1.min.js"></script>
      </head>
      <body>Welcome</body>
    </html>
    """
    headers = [
        ("server", "nginx/1.18.0"),
        ("x-powered-by", "Express"),
        ("cf-ray", "8a1b2c3d4e5f-DFW"),
        ("set-cookie", "PHPSESSID=xyz123; Path=/; HttpOnly"),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
    ]

    class FakeAsyncClient:
        def __init__(self, **kwargs) -> None:
            assert kwargs.get("follow_redirects") is False

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, headers=None):
            req = httpx.Request("GET", url)
            return httpx.Response(
                200,
                headers=[
                    ("server", "nginx/1.18.0"),
                    ("x-powered-by", "Express"),
                    ("cf-ray", "8a1b2c3d4e5f-DFW"),
                    ("set-cookie", "PHPSESSID=xyz123; Path=/; HttpOnly"),
                    ("strict-transport-security", "max-age=31536000"),
                    ("x-content-type-options", "nosniff"),
                ],
                text=html_body,
                request=req,
            )

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    res = await collect_tech("example.com", resolved_ip="93.184.216.34")

    assert res.available is True
    assert res.http_status == 200
    assert res.page_title == "Demo Portal"
    assert res.server_header == "nginx/1.18.0"
    assert res.x_powered_by == "Express"

    by_name = {t.name: t for t in res.technologies}
    assert by_name["Nginx"].version == "1.18.0"
    assert by_name["Express"].category == "Backend / Runtime"
    assert "Cloudflare" in by_name
    assert by_name["WordPress"].version == "6.5.2"
    assert by_name["jQuery"].version == "3.7.1"
    assert "PHP" in by_name

    assert res.security_headers["strict-transport-security"] is True
    assert res.security_headers["x-content-type-options"] is True
    assert res.security_headers["content-security-policy"] is False


@pytest.mark.asyncio
async def test_collect_tech_blocks_direct_private_ip_and_ssrf_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Direct private IPs and 302 redirects to cloud metadata raise SSRFBlockedError."""
    mock_get = AsyncMock()
    monkeypatch.setattr(httpx.AsyncClient, "get", mock_get)

    with pytest.raises(SSRFBlockedError):
        await collect_tech("example.com", resolved_ip="127.0.0.1")
    mock_get.assert_not_called()

    requested_urls: list[str] = []

    class RedirectingClient:
        def __init__(self, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, headers=None):
            requested_urls.append(url)
            req = httpx.Request("GET", url)
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                request=req,
            )

    monkeypatch.setattr(httpx, "AsyncClient", RedirectingClient)

    with pytest.raises(SSRFBlockedError):
        await collect_tech("example.com", resolved_ip="93.184.216.34")

    # Never requested the redirected metadata IP
    assert requested_urls == ["https://example.com/"]
