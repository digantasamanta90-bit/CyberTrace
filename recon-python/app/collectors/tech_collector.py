"""Lightweight passive HTTP technology fingerprinter with SSRF redirect guard."""

from __future__ import annotations

from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.asyncresolver
import dns.exception
import httpx

from app.collectors.models import TechFingerprintResult, TechMatch
from app.security import SSRFBlockedError, assert_safe_ip, normalize_and_validate_domain

PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
RULES_PATH = Path(__file__).resolve().parents[1] / "fingerprints" / "rules.json"
USER_AGENT = "CyberTrace-OSINT/1.0"
MAX_HTML_BYTES = 262_144
MAX_REDIRECTS = 3
HTTP_TIMEOUT_SECONDS = 5.0

SECURITY_HEADER_KEYS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')
_SCRIPT_SRC_RE = re.compile(
    r'<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|\'([^\']+)\')',
    re.IGNORECASE,
)


def _format_exc(exc: BaseException) -> str:
    """Format an exception including its class name when str(exc) is empty."""
    detail = str(exc).strip()
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


@lru_cache(maxsize=1)
def load_fingerprint_rules() -> list[dict[str, Any]]:
    """Load community fingerprint rules from rules.json once."""
    data = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Fingerprint rules.json must contain a JSON array.")
    return data


async def _resolve_first_ip(hostname: str) -> str | None:
    """Resolve the first A or AAAA record via public DNS resolvers."""
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_NAMESERVERS)
    resolver.timeout = 3.0
    resolver.lifetime = 4.0

    for rdtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(hostname, rdtype)
            for rdata in answer:
                ip = str(getattr(rdata, "address", rdata)).strip()
                if ip:
                    return ip
        except dns.exception.DNSException:
            continue
    return None


async def _assert_url_host_safe(url: str) -> None:
    """Validate a redirect or target URL's host and verify its IP is public."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SSRFBlockedError(f"Blocked non-HTTP redirect target: {url!r}")

    host = parsed.hostname.strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        assert_safe_ip(host)
        return

    try:
        normalized_host = normalize_and_validate_domain(host)
    except ValueError as exc:
        raise SSRFBlockedError(f"Blocked unsafe redirect host {host!r}: {exc}") from exc

    resolved = await _resolve_first_ip(normalized_host)
    if resolved is None:
        raise SSRFBlockedError(f"Redirect host {normalized_host!r} failed DNS resolution.")
    assert_safe_ip(resolved)


def _extract_meta_tags(html: str) -> dict[str, str]:
    """Extract <meta name|property="..." content="..."> values (lowercased keys)."""
    metas: dict[str, str] = {}
    for match in _META_TAG_RE.finditer(html):
        attrs: dict[str, str] = {}
        for attr_match in _ATTR_RE.finditer(match.group(0)):
            key = attr_match.group(1).lower()
            val = attr_match.group(2) or attr_match.group(3) or attr_match.group(4) or ""
            attrs[key] = val
        meta_key = (attrs.get("name") or attrs.get("property") or "").strip().lower()
        meta_content = attrs.get("content", "").strip()
        if meta_key and meta_content and meta_key not in metas:
            metas[meta_key] = meta_content
    return metas


def _extract_script_srcs(html: str) -> list[str]:
    """Extract <script src="..."> URLs from HTML."""
    srcs: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(html):
        src = (match.group(1) or match.group(2) or "").strip()
        if src:
            srcs.append(src)
    return srcs


def _extract_cookie_names(headers: httpx.Headers) -> list[str]:
    """Extract cookie names from Set-Cookie response headers."""
    names: list[str] = []
    for raw_cookie in headers.get_list("set-cookie"):
        first_part = raw_cookie.split(";", 1)[0]
        if "=" in first_part:
            name = first_part.split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names


def _match_rules(
    *,
    headers_map: dict[str, str],
    cookie_names: list[str],
    meta_tags: dict[str, str],
    script_srcs: list[str],
    html_text: str,
) -> list[TechMatch]:
    """Evaluate response metadata and HTML against rules.json."""
    rules = load_fingerprint_rules()
    matched: dict[str, TechMatch] = {}

    for rule in rules:
        name = str(rule["name"])
        category = str(rule["category"])
        version: str | None = None
        evidence_parts: list[str] = []
        confidence_rank = 0  # 3=high (header/meta), 2=medium (cookie/script), 1=low (html)

        for hdr_key, pattern in rule.get("headers", {}).items():
            hdr_val = headers_map.get(hdr_key.lower())
            if hdr_val:
                m = re.search(pattern, hdr_val, re.IGNORECASE)
                if m:
                    confidence_rank = max(confidence_rank, 3)
                    evidence_parts.append(f"header:{hdr_key}")
                    if m.lastindex and m.group(1) and version is None:
                        version = m.group(1)

        for cookie_pattern in rule.get("cookies", []):
            for cookie_name in cookie_names:
                if re.search(cookie_pattern, cookie_name, re.IGNORECASE):
                    confidence_rank = max(confidence_rank, 2)
                    evidence_parts.append(f"cookie:{cookie_name}")
                    break

        for meta_key, pattern in rule.get("meta", {}).items():
            meta_val = meta_tags.get(meta_key.lower())
            if meta_val:
                m = re.search(pattern, meta_val, re.IGNORECASE)
                if m:
                    confidence_rank = max(confidence_rank, 3)
                    evidence_parts.append(f"meta:{meta_key}")
                    if m.lastindex and m.group(1) and version is None:
                        version = m.group(1)

        for script_pattern in rule.get("scripts", []):
            for src in script_srcs:
                m = re.search(script_pattern, src, re.IGNORECASE)
                if m:
                    confidence_rank = max(confidence_rank, 2)
                    evidence_parts.append("script")
                    if m.lastindex and m.group(1) and version is None:
                        version = m.group(1)
                    break

        for html_pattern in rule.get("html", []):
            m = re.search(html_pattern, html_text, re.IGNORECASE)
            if m:
                confidence_rank = max(confidence_rank, 2 if confidence_rank == 0 else confidence_rank)
                evidence_parts.append("html")
                if m.lastindex and m.group(1) and version is None:
                    version = m.group(1)
                break

        if evidence_parts:
            confidence = "high" if confidence_rank >= 3 else "medium"
            deduped_evidence = ", ".join(dict.fromkeys(evidence_parts))
            matched[name] = TechMatch(
                name=name,
                category=category,
                version=version,
                confidence=confidence,
                evidence=deduped_evidence,
            )

    return list(matched.values())


async def _fetch_following_safe_redirects(
    client: httpx.AsyncClient,
    start_url: str,
    warnings: list[str],
) -> tuple[httpx.Response | None, str]:
    """Fetch a URL manually following up to MAX_REDIRECTS with SSRF validation per hop."""
    current_url = start_url
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    for _hop in range(MAX_REDIRECTS + 1):
        response = await client.get(current_url, headers=headers)
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("location")
            if not location:
                return response, current_url
            next_url = urljoin(current_url, location.strip())
            await _assert_url_host_safe(next_url)
            current_url = next_url
            continue
        return response, current_url

    warnings.append(f"Stopped after {MAX_REDIRECTS} redirects for {start_url}.")
    return None, current_url


async def collect_tech(
    hostname: str,
    resolved_ip: str | None = None,
) -> TechFingerprintResult:
    """Perform a single passive HTTP GET and fingerprint web technologies safely."""
    normalized = normalize_and_validate_domain(hostname)
    warnings: list[str] = []

    if resolved_ip is not None:
        assert_safe_ip(resolved_ip)
    else:
        candidate_ip = await _resolve_first_ip(normalized)
        if candidate_ip is None:
            warnings.append(f"No IP resolved for HTTP tech fingerprinting of {normalized}.")
            return TechFingerprintResult(
                hostname=normalized,
                available=False,
                warnings=warnings,
            )
        assert_safe_ip(candidate_ip)

    response: httpx.Response | None = None
    final_url = f"https://{normalized}/"

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=HTTP_TIMEOUT_SECONDS,
    ) as client:
        try:
            response, final_url = await _fetch_following_safe_redirects(
                client, f"https://{normalized}/", warnings
            )
        except SSRFBlockedError:
            raise
        except httpx.HTTPError as https_exc:
            warnings.append(f"HTTPS request failed ({_format_exc(https_exc)}); trying HTTP fallback.")
            try:
                response, final_url = await _fetch_following_safe_redirects(
                    client, f"http://{normalized}/", warnings
                )
            except SSRFBlockedError:
                raise
            except httpx.HTTPError as http_exc:
                warnings.append(f"HTTP fallback failed ({_format_exc(http_exc)}).")
                return TechFingerprintResult(
                    hostname=normalized,
                    available=False,
                    warnings=warnings,
                )

    if response is None:
        return TechFingerprintResult(
            hostname=normalized,
            available=False,
            final_url=final_url,
            warnings=warnings,
        )

    headers_map = {k.lower(): v for k, v in response.headers.items()}
    cookie_names = _extract_cookie_names(response.headers)

    raw_bytes = response.content[:MAX_HTML_BYTES]
    encoding = response.encoding or "utf-8"
    html_text = raw_bytes.decode(encoding, errors="replace")

    title_match = _TITLE_RE.search(html_text)
    page_title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else None

    meta_tags = _extract_meta_tags(html_text)
    script_srcs = _extract_script_srcs(html_text)

    technologies = _match_rules(
        headers_map=headers_map,
        cookie_names=cookie_names,
        meta_tags=meta_tags,
        script_srcs=script_srcs,
        html_text=html_text,
    )

    security_headers = {key: (key in headers_map) for key in SECURITY_HEADER_KEYS}

    return TechFingerprintResult(
        hostname=normalized,
        available=True,
        final_url=final_url,
        http_status=response.status_code,
        page_title=page_title or None,
        technologies=technologies,
        server_header=headers_map.get("server"),
        x_powered_by=headers_map.get("x-powered-by"),
        security_headers=security_headers,
        warnings=warnings,
    )
