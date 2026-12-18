"""IP-to-ASN and hosting/CDN enrichment via Team Cymru DNS and RDAP fallback."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import dns.asyncresolver
import dns.exception
import httpx

from app.collectors.models import IPASNInfo
from app.security import is_ip_public

PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
RDAP_IP_URL = "https://rdap.org/ip"
USER_AGENT = "CyberTrace-OSINT/1.0"

CDN_ASNS = frozenset(
    {
        "AS13335",   # Cloudflare
        "AS209242",  # Cloudflare
        "AS54113",   # Fastly
        "AS20940",   # Akamai
        "AS16625",   # Akamai
        "AS12222",   # Akamai
        "AS32787",   # Akamai Prolexic
        "AS19551",   # Imperva / Incapsula
        "AS30148",   # Sucuri
        "AS15133",   # Edgecast / Edgio
    }
)

CDN_KEYWORDS = (
    "cloudflare",
    "fastly",
    "akamai",
    "cloudfront",
    "vercel",
    "netlify",
    "imperva",
    "incapsula",
    "sucuri",
    "google cloud cdn",
    "edgecast",
    "stackpath",
)


def is_cdn_provider(asn: str | None, org: str | None) -> bool:
    """Identify whether an ASN or organization name belongs to a known CDN/edge provider."""
    if asn and asn.upper() in CDN_ASNS:
        return True
    if org:
        lowered = org.lower()
        return any(keyword in lowered for keyword in CDN_KEYWORDS)
    return False


def _build_resolver() -> dns.asyncresolver.Resolver:
    """Create an async resolver pinned to public nameservers."""
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_NAMESERVERS)
    resolver.timeout = 3.0
    resolver.lifetime = 4.0
    return resolver


def _cymru_origin_qname(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Construct the Team Cymru reverse DNS TXT query name for IPv4 or IPv6."""
    if ip_obj.version == 4:
        reversed_octets = ".".join(reversed(str(ip_obj).split(".")))
        return f"{reversed_octets}.origin.asn.cymru.com"

    nibbles = ip_obj.exploded.replace(":", "")[::-1]
    return f"{'.'.join(nibbles)}.origin6.asn.cymru.com"


def _decode_txt(rdata: object) -> str:
    """Extract plain text from a dnspython TXT record."""
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return "".join(
            chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else str(chunk)
            for chunk in strings
        )
    return str(rdata).strip('"')


async def _lookup_asn_org(
    resolver: dns.asyncresolver.Resolver,
    asn: str,
    asn_org_cache: dict[str, str | None],
    asn_locks: dict[str, asyncio.Lock],
) -> str | None:
    """Fetch organization name for an ASN with per-scan deduplicated caching."""
    if asn in asn_org_cache:
        return asn_org_cache[asn]

    lock = asn_locks.setdefault(asn, asyncio.Lock())
    async with lock:
        if asn in asn_org_cache:
            return asn_org_cache[asn]

        org: str | None = None
        try:
            answer = await resolver.resolve(f"{asn}.asn.cymru.com", "TXT")
            for rdata in answer:
                text = _decode_txt(rdata)
                parts = [p.strip() for p in text.split("|")]
                if len(parts) >= 5 and parts[-1]:
                    org = parts[-1]
                    break
                if len(parts) >= 2 and parts[-1]:
                    org = parts[-1]
                    break
        except dns.exception.DNSException:
            org = None

        asn_org_cache[asn] = org
        return org


async def _lookup_team_cymru(
    resolver: dns.asyncresolver.Resolver,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    asn_org_cache: dict[str, str | None],
    asn_locks: dict[str, asyncio.Lock],
) -> IPASNInfo | None:
    """Query Team Cymru DNS-to-ASN TXT records for an IP."""
    qname = _cymru_origin_qname(ip_obj)
    try:
        answer = await resolver.resolve(qname, "TXT")
    except dns.exception.DNSException:
        return None

    for rdata in answer:
        text = _decode_txt(rdata)
        parts = [p.strip() for p in text.split("|")]
        if not parts or not parts[0]:
            continue

        raw_asn = parts[0].split()[0].upper()
        if not raw_asn or raw_asn == "NA":
            continue
        asn = raw_asn if raw_asn.startswith("AS") else f"AS{raw_asn}"

        bgp_prefix = parts[1] if len(parts) > 1 and parts[1] else None
        country = parts[2] if len(parts) > 2 and parts[2] else None
        registry = parts[3] if len(parts) > 3 and parts[3] else None

        org = await _lookup_asn_org(resolver, asn, asn_org_cache, asn_locks)

        return IPASNInfo(
            ip=str(ip_obj),
            version=4 if ip_obj.version == 4 else 6,
            asn=asn,
            org=org,
            bgp_prefix=bgp_prefix,
            country=country,
            registry=registry,
            source="team_cymru",
            is_cdn=is_cdn_provider(asn, org),
        )

    return None


def _extract_rdap_org(data: dict[str, Any]) -> str | None:
    """Extract an organization or network name from an RDAP IP JSON payload."""
    for entity in data.get("entities", []):
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    val = str(prop[3]).strip()
                    if val:
                        return val

    name = data.get("name")
    if name:
        return str(name).strip()
    return None


async def _lookup_rdap_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> IPASNInfo | None:
    """Fallback IP enrichment using rdap.org/ip/{ip}."""
    ip_str = str(ip_obj)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json",
    }
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=5.0) as client:
            response = await client.get(f"{RDAP_IP_URL}/{ip_str}", headers=headers)
        if response.status_code != 200:
            return None
        payload = response.json()
        if not isinstance(payload, dict):
            return None
    except (httpx.HTTPError, ValueError):
        return None

    org = _extract_rdap_org(payload)
    country = str(payload["country"]).strip() if payload.get("country") else None
    cidr_list = payload.get("cidr0_cidrs")
    bgp_prefix: str | None = None
    if isinstance(cidr_list, list) and cidr_list:
        first_cidr = cidr_list[0]
        if isinstance(first_cidr, dict):
            v4 = first_cidr.get("v4prefix")
            v6 = first_cidr.get("v6prefix")
            length = first_cidr.get("length")
            prefix_ip = v4 or v6
            if prefix_ip and length is not None:
                bgp_prefix = f"{prefix_ip}/{length}"

    return IPASNInfo(
        ip=ip_str,
        version=4 if ip_obj.version == 4 else 6,
        asn=None,
        org=org,
        bgp_prefix=bgp_prefix,
        country=country,
        registry=None,
        source="rdap",
        is_cdn=is_cdn_provider(None, org),
    )


async def collect_ip_asn(ips: list[str]) -> tuple[dict[str, IPASNInfo], list[str]]:
    """Deduplicate, SSRF-filter, and enrich public IPs with ASN and CDN attribution."""
    warnings: list[str] = []
    unique_public_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()

    for raw_ip in ips:
        candidate = raw_ip.strip() if isinstance(raw_ip, str) else ""
        if not is_ip_public(candidate):
            warnings.append(f"Skipped non-public or invalid IP {raw_ip!r} in IP/ASN enrichment.")
            continue
        ip_obj = ipaddress.ip_address(candidate)
        canonical = str(ip_obj)
        if canonical not in seen:
            seen.add(canonical)
            unique_public_ips.append(ip_obj)

    if not unique_public_ips:
        return {}, warnings

    resolver = _build_resolver()
    semaphore = asyncio.Semaphore(5)
    asn_org_cache: dict[str, str | None] = {}
    asn_locks: dict[str, asyncio.Lock] = {}

    async def _enrich_one(
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> tuple[str, IPASNInfo]:
        async with semaphore:
            info = await _lookup_team_cymru(resolver, ip_obj, asn_org_cache, asn_locks)
            if info is None:
                info = await _lookup_rdap_ip(ip_obj)
            if info is None:
                warnings.append(f"ASN/hosting enrichment unavailable for {ip_obj}.")
                info = IPASNInfo(
                    ip=str(ip_obj),
                    version=4 if ip_obj.version == 4 else 6,
                    source="unavailable",
                )
            return str(ip_obj), info

    enriched_pairs = await asyncio.gather(*[_enrich_one(ip_obj) for ip_obj in unique_public_ips])
    return dict(enriched_pairs), warnings
