"""Passive subdomain enumeration via Certificate Transparency and DNS verification."""

from __future__ import annotations

import asyncio
import re
from typing import Literal

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from app.collectors.models import SubdomainEntry, SubdomainResult
from app.security import is_ip_public, normalize_and_validate_domain

PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
CRT_SH_URL = "https://crt.sh/"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
USER_AGENT = "CyberTrace-OSINT/1.0"
WILDCARD_CANARY_LABEL = "_ct-wc-check-8f2k9"

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$"
)
_RETRYABLE_STATUS_CODES = frozenset({502, 503, 504})


def _build_resolver() -> dns.asyncresolver.Resolver:
    """Create a public async DNS resolver with tight subdomain check timeouts."""
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_NAMESERVERS)
    resolver.timeout = 2.5
    resolver.lifetime = 3.5
    return resolver


def _clean_candidate_hostname(raw: str, root_domain: str) -> str | None:
    """Normalize a raw CT/OSINT hostname and return it only if strictly under root_domain."""
    candidate = raw.strip().lower().rstrip(".")
    while candidate.startswith("*."):
        candidate = candidate[2:]

    if not candidate or candidate == root_domain:
        return None
    if not candidate.endswith(f".{root_domain}"):
        return None
    if "*" in candidate or not _HOSTNAME_RE.match(candidate):
        return None
    return candidate


async def _fetch_from_crtsh(
    domain: str,
    warnings: list[str],
) -> list[str] | None:
    """Query crt.sh JSON API with one retry on 502/503/504 or timeout."""
    params = {"q": f"%.{domain}", "output": "json"}
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

    for attempt in range(2):
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
                response = await client.get(CRT_SH_URL, params=params, headers=headers)

            if response.status_code == 200:
                payload = response.json()
                if not isinstance(payload, list):
                    warnings.append("crt.sh returned unexpected non-list JSON; trying fallback.")
                    return None
                discovered: set[str] = set()
                for entry in payload:
                    if not isinstance(entry, dict):
                        continue
                    for field in ("name_value", "common_name"):
                        raw_val = entry.get(field)
                        if not isinstance(raw_val, str):
                            continue
                        for line in raw_val.splitlines():
                            cleaned = _clean_candidate_hostname(line, domain)
                            if cleaned:
                                discovered.add(cleaned)
                return sorted(discovered)

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt == 0:
                await asyncio.sleep(1.0)
                continue

            warnings.append(
                f"crt.sh returned HTTP {response.status_code}; falling back to HackerTarget."
            )
            return None

        except httpx.TimeoutException:
            if attempt == 0:
                await asyncio.sleep(1.0)
                continue
            warnings.append("crt.sh timed out after retry; falling back to HackerTarget.")
            return None
        except (httpx.HTTPError, ValueError) as exc:
            warnings.append(f"crt.sh request failed ({exc}); falling back to HackerTarget.")
            return None

    return None


async def _fetch_from_hackertarget(
    domain: str,
    warnings: list[str],
) -> list[str] | None:
    """Query HackerTarget hostsearch as a passive fallback source."""
    headers = {"User-Agent": USER_AGENT}
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=6.0) as client:
            response = await client.get(
                HACKERTARGET_URL,
                params={"q": domain},
                headers=headers,
            )

        if response.status_code != 200:
            warnings.append(f"HackerTarget fallback returned HTTP {response.status_code}.")
            return None

        discovered: set[str] = set()
        for raw_line in response.text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            lowered = line.lower()
            if "api count exceeded" in lowered or lowered.startswith("error"):
                warnings.append(f"HackerTarget fallback reported: {line}")
                continue
            if "," not in line:
                continue
            host_part = line.split(",", 1)[0]
            cleaned = _clean_candidate_hostname(host_part, domain)
            if cleaned:
                discovered.add(cleaned)

        return sorted(discovered)
    except httpx.HTTPError as exc:
        warnings.append(f"HackerTarget fallback failed: {exc}")
        return None


async def _resolve_host_ips(
    resolver: dns.asyncresolver.Resolver,
    hostname: str,
    warnings: list[str],
) -> tuple[list[str], list[str], list[str]]:
    """Resolve A and AAAA records for a hostname and filter through is_ip_public."""
    a_ips: list[str] = []
    aaaa_ips: list[str] = []

    for rdtype, bucket in (("A", a_ips), ("AAAA", aaaa_ips)):
        try:
            answer = await resolver.resolve(hostname, rdtype)
            for rdata in answer:
                ip = str(getattr(rdata, "address", rdata)).strip()
                if is_ip_public(ip):
                    if ip not in bucket:
                        bucket.append(ip)
                elif ip:
                    warnings.append(
                        f"Dropped non-public {rdtype} IP {ip!r} for subdomain {hostname}."
                    )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            pass
        except dns.exception.DNSException:
            pass

    combined: list[str] = []
    for ip in (*a_ips, *aaaa_ips):
        if ip not in combined:
            combined.append(ip)
    return a_ips, aaaa_ips, combined


async def _detect_wildcard(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    warnings: list[str],
) -> tuple[bool, list[str]]:
    """Probe a canary nonexistent subdomain to detect wildcard DNS catch-alls."""
    canary = f"{WILDCARD_CANARY_LABEL}.{domain}"
    _, _, wildcard_ips = await _resolve_host_ips(resolver, canary, warnings)
    if wildcard_ips:
        warnings.append(
            f"Wildcard DNS detected on *.{domain} resolving to {', '.join(wildcard_ips)}."
        )
        return True, wildcard_ips
    return False, []


async def _resolve_subdomain_entry(
    semaphore: asyncio.Semaphore,
    resolver: dns.asyncresolver.Resolver,
    hostname: str,
    source: Literal["crt.sh", "hackertarget"],
    wildcard_ip_set: set[str],
    warnings: list[str],
) -> SubdomainEntry:
    """Resolve CNAME, A, and AAAA for one subdomain under concurrency limits."""
    async with semaphore:
        cnames: list[str] = []
        try:
            cname_answer = await resolver.resolve(hostname, "CNAME")
            for rdata in cname_answer:
                target = str(getattr(rdata, "target", rdata)).strip().rstrip(".").lower()
                if target and target not in cnames:
                    cnames.append(target)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            pass
        except dns.exception.DNSException:
            pass

        a_ips, aaaa_ips, public_ips = await _resolve_host_ips(resolver, hostname, warnings)

    matches_wildcard = bool(
        wildcard_ip_set
        and public_ips
        and set(public_ips).issubset(wildcard_ip_set)
        and not cnames
    )
    is_live = bool((public_ips or cnames) and not matches_wildcard)

    return SubdomainEntry(
        hostname=hostname,
        source=source,
        cnames=cnames,
        a_records=a_ips,
        aaaa_records=aaaa_ips,
        public_ips=public_ips,
        is_live=is_live,
        matches_wildcard=matches_wildcard,
    )


async def collect_subdomains(
    domain: str,
    max_resolve: int = 40,
) -> SubdomainResult:
    """Passively enumerate subdomains via crt.sh/HackerTarget and verify live DNS."""
    normalized = normalize_and_validate_domain(domain)
    warnings: list[str] = []

    source: Literal["crt.sh", "hackertarget", "unavailable"] = "crt.sh"
    discovered = await _fetch_from_crtsh(normalized, warnings)

    if discovered is None:
        ht_results = await _fetch_from_hackertarget(normalized, warnings)
        if ht_results is not None:
            source = "hackertarget"
            discovered = ht_results
        else:
            source = "unavailable"
            discovered = []

    total_discovered = len(discovered)
    if max_resolve < 0:
        max_resolve = 0
    candidates = discovered[:max_resolve]
    resolved_checked = len(candidates)

    if total_discovered > max_resolve:
        warnings.append(
            f"Discovered {total_discovered} unique subdomains; capped live DNS resolution to {max_resolve}."
        )

    resolver = _build_resolver()
    wildcard_detected, wildcard_ips = await _detect_wildcard(resolver, normalized, warnings)
    wildcard_ip_set = set(wildcard_ips)

    entries: list[SubdomainEntry] = []
    if candidates and source != "unavailable":
        semaphore = asyncio.Semaphore(10)
        entry_source: Literal["crt.sh", "hackertarget"] = (
            "hackertarget" if source == "hackertarget" else "crt.sh"
        )
        entries = list(
            await asyncio.gather(
                *[
                    _resolve_subdomain_entry(
                        semaphore,
                        resolver,
                        host,
                        entry_source,
                        wildcard_ip_set,
                        warnings,
                    )
                    for host in candidates
                ]
            )
        )

    return SubdomainResult(
        domain=normalized,
        source=source,
        total_discovered=total_discovered,
        resolved_checked=resolved_checked,
        wildcard_detected=wildcard_detected,
        wildcard_ips=wildcard_ips,
        subdomains=entries,
        warnings=warnings,
    )
