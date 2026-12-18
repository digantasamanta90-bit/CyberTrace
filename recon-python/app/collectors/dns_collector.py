"""Async DNS intelligence collector using public resolvers."""

from __future__ import annotations

import asyncio
from typing import Iterable

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.collectors.models import DNSResult
from app.security import is_ip_public, normalize_and_validate_domain

PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
DNS_TIMEOUT_SECONDS = 3.0
DNS_LIFETIME_SECONDS = 4.0


def _build_resolver() -> dns.asyncresolver.Resolver:
    """Create a configured async resolver pinned to public nameservers."""
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_NAMESERVERS)
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_LIFETIME_SECONDS
    return resolver


def _extract_txt_value(rdata: object) -> str:
    """Decode TXT record chunks into a single string."""
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return "".join(
            chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else str(chunk)
            for chunk in strings
        )
    return str(rdata).strip('"')


def _format_rdata(rdtype: str, rdata: object) -> str:
    """Convert a dnspython rdata object into a clean string representation."""
    if rdtype in ("A", "AAAA"):
        return str(getattr(rdata, "address", rdata)).strip()
    if rdtype == "MX":
        pref = getattr(rdata, "preference", None)
        exch = getattr(rdata, "exchange", None)
        if pref is not None and exch is not None:
            exchange_str = str(exch).rstrip(".") or "."
            return f"{pref} {exchange_str}"
    if rdtype == "TXT":
        return _extract_txt_value(rdata)
    if rdtype in ("NS", "CNAME"):
        target = getattr(rdata, "target", rdata)
        return str(target).rstrip(".")
    if rdtype == "SOA":
        mname = getattr(rdata, "mname", None)
        rname = getattr(rdata, "rname", None)
        serial = getattr(rdata, "serial", None)
        if mname is not None and rname is not None and serial is not None:
            return f"{str(mname).rstrip('.')} {str(rname).rstrip('.')} {serial}"
    return str(rdata)


async def _query_record(
    resolver: dns.asyncresolver.Resolver,
    qname: str,
    rdtype: str,
    *,
    warn_on_nxdomain: bool = False,
) -> tuple[list[str], str | None]:
    """Query a single DNS record type and never raise on expected DNS failures."""
    try:
        answer = await resolver.resolve(qname, rdtype)
        records = [_format_rdata(rdtype, rdata) for rdata in answer]
        return records, None
    except dns.resolver.NoAnswer:
        return [], None
    except dns.resolver.NXDOMAIN:
        warning = f"DNS {rdtype} lookup for {qname} returned NXDOMAIN." if warn_on_nxdomain else None
        return [], warning
    except dns.exception.Timeout:
        return [], f"DNS {rdtype} lookup for {qname} timed out."
    except dns.resolver.NoNameservers:
        return [], f"DNS {rdtype} lookup for {qname} had no reachable nameservers."
    except dns.exception.DNSException as exc:
        return [], f"DNS {rdtype} lookup for {qname} failed: {exc}"


def _filter_public_ips(
    ips: Iterable[str],
    record_type: str,
    warnings: list[str],
) -> list[str]:
    """Filter resolved IP addresses to globally routable ones only."""
    safe: list[str] = []
    for ip in ips:
        if is_ip_public(ip):
            if ip not in safe:
                safe.append(ip)
        else:
            warnings.append(
                f"Skipped non-public {record_type} IP address {ip!r} per SSRF policy."
            )
    return safe


async def collect_dns(domain: str) -> DNSResult:
    """Concurrently collect public DNS records and email security flags for a domain."""
    normalized = normalize_and_validate_domain(domain)
    resolver = _build_resolver()

    record_types = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA")
    tasks = [
        _query_record(
            resolver,
            normalized,
            rdtype,
            warn_on_nxdomain=(rdtype == "A"),
        )
        for rdtype in record_types
    ]
    tasks.append(_query_record(resolver, f"_dmarc.{normalized}", "TXT"))

    results = await asyncio.gather(*tasks)

    warnings: list[str] = []
    parsed: dict[str, list[str]] = {}
    for idx, rdtype in enumerate(record_types):
        records, warning = results[idx]
        parsed[rdtype] = records
        if warning:
            warnings.append(warning)

    dmarc_records, dmarc_warning = results[-1]
    if dmarc_warning:
        warnings.append(dmarc_warning)

    public_a = _filter_public_ips(parsed["A"], "A", warnings)
    public_aaaa = _filter_public_ips(parsed["AAAA"], "AAAA", warnings)

    public_ips: list[str] = []
    for ip in (*public_a, *public_aaaa):
        if ip not in public_ips:
            public_ips.append(ip)

    txt_records = parsed["TXT"]
    has_spf = any(rec.strip().lower().startswith("v=spf1") for rec in txt_records)
    has_dmarc = any(rec.strip().lower().startswith("v=dmarc1") for rec in dmarc_records)

    return DNSResult(
        domain=normalized,
        a_records=public_a,
        aaaa_records=public_aaaa,
        public_ips=public_ips,
        mx_records=parsed["MX"],
        txt_records=txt_records,
        ns_records=parsed["NS"],
        cname_records=parsed["CNAME"],
        soa_records=parsed["SOA"],
        dmarc_records=dmarc_records,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        warnings=warnings,
    )
