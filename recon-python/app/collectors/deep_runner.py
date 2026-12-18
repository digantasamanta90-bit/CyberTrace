"""Concurrent 3-wave full recon runner and CLI entry point."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import sys
import time

from app.collectors.dns_collector import collect_dns
from app.collectors.ip_asn_collector import collect_ip_asn
from app.collectors.models import (
    DeepReconBundle,
    TechFingerprintResult,
    TLSResult,
)
from app.collectors.rdap_collector import collect_rdap
from app.collectors.subdomain_collector import collect_subdomains
from app.collectors.tech_collector import collect_tech
from app.collectors.tls_collector import collect_tls
from app.security import SSRFBlockedError, normalize_and_validate_domain


async def _inspect_host_wave3(
    semaphore: asyncio.Semaphore,
    hostname: str,
    resolved_ip: str | None,
) -> tuple[str, TLSResult, TechFingerprintResult]:
    """Run TLS and HTTP tech inspection for a single host under concurrency limits."""
    async with semaphore:
        async def _safe_tls() -> TLSResult:
            try:
                return await collect_tls(hostname, resolved_ip=resolved_ip)
            except SSRFBlockedError as exc:
                return TLSResult(hostname=hostname, available=False, warnings=[str(exc)])

        async def _safe_tech() -> TechFingerprintResult:
            try:
                return await collect_tech(hostname, resolved_ip=resolved_ip)
            except SSRFBlockedError as exc:
                return TechFingerprintResult(
                    hostname=hostname,
                    available=False,
                    warnings=[str(exc)],
                )

        tls_res, tech_res = await asyncio.gather(_safe_tls(), _safe_tech())
        return hostname, tls_res, tech_res


async def run_full_recon(
    domain: str,
    max_subdomains: int = 40,
    max_secondary_hosts: int = 5,
) -> DeepReconBundle:
    """Execute all 6 passive collectors across 3 concurrent waves."""
    normalized = normalize_and_validate_domain(domain)
    started = time.perf_counter()

    # Wave 1: Core DNS, RDAP/WHOIS, and passive subdomain discovery/resolution
    dns_result, rdap_result, sub_result = await asyncio.gather(
        collect_dns(normalized),
        collect_rdap(normalized),
        collect_subdomains(normalized, max_resolve=max_subdomains),
    )

    # Wave 2: Deduplicate all public IPs and enrich ASN/hosting/CDN attribution
    all_ips: list[str] = list(dns_result.public_ips)
    for entry in sub_result.subdomains:
        for ip in entry.public_ips:
            if ip not in all_ips:
                all_ips.append(ip)

    ip_asn_map, ip_asn_warnings = await collect_ip_asn(all_ips)

    # Wave 3: TLS + Tech fingerprinting on root domain + up to max_secondary_hosts live subdomains
    targets: list[tuple[str, str | None]] = [
        (normalized, dns_result.public_ips[0] if dns_result.public_ips else None)
    ]
    live_subdomains = [entry for entry in sub_result.subdomains if entry.is_live]
    for entry in live_subdomains[: max(0, max_secondary_hosts)]:
        targets.append((entry.hostname, entry.public_ips[0] if entry.public_ips else None))

    semaphore = asyncio.Semaphore(5)
    wave3_results = await asyncio.gather(
        *[_inspect_host_wave3(semaphore, host, ip) for host, ip in targets]
    )

    tls_map: dict[str, TLSResult] = {}
    tech_map: dict[str, TechFingerprintResult] = {}
    for host, tls_res, tech_res in wave3_results:
        tls_map[host] = tls_res
        tech_map[host] = tech_res

    elapsed_ms = int((time.perf_counter() - started) * 1000)

    combined_warnings: list[str] = []
    for warning in (
        *dns_result.warnings,
        *rdap_result.warnings,
        *sub_result.warnings,
        *ip_asn_warnings,
        *(w for res in tls_map.values() for w in res.warnings),
        *(w for res in tech_map.values() for w in res.warnings),
    ):
        if warning not in combined_warnings:
            combined_warnings.append(warning)

    return DeepReconBundle(
        domain=normalized,
        collected_at=datetime.now(timezone.utc),
        elapsed_ms=elapsed_ms,
        dns=dns_result,
        rdap=rdap_result,
        subdomains=sub_result,
        ip_asn=ip_asn_map,
        tls=tls_map,
        tech=tech_map,
        warnings=combined_warnings,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: python -m app.collectors.deep_runner <domain>."""
    parser = argparse.ArgumentParser(
        description="Run full 3-wave CyberTrace passive OSINT recon on a domain."
    )
    parser.add_argument("domain", help="Authorized public FQDN (e.g. example.com)")
    parser.add_argument("--max-subdomains", type=int, default=40)
    parser.add_argument("--max-secondary-hosts", type=int, default=5)
    args = parser.parse_args(argv)

    try:
        bundle = asyncio.run(
            run_full_recon(
                args.domain,
                max_subdomains=args.max_subdomains,
                max_secondary_hosts=args.max_secondary_hosts,
            )
        )
    except ValueError as exc:
        print(f"Input validation error: {exc}", file=sys.stderr)
        return 2

    unique_asns = {info.asn for info in bundle.ip_asn.values() if info.asn}
    detected_tech = {
        t.name for res in bundle.tech.values() for t in res.technologies
    }
    live_subs = sum(1 for s in bundle.subdomains.subdomains if s.is_live)

    print(
        f"Summary for {bundle.domain}: "
        f"subdomains_discovered={bundle.subdomains.total_discovered}, "
        f"live_subdomains={live_subs}, "
        f"unique_ips={len(bundle.ip_asn)}, "
        f"unique_asns={len(unique_asns)}, "
        f"technologies={len(detected_tech)}, "
        f"elapsed_ms={bundle.elapsed_ms}"
    )
    print(bundle.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
