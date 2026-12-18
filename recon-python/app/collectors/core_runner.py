"""Concurrent runner and CLI entry point for core passive collectors."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import sys
import time

from app.collectors.dns_collector import collect_dns
from app.collectors.models import CoreReconBundle, DNSResult, TLSResult
from app.collectors.rdap_collector import collect_rdap
from app.collectors.tls_collector import collect_tls
from app.security import SSRFBlockedError, normalize_and_validate_domain


async def _collect_dns_then_tls(domain: str) -> tuple[DNSResult, TLSResult]:
    """Run DNS first, then pass the first validated public IP directly to TLS."""
    dns_result = await collect_dns(domain)
    first_public_ip = dns_result.public_ips[0] if dns_result.public_ips else None

    if first_public_ip is None:
        return dns_result, TLSResult(
            hostname=domain,
            available=False,
            warnings=["Skipped TLS inspection because no public IP resolved via DNS."],
        )

    try:
        tls_result = await collect_tls(domain, resolved_ip=first_public_ip)
    except SSRFBlockedError as exc:
        tls_result = TLSResult(
            hostname=domain,
            available=False,
            warnings=[str(exc)],
        )

    return dns_result, tls_result


async def run_core_recon(domain: str) -> CoreReconBundle:
    """Execute DNS, RDAP, and TLS collectors concurrently for a validated domain."""
    normalized = normalize_and_validate_domain(domain)
    started = time.perf_counter()

    (dns_result, tls_result), rdap_result = await asyncio.gather(
        _collect_dns_then_tls(normalized),
        collect_rdap(normalized),
    )

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    combined_warnings = [
        *dns_result.warnings,
        *rdap_result.warnings,
        *tls_result.warnings,
    ]

    return CoreReconBundle(
        domain=normalized,
        collected_at=datetime.now(timezone.utc),
        elapsed_ms=elapsed_ms,
        dns=dns_result,
        rdap=rdap_result,
        tls=tls_result,
        warnings=combined_warnings,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: python -m app.collectors.core_runner <domain>."""
    parser = argparse.ArgumentParser(
        description="Run CyberTrace core passive recon collectors (DNS, RDAP, TLS)."
    )
    parser.add_argument("domain", help="Authorized public FQDN to inspect (e.g. example.com)")
    args = parser.parse_args(argv)

    try:
        bundle = asyncio.run(run_core_recon(args.domain))
    except ValueError as exc:
        print(f"Input validation error: {exc}", file=sys.stderr)
        return 2

    print(bundle.model_dump_json(indent=2))
    print(f"\nCompleted core recon for {bundle.domain} in {bundle.elapsed_ms} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
