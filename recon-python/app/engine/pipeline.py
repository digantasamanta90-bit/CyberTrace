"""End-to-end scan pipeline, NDJSON streaming generator, and CLI entry point."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timezone
import sys
import time
from typing import Any
import uuid

from app.collectors import (
    dns_collector,
    ip_asn_collector,
    rdap_collector,
    subdomain_collector,
    tech_collector,
    tls_collector,
)
from app.collectors.models import DeepReconBundle, TechFingerprintResult, TLSResult
from app.engine.graph_builder import build_graph
from app.engine.risk_scorer import score_exposure
from app.schemas import ScanResult, ScanSummary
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
                return await tls_collector.collect_tls(hostname, resolved_ip=resolved_ip)
            except SSRFBlockedError as exc:
                return TLSResult(hostname=hostname, available=False, warnings=[str(exc)])

        async def _safe_tech() -> TechFingerprintResult:
            try:
                return await tech_collector.collect_tech(hostname, resolved_ip=resolved_ip)
            except SSRFBlockedError as exc:
                return TechFingerprintResult(
                    hostname=hostname,
                    available=False,
                    warnings=[str(exc)],
                )

        tls_res, tech_res = await asyncio.gather(_safe_tls(), _safe_tech())
        return hostname, tls_res, tech_res


def _generate_scan_id(now: datetime) -> str:
    """Create a deterministic-prefix scan identifier."""
    return f"ct_{now.strftime('%Y%m%d')}_{uuid.uuid4().hex[:6]}"


async def stream_scan_events(
    domain: str,
    max_subdomains: int = 40,
    max_secondary_hosts: int = 5,
) -> AsyncGenerator[dict[str, Any], None]:
    """Execute the 3-wave OSINT pipeline and yield structured progress/result events."""
    try:
        normalized = normalize_and_validate_domain(domain)
        started = time.perf_counter()

        yield {
            "event": "progress",
            "stage": "root_discovery",
            "percent": 10,
            "message": "Collecting DNS, RDAP, and passive subdomains...",
        }

        # Wave 1
        dns_result, rdap_result, sub_result = await asyncio.gather(
            dns_collector.collect_dns(normalized),
            rdap_collector.collect_rdap(normalized),
            subdomain_collector.collect_subdomains(normalized, max_resolve=max_subdomains),
        )

        live_sub_count = sum(1 for entry in sub_result.subdomains if entry.is_live)
        yield {
            "event": "stage_complete",
            "stage": "root_discovery",
            "percent": 40,
            "stats": {
                "a_records": len(dns_result.a_records),
                "aaaa_records": len(dns_result.aaaa_records),
                "subdomains_discovered": sub_result.total_discovered,
                "live_subdomains": live_sub_count,
            },
        }

        # Wave 2
        all_ips: list[str] = list(dns_result.public_ips)
        for entry in sub_result.subdomains:
            for ip in entry.public_ips:
                if ip not in all_ips:
                    all_ips.append(ip)

        ip_asn_map, ip_asn_warnings = await ip_asn_collector.collect_ip_asn(all_ips)
        unique_asns = {info.asn for info in ip_asn_map.values() if info.asn}

        yield {
            "event": "stage_complete",
            "stage": "infrastructure",
            "percent": 70,
            "stats": {
                "unique_ips": len(ip_asn_map),
                "unique_asns": len(unique_asns),
            },
        }

        # Wave 3
        targets: list[tuple[str, str | None]] = [
            (normalized, dns_result.public_ips[0] if dns_result.public_ips else None)
        ]
        live_subdomains = [entry for entry in sub_result.subdomains if entry.is_live]
        for entry in live_subdomains[: max(0, max_secondary_hosts)]:
            targets.append(
                (entry.hostname, entry.public_ips[0] if entry.public_ips else None)
            )

        semaphore = asyncio.Semaphore(5)
        wave3_results = await asyncio.gather(
            *[_inspect_host_wave3(semaphore, host, ip) for host, ip in targets]
        )

        tls_map: dict[str, TLSResult] = {}
        tech_map: dict[str, TechFingerprintResult] = {}
        for host, tls_res, tech_res in wave3_results:
            tls_map[host] = tls_res
            tech_map[host] = tech_res

        now = datetime.now(timezone.utc)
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

        bundle = DeepReconBundle(
            domain=normalized,
            collected_at=now,
            elapsed_ms=elapsed_ms,
            dns=dns_result,
            rdap=rdap_result,
            subdomains=sub_result,
            ip_asn=ip_asn_map,
            tls=tls_map,
            tech=tech_map,
            warnings=combined_warnings,
        )

        nodes, edges = build_graph(bundle)
        findings, exposure_score, risk_level = score_exposure(bundle, nodes)

        summary = ScanSummary(
            total_nodes=len(nodes),
            total_edges=len(edges),
            subdomains_found=sum(1 for n in nodes if n.type == "subdomain"),
            unique_ips=sum(1 for n in nodes if n.type == "ip"),
            unique_asns=sum(1 for n in nodes if n.type == "hosting"),
            technologies_detected=sum(1 for n in nodes if n.type == "technology"),
            exposure_score=exposure_score,
            risk_level=risk_level,
        )

        scan_result = ScanResult(
            scan_id=_generate_scan_id(now),
            target_domain=normalized,
            scanned_at=now,
            mode="live",
            summary=summary,
            warnings=combined_warnings,
            nodes=nodes,
            edges=edges,
            findings=findings,
        )

        yield {
            "event": "complete",
            "stage": "done",
            "percent": 100,
            "result": scan_result.model_dump(mode="json"),
        }

    except (ValueError, SSRFBlockedError) as exc:
        yield {
            "event": "error",
            "error_type": type(exc).__name__,
            "message": str(exc),
        }
    except Exception as exc:
        yield {
            "event": "error",
            "error_type": type(exc).__name__,
            "message": f"Recon pipeline error: {exc}",
        }


async def execute_scan(
    domain: str,
    max_subdomains: int = 40,
    max_secondary_hosts: int = 5,
) -> ScanResult:
    """Execute the full scan pipeline and return a validated ScanResult."""
    final_result: ScanResult | None = None

    async for event in stream_scan_events(
        domain,
        max_subdomains=max_subdomains,
        max_secondary_hosts=max_secondary_hosts,
    ):
        if event.get("event") == "error":
            message = str(event.get("message", "Unknown scan error"))
            if event.get("error_type") == "SSRFBlockedError":
                raise SSRFBlockedError(message)
            raise ValueError(message)
        if event.get("event") == "complete":
            final_result = ScanResult.model_validate(event["result"])

    if final_result is None:
        raise RuntimeError("Scan pipeline completed without emitting a result.")
    return final_result


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: python -m app.engine.pipeline <domain>."""
    parser = argparse.ArgumentParser(
        description="Run the full CyberTrace scan, graph builder, and risk scorer."
    )
    parser.add_argument("domain", help="Authorized public FQDN (e.g. example.com)")
    parser.add_argument("--max-subdomains", type=int, default=40)
    parser.add_argument("--max-secondary-hosts", type=int, default=5)
    args = parser.parse_args(argv)

    try:
        result = asyncio.run(
            execute_scan(
                args.domain,
                max_subdomains=args.max_subdomains,
                max_secondary_hosts=args.max_secondary_hosts,
            )
        )
    except (ValueError, SSRFBlockedError) as exc:
        print(f"Scan error: {exc}", file=sys.stderr)
        return 2

    print("ScanSummary:", result.summary.model_dump_json(indent=2))
    print(f"\nFindings ({len(result.findings)}):")
    for f in result.findings:
        print(f"  - [{f.severity.upper()}] {f.rule_id} (+{f.points} pts) -> {f.node_id}: {f.title}")
    print("\nValidated ScanResult JSON:")
    print(result.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
