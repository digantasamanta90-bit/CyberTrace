"""Offline unit tests for graph builder, exposure risk scorer, and FastAPI endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import pytest

from app.collectors import (
    dns_collector,
    ip_asn_collector,
    rdap_collector,
    subdomain_collector,
    tech_collector,
    tls_collector,
)
from app.collectors.models import (
    DeepReconBundle,
    DNSResult,
    IPASNInfo,
    RDAPResult,
    SubdomainEntry,
    SubdomainResult,
    TechFingerprintResult,
    TechMatch,
    TLSResult,
)
from app.engine.graph_builder import build_graph
from app.engine.risk_scorer import score_exposure
from app.main import app
from app.schemas import ScanResult, ScanSummary
from app.security import SSRFBlockedError


def _make_clean_bundle(domain: str = "example.org") -> DeepReconBundle:
    """Build a baseline clean DeepReconBundle that triggers zero risk findings."""
    now = datetime.now(timezone.utc)
    shared_fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    valid_tls = TLSResult(
        hostname=domain,
        resolved_ip="104.21.44.12",
        available=True,
        is_trusted=True,
        subject_cn=domain,
        issuer_cn="DigiCert TLS CA",
        issuer_org="DigiCert Inc",
        serial_number="1234abcd",
        sha256_fingerprint=shared_fp,
        valid_from=now - timedelta(days=30),
        valid_to=now + timedelta(days=90),
        days_until_expiry=90,
        is_expired=False,
        is_self_signed=False,
        protocol_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        san_domains=[domain, f"*.{domain}"],
    )
    clean_tech = TechFingerprintResult(
        hostname=domain,
        available=True,
        final_url=f"https://{domain}/",
        http_status=200,
        page_title="Clean Org",
        technologies=[
            TechMatch(
                name="Cloudflare",
                category="CDN / WAF",
                confidence="high",
                evidence="header:cf-ray",
            )
        ],
        server_header="cloudflare",
        x_powered_by=None,
        security_headers={
            "strict-transport-security": True,
            "content-security-policy": True,
            "x-frame-options": True,
            "x-content-type-options": True,
            "referrer-policy": True,
            "permissions-policy": True,
        },
    )

    return DeepReconBundle(
        domain=domain,
        collected_at=now,
        elapsed_ms=250,
        dns=DNSResult(
            domain=domain,
            a_records=["104.21.44.12"],
            public_ips=["104.21.44.12"],
            mx_records=["10 mail.example.org"],
            txt_records=["v=spf1 -all"],
            ns_records=["ns1.cloudflare.com"],
            dmarc_records=["v=DMARC1; p=reject"],
            has_spf=True,
            has_dmarc=True,
        ),
        rdap=RDAPResult(
            domain=domain,
            source="rdap",
            registrar="Example Registrar Inc.",
            created_date="2020-01-01T00:00:00Z",
            expires_date="2030-01-01T00:00:00Z",
            nameservers=["ns1.cloudflare.com"],
            status=["clientTransferProhibited"],
            dnssec=True,
        ),
        subdomains=SubdomainResult(
            domain=domain,
            source="crt.sh",
            total_discovered=2,
            resolved_checked=2,
            subdomains=[
                SubdomainEntry(
                    hostname=f"www.{domain}",
                    a_records=["104.21.44.12"],
                    public_ips=["104.21.44.12"],
                    is_live=True,
                ),
                SubdomainEntry(
                    hostname=f"api.{domain}",
                    a_records=["104.21.44.12"],
                    public_ips=["104.21.44.12"],
                    is_live=True,
                ),
            ],
        ),
        ip_asn={
            "104.21.44.12": IPASNInfo(
                ip="104.21.44.12",
                version=4,
                asn="AS13335",
                org="Cloudflare, Inc.",
                bgp_prefix="104.21.0.0/16",
                country="US",
                registry="arin",
                source="team_cymru",
                is_cdn=True,
            )
        },
        tls={
            domain: valid_tls,
            f"www.{domain}": valid_tls.model_copy(update={"hostname": f"www.{domain}"}),
            f"api.{domain}": valid_tls.model_copy(update={"hostname": f"api.{domain}"}),
        },
        tech={
            domain: clean_tech,
            f"www.{domain}": clean_tech.model_copy(update={"hostname": f"www.{domain}"}),
        },
    )


# ---------------------------------------------------------------------------
# Graph Builder Tests
# ---------------------------------------------------------------------------


def test_build_graph_deduplicates_shared_infra_and_cert_nodes() -> None:
    """Shared IPs, ASNs, and wildcard TLS certs merge into single graph nodes."""
    bundle = _make_clean_bundle("example.org")
    bundle.subdomains.subdomains.append(
        SubdomainEntry(
            hostname="portal.example.org",
            cnames=["www.example.org"],
            a_records=["104.21.44.12"],
            public_ips=["104.21.44.12"],
            is_live=True,
        )
    )

    nodes, edges = build_graph(bundle)

    node_ids = [n.id for n in nodes]
    assert len(node_ids) == len(set(node_ids)), "Node IDs must be unique."
    node_map = {n.id: n for n in nodes}

    # Shared IP, ASN, and wildcard cert appear exactly once
    assert [n.id for n in nodes if n.type == "ip"] == ["ip:104.21.44.12"]
    assert [n.id for n in nodes if n.type == "hosting"] == ["asn:AS13335"]
    assert len([n for n in nodes if n.type == "ssl_cert"]) == 1
    assert "registrar:example-registrar-inc" in node_map

    # Internal CNAME_TO edge created for portal -> www
    assert any(
        e.source == "subdomain:portal.example.org"
        and e.target == "subdomain:www.example.org"
        and e.relation == "CNAME_TO"
        for e in edges
    )

    # Zero orphan edges & no duplicate (source, target, relation) edges
    edge_keys = [(e.source, e.target, e.relation) for e in edges]
    assert len(edge_keys) == len(set(edge_keys))
    for edge in edges:
        assert edge.source in node_map
        assert edge.target in node_map

    # Validate full ScanResult contract
    result = ScanResult(
        scan_id="ct_test_01",
        target_domain="example.org",
        scanned_at=datetime.now(timezone.utc),
        mode="live",
        summary=ScanSummary(
            total_nodes=len(nodes),
            total_edges=len(edges),
            subdomains_found=3,
            unique_ips=1,
            unique_asns=1,
            technologies_detected=1,
            exposure_score=0,
            risk_level="Low",
        ),
        nodes=nodes,
        edges=edges,
        findings=[],
    )
    assert result.summary.total_nodes == len(nodes)


# ---------------------------------------------------------------------------
# Risk Scorer Tests (All 7 Rules + Clean + Worst-Case Cap)
# ---------------------------------------------------------------------------


def test_clean_bundle_scores_zero_low_risk() -> None:
    """A hardened domain bundle yields 0 score and Low risk."""
    bundle = _make_clean_bundle()
    nodes, _ = build_graph(bundle)
    findings, score, risk_level = score_exposure(bundle, nodes)

    assert findings == []
    assert score == 0
    assert risk_level == "Low"


def test_rule_dangling_cname_risk() -> None:
    bundle = _make_clean_bundle()
    bundle.subdomains.subdomains.append(
        SubdomainEntry(
            hostname="old.example.org",
            cnames=["dead-app.herokuapp.com"],
            public_ips=[],
            is_live=True,
        )
    )
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "DANGLING_CNAME_RISK"
    assert findings[0].severity == "critical"
    assert findings[0].points == 25
    assert findings[0].node_id == "subdomain:old.example.org"
    assert score == 25


def test_rule_exposed_sensitive_subdomain() -> None:
    bundle = _make_clean_bundle()
    bundle.subdomains.subdomains.extend(
        [
            SubdomainEntry(
                hostname="staging.example.org",
                a_records=["104.21.44.12"],
                public_ips=["104.21.44.12"],
                is_live=True,
            ),
            SubdomainEntry(
                hostname="admin.example.org",
                a_records=["104.21.44.12"],
                public_ips=["104.21.44.12"],
                is_live=True,
            ),
        ]
    )
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert [f.rule_id for f in findings] == [
        "EXPOSED_SENSITIVE_SUBDOMAIN",
        "EXPOSED_SENSITIVE_SUBDOMAIN",
    ]
    assert [f.points for f in findings] == [15, 5]
    assert score == 20


def test_rule_cert_expired_or_invalid() -> None:
    bundle = _make_clean_bundle()
    bundle.tls["example.org"] = bundle.tls["example.org"].model_copy(
        update={"is_expired": True, "is_trusted": False, "days_until_expiry": -5}
    )
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "CERT_EXPIRED_OR_INVALID"
    assert findings[0].points == 15
    assert findings[0].node_id.startswith("cert:")
    assert score == 15


def test_rule_origin_ip_exposed() -> None:
    bundle = _make_clean_bundle()
    bundle.subdomains.subdomains.append(
        SubdomainEntry(
            hostname="direct.example.org",
            a_records=["203.0.113.10"],
            public_ips=["203.0.113.10"],
            is_live=True,
        )
    )
    bundle.ip_asn["203.0.113.10"] = IPASNInfo(
        ip="203.0.113.10",
        version=4,
        asn="AS16509",
        org="Amazon EC2",
        country="US",
        source="team_cymru",
        is_cdn=False,
    )
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "ORIGIN_IP_EXPOSED"
    assert findings[0].points == 15
    assert findings[0].node_id == "ip:203.0.113.10"
    assert score == 15


def test_rule_missing_email_security() -> None:
    bundle = _make_clean_bundle()
    bundle.dns.has_spf = False
    bundle.dns.has_dmarc = False
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "MISSING_EMAIL_SECURITY"
    assert findings[0].points == 10
    assert findings[0].node_id == "domain:example.org"
    assert score == 10


def test_rule_server_version_disclosure() -> None:
    bundle = _make_clean_bundle()
    bundle.tech["example.org"].server_header = "nginx/1.18.0"
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "SERVER_VERSION_DISCLOSURE"
    assert findings[0].points == 10
    assert findings[0].node_id == "domain:example.org"
    assert score == 10


def test_rule_missing_security_headers() -> None:
    bundle = _make_clean_bundle()
    bundle.tech["example.org"].security_headers["strict-transport-security"] = False
    bundle.tech["example.org"].security_headers["content-security-policy"] = False
    nodes, _ = build_graph(bundle)
    findings, score, _ = score_exposure(bundle, nodes)

    assert len(findings) == 1
    assert findings[0].rule_id == "MISSING_SECURITY_HEADERS"
    assert findings[0].points == 10
    assert findings[0].node_id == "domain:example.org"
    assert score == 10


def test_worst_case_bundle_caps_at_100_and_escalates_node_risk() -> None:
    """When all 7 rules fire, total score caps at 100 (High) and node risks escalate."""
    bundle = _make_clean_bundle()
    bundle.dns.has_spf = False
    bundle.dns.has_dmarc = False

    bundle.tech["example.org"].server_header = "nginx/1.18.0"
    bundle.tech["example.org"].security_headers["strict-transport-security"] = False
    bundle.tech["example.org"].security_headers["content-security-policy"] = False

    bundle.tls["example.org"] = bundle.tls["example.org"].model_copy(
        update={"is_expired": True, "is_trusted": False}
    )
    bundle.tls["direct.example.org"] = bundle.tls["example.org"].model_copy(
        update={
            "hostname": "direct.example.org",
            "sha256_fingerprint": "f" * 64,
            "is_self_signed": True,
        }
    )

    bundle.subdomains.subdomains.extend(
        [
            SubdomainEntry(
                hostname="staging.example.org",
                cnames=["abandoned.github.io"],
                public_ips=[],
                is_live=True,
            ),
            SubdomainEntry(
                hostname="jenkins.example.org",
                a_records=["203.0.113.10"],
                public_ips=["203.0.113.10"],
                is_live=True,
            ),
            SubdomainEntry(
                hostname="admin.example.org",
                a_records=["203.0.113.10"],
                public_ips=["203.0.113.10"],
                is_live=True,
            ),
            SubdomainEntry(
                hostname="direct.example.org",
                a_records=["203.0.113.10"],
                public_ips=["203.0.113.10"],
                is_live=True,
            ),
        ]
    )
    bundle.ip_asn["203.0.113.10"] = IPASNInfo(
        ip="203.0.113.10",
        version=4,
        asn="AS16509",
        org="Amazon EC2",
        source="team_cymru",
        is_cdn=False,
    )

    nodes, _ = build_graph(bundle)
    findings, score, risk_level = score_exposure(bundle, nodes)
    node_map = {n.id: n for n in nodes}

    assert score == 100
    assert risk_level == "High"
    assert len({f.rule_id for f in findings}) == 7
    assert node_map["subdomain:staging.example.org"].risk == "critical"
    assert "DANGLING_CNAME_RISK" in node_map["subdomain:staging.example.org"].metadata["flags"]
    assert node_map["domain:example.org"].risk == "medium"


# ---------------------------------------------------------------------------
# FastAPI Internal Endpoints Tests
# ---------------------------------------------------------------------------


def _mock_all_collectors(monkeypatch: pytest.MonkeyPatch, bundle: DeepReconBundle) -> None:
    """Patch all 6 collectors to return data from a synthetic bundle."""

    async def _dns(_domain: str) -> DNSResult:
        return bundle.dns

    async def _rdap(_domain: str) -> RDAPResult:
        return bundle.rdap

    async def _sub(_domain: str, max_resolve: int = 40) -> SubdomainResult:
        return bundle.subdomains

    async def _ip_asn(_ips: list[str]):
        return bundle.ip_asn, []

    async def _tls(host: str, resolved_ip=None):
        return bundle.tls.get(host, TLSResult(hostname=host, available=False))

    async def _tech(host: str, resolved_ip=None):
        return bundle.tech.get(host, TechFingerprintResult(hostname=host, available=False))

    monkeypatch.setattr(dns_collector, "collect_dns", _dns)
    monkeypatch.setattr(rdap_collector, "collect_rdap", _rdap)
    monkeypatch.setattr(subdomain_collector, "collect_subdomains", _sub)
    monkeypatch.setattr(ip_asn_collector, "collect_ip_asn", _ip_asn)
    monkeypatch.setattr(tls_collector, "collect_tls", _tls)
    monkeypatch.setattr(tech_collector, "collect_tech", _tech)


def test_internal_recon_endpoint_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /internal/recon validates input and returns a full ScanResult."""
    bundle = _make_clean_bundle("example.com")
    _mock_all_collectors(monkeypatch, bundle)

    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "recon-python"}

    ok_resp = client.post(
        "/internal/recon",
        json={"domain": "HTTPS://Example.COM/path", "authorized": True},
    )
    assert ok_resp.status_code == 200
    validated = ScanResult.model_validate(ok_resp.json())
    assert validated.target_domain == "example.com"
    assert validated.mode == "live"

    bad_auth = client.post(
        "/internal/recon",
        json={"domain": "example.com", "authorized": False},
    )
    assert bad_auth.status_code == 422

    bad_ip = client.post(
        "/internal/recon",
        json={"domain": "127.0.0.1", "authorized": True},
    )
    assert bad_ip.status_code == 422

    async def _raise_ssrf(_domain: str):
        raise SSRFBlockedError("Blocked private target")

    monkeypatch.setattr(dns_collector, "collect_dns", _raise_ssrf)
    ssrf_resp = client.post(
        "/internal/recon",
        json={"domain": "example.com", "authorized": True},
    )
    assert ssrf_resp.status_code == 400


def test_internal_recon_stream_emits_ndjson_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /internal/recon/stream emits NDJSON stage events ending in complete."""
    bundle = _make_clean_bundle("example.com")
    _mock_all_collectors(monkeypatch, bundle)

    client = TestClient(app)
    resp = client.post(
        "/internal/recon/stream",
        json={"domain": "example.com", "authorized": True},
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-ndjson")

    lines = [line for line in resp.text.splitlines() if line.strip()]
    events = [json.loads(line) for line in lines]

    assert [e["event"] for e in events] == [
        "progress",
        "stage_complete",
        "stage_complete",
        "complete",
    ]
    assert events[1]["stage"] == "root_discovery"
    assert events[2]["stage"] == "infrastructure"
    assert events[3]["percent"] == 100
    validated = ScanResult.model_validate(events[3]["result"])
    assert validated.target_domain == "example.com"
