"""Deterministic 7-rule Exposure Risk Scoring Engine."""

from __future__ import annotations

import re

from app.collectors.models import DeepReconBundle
from app.schemas import ExposureFinding, GraphNode, RiskLevel

CLOUD_CNAME_TARGETS = (
    "github.io",
    "herokuapp.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "netlify.app",
    "vercel.app",
    "onrender.com",
    "fly.dev",
    "fastly.net",
    "pantheonsite.io",
    "surge.sh",
)

SENSITIVE_KEYWORDS = frozenset(
    {
        "dev",
        "staging",
        "stage",
        "test",
        "qa",
        "uat",
        "admin",
        "jenkins",
        "vpn",
        "internal",
        "intranet",
        "db",
        "kibana",
        "grafana",
        "gitlab",
        "sandbox",
    }
)

_SENSITIVE_TOKEN_RE = re.compile(
    r"^(?:" + "|".join(sorted(SENSITIVE_KEYWORDS)) + r")\d*$"
)
_VERSION_RE = re.compile(r"/\d+(?:\.\d+)+")

RISK_ORDER: dict[RiskLevel, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _matches_cloud_cname(cname: str) -> bool:
    """Return True if cname points to a known cloud/PaaS host susceptible to takeover."""
    cleaned = cname.strip().rstrip(".").lower()
    return any(
        cleaned == target or cleaned.endswith(f".{target}")
        for target in CLOUD_CNAME_TARGETS
    )


def _find_sensitive_keyword(hostname: str, root_domain: str) -> str | None:
    """Check subdomain labels for sensitive environment or internal keywords."""
    suffix = f".{root_domain}"
    prefix = hostname[: -len(suffix)] if hostname.endswith(suffix) else hostname
    tokens = re.split(r"[._-]+", prefix.lower())
    for token in tokens:
        if token and _SENSITIVE_TOKEN_RE.match(token):
            return token
    return None


def _score_to_risk_level(score: int) -> str:
    """Map numeric 0-100 exposure score to human-readable risk tier."""
    if score >= 75:
        return "High"
    if score >= 50:
        return "Elevated"
    if score >= 20:
        return "Moderate"
    return "Low"


def score_exposure(
    bundle: DeepReconBundle,
    nodes: list[GraphNode],
) -> tuple[list[ExposureFinding], int, str]:
    """Evaluate 7 deterministic exposure rules, escalate node risks, and return score."""
    node_map: dict[str, GraphNode] = {node.id: node for node in nodes}
    findings: list[ExposureFinding] = []
    domain = bundle.domain
    domain_node_id = f"domain:{domain}"

    def _add_finding(
        *,
        rule_id: str,
        severity: RiskLevel,
        points: int,
        node_id: str,
        title: str,
        description: str,
        remediation: str,
    ) -> None:
        if node_id not in node_map:
            node_id = domain_node_id
        findings.append(
            ExposureFinding(
                id=f"f_{len(findings) + 1}",
                rule_id=rule_id,
                severity=severity,
                points=points,
                node_id=node_id,
                title=title,
                description=description,
                remediation=remediation,
            )
        )

    # Rule 1: DANGLING_CNAME_RISK (critical, +25 max)
    dangling_points = 0
    for entry in bundle.subdomains.subdomains:
        cloud_cnames = [c for c in entry.cnames if _matches_cloud_cname(c)]
        if not cloud_cnames:
            continue
        tech_res = bundle.tech.get(entry.hostname)
        returns_404 = tech_res is not None and tech_res.http_status == 404
        if not entry.public_ips or returns_404:
            pts = max(0, 25 - dangling_points)
            dangling_points += pts
            reason = (
                "returns HTTP 404 from provider"
                if returns_404
                else "does not resolve to any active public IP"
            )
            _add_finding(
                rule_id="DANGLING_CNAME_RISK",
                severity="critical",
                points=pts,
                node_id=f"subdomain:{entry.hostname}",
                title="Potential Dangling Cloud CNAME",
                description=(
                    f"Subdomain {entry.hostname} has CNAME {cloud_cnames[0]} "
                    f"which {reason}, creating a subdomain takeover vector."
                ),
                remediation=(
                    f"Remove the stale DNS CNAME record for {entry.hostname} or "
                    "reclaim the underlying cloud service resource immediately."
                ),
            )

    # Rule 2: EXPOSED_SENSITIVE_SUBDOMAIN (high, +15 first, +5 additional, max +25)
    sensitive_points = 0
    for entry in bundle.subdomains.subdomains:
        if not entry.is_live:
            continue
        matched_kw = _find_sensitive_keyword(entry.hostname, domain)
        if not matched_kw:
            continue
        if sensitive_points == 0:
            pts = 15
        else:
            pts = min(5, max(0, 25 - sensitive_points))
        sensitive_points += pts
        _add_finding(
            rule_id="EXPOSED_SENSITIVE_SUBDOMAIN",
            severity="high",
            points=pts,
            node_id=f"subdomain:{entry.hostname}",
            title="Exposed Non-Production or Internal Subdomain",
            description=(
                f"Live subdomain {entry.hostname} contains sensitive keyword "
                f"'{matched_kw}' and resolves on the public internet."
            ),
            remediation=(
                f"Restrict {entry.hostname} behind a VPN or zero-trust access proxy "
                "and remove internal environment names from public DNS/CT logs where possible."
            ),
        )

    # Rule 3: CERT_EXPIRED_OR_INVALID (high, +15 first, +5 additional, max +20)
    cert_points = 0
    flagged_cert_targets: set[str] = set()
    for host, tls_res in bundle.tls.items():
        if not tls_res.available:
            continue
        expiring_soon = (
            tls_res.days_until_expiry is not None and tls_res.days_until_expiry < 14
        )
        if not (
            tls_res.is_expired
            or tls_res.is_self_signed
            or not tls_res.is_trusted
            or expiring_soon
        ):
            continue

        cert_node_id = (
            f"cert:{tls_res.sha256_fingerprint[:16]}"
            if tls_res.sha256_fingerprint
            else (domain_node_id if host == domain else f"subdomain:{host}")
        )
        target_id = cert_node_id if cert_node_id in node_map else domain_node_id
        if target_id in flagged_cert_targets:
            continue
        flagged_cert_targets.add(target_id)

        pts = 15 if cert_points == 0 else min(5, max(0, 20 - cert_points))
        cert_points += pts

        issues: list[str] = []
        if tls_res.is_expired:
            issues.append("expired")
        if tls_res.is_self_signed:
            issues.append("self-signed")
        if not tls_res.is_trusted:
            issues.append("untrusted by default CA store")
        if expiring_soon and not tls_res.is_expired:
            issues.append(f"expires in {tls_res.days_until_expiry} days")

        _add_finding(
            rule_id="CERT_EXPIRED_OR_INVALID",
            severity="high",
            points=pts,
            node_id=target_id,
            title="Expired, Untrusted, or Expiring TLS Certificate",
            description=(
                f"TLS certificate on {host} ({tls_res.subject_cn or host}) is "
                f"{', '.join(issues)}."
            ),
            remediation=(
                "Renew and deploy a valid CA-trusted TLS certificate with automated "
                "ACME renewal enabled."
            ),
        )

    # Rule 4: ORIGIN_IP_EXPOSED (high, +15 max)
    root_ips_with_info = [
        bundle.ip_asn[ip] for ip in bundle.dns.public_ips if ip in bundle.ip_asn
    ]
    root_behind_cdn = bool(root_ips_with_info) and all(
        info.is_cdn for info in root_ips_with_info
    )
    if root_behind_cdn:
        exposed_pair: tuple[str, str] | None = None
        for entry in bundle.subdomains.subdomains:
            if not entry.is_live:
                continue
            for ip in entry.public_ips:
                info = bundle.ip_asn.get(ip)
                if info and info.source != "unavailable" and not info.is_cdn:
                    exposed_pair = (entry.hostname, ip)
                    break
            if exposed_pair is not None:
                break

        if exposed_pair is not None:
            sub_host, origin_ip = exposed_pair
            ip_node_id = f"ip:{origin_ip}"
            target_id = (
                ip_node_id if ip_node_id in node_map else f"subdomain:{sub_host}"
            )
            _add_finding(
                rule_id="ORIGIN_IP_EXPOSED",
                severity="high",
                points=15,
                node_id=target_id,
                title="Direct Origin IP Exposed Alongside CDN",
                description=(
                    f"Root domain {domain} sits behind a CDN, but live subdomain "
                    f"{sub_host} resolves directly to non-CDN IP {origin_ip}."
                ),
                remediation=(
                    f"Route {sub_host} through your CDN/WAF proxy and restrict origin "
                    f"firewall rules on {origin_ip} to accept traffic only from CDN ranges."
                ),
            )

    # Rule 5: MISSING_EMAIL_SECURITY (medium, +5 SPF, +5 DMARC, max +10)
    missing_email_controls: list[str] = []
    email_points = 0
    if not bundle.dns.has_spf:
        missing_email_controls.append("SPF (v=spf1)")
        email_points += 5
    if not bundle.dns.has_dmarc:
        missing_email_controls.append("DMARC (v=DMARC1 on _dmarc)")
        email_points += 5

    if email_points > 0:
        _add_finding(
            rule_id="MISSING_EMAIL_SECURITY",
            severity="medium",
            points=email_points,
            node_id=domain_node_id,
            title="Missing Email Anti-Spoofing DNS Records",
            description=(
                f"Domain {domain} is missing {' and '.join(missing_email_controls)} "
                "TXT records, weakening sender authentication."
            ),
            remediation=(
                f"Publish an explicit SPF TXT record on {domain} and a DMARC policy "
                f"TXT record at _dmarc.{domain} (starting with p=quarantine or p=reject)."
            ),
        )

    # Rule 6: SERVER_VERSION_DISCLOSURE (medium, +10 max)
    version_points = 0
    for host, tech_res in bundle.tech.items():
        if not tech_res.available:
            continue
        disclosed: list[str] = []
        if tech_res.server_header and _VERSION_RE.search(tech_res.server_header):
            disclosed.append(f"Server: {tech_res.server_header}")
        if tech_res.x_powered_by and _VERSION_RE.search(tech_res.x_powered_by):
            disclosed.append(f"X-Powered-By: {tech_res.x_powered_by}")
        if not disclosed:
            continue

        pts = max(0, 10 - version_points)
        version_points += pts
        host_node_id = domain_node_id if host == domain else f"subdomain:{host}"
        _add_finding(
            rule_id="SERVER_VERSION_DISCLOSURE",
            severity="medium",
            points=pts,
            node_id=host_node_id,
            title="Software Version Disclosed in HTTP Headers",
            description=(
                f"Host {host} exposes exact software version metadata via "
                f"{', '.join(disclosed)}."
            ),
            remediation=(
                "Configure the web server and application framework to suppress version "
                "tokens in Server and X-Powered-By response headers."
            ),
        )

    # Rule 7: MISSING_SECURITY_HEADERS (low, +5 HSTS, +5 CSP, max +10)
    root_tech = bundle.tech.get(domain)
    if root_tech is not None and root_tech.available:
        missing_headers: list[str] = []
        header_points = 0
        if not root_tech.security_headers.get("strict-transport-security", False):
            missing_headers.append("Strict-Transport-Security (HSTS)")
            header_points += 5
        if not root_tech.security_headers.get("content-security-policy", False):
            missing_headers.append("Content-Security-Policy (CSP)")
            header_points += 5

        if header_points > 0:
            _add_finding(
                rule_id="MISSING_SECURITY_HEADERS",
                severity="low",
                points=header_points,
                node_id=domain_node_id,
                title="Missing Browser Transport or XSS Security Headers",
                description=(
                    f"Root domain {domain} response omits "
                    f"{' and '.join(missing_headers)}."
                ),
                remediation=(
                    "Enable Strict-Transport-Security (max-age=31536000) and a "
                    "restrictive Content-Security-Policy header on HTTPS responses."
                ),
            )

    # Escalate node risk levels & annotate metadata["flags"]
    for finding in findings:
        target_node = node_map.get(finding.node_id)
        if target_node is None:
            continue
        if RISK_ORDER[finding.severity] > RISK_ORDER[target_node.risk]:
            target_node.risk = finding.severity
        flags = target_node.metadata.setdefault("flags", [])
        if isinstance(flags, list) and finding.rule_id not in flags:
            flags.append(finding.rule_id)

    exposure_score = min(100, sum(f.points for f in findings))
    risk_level = _score_to_risk_level(exposure_score)
    return findings, exposure_score, risk_level
