"""Graph normalizer converting DeepReconBundle into deduplicated nodes and edges."""

from __future__ import annotations

import re
from typing import Any

from app.collectors.models import DeepReconBundle, SubdomainEntry
from app.schemas import EdgeRelation, GraphEdge, GraphNode, NodeType, RiskLevel


def _slugify(value: str) -> str:
    """Create a deterministic lowercase identifier slug."""
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "unknown"


def _merge_metadata(existing: dict[str, Any], incoming: dict[str, Any]) -> None:
    """Merge incoming metadata into an existing node's metadata dict cleanly."""
    for key, val in incoming.items():
        if val is None:
            continue
        if key not in existing or existing[key] is None:
            existing[key] = val
        elif isinstance(existing[key], list) and isinstance(val, list):
            for item in val:
                if item not in existing[key]:
                    existing[key].append(item)


def _upsert_node(
    nodes_by_id: dict[str, GraphNode],
    *,
    node_id: str,
    node_type: NodeType,
    label: str,
    risk: RiskLevel = "info",
    metadata: dict[str, Any] | None = None,
) -> GraphNode:
    """Insert a new node or merge metadata into an existing node by ID."""
    payload = dict(metadata or {})
    if node_id in nodes_by_id:
        _merge_metadata(nodes_by_id[node_id].metadata, payload)
        return nodes_by_id[node_id]

    node = GraphNode(
        id=node_id,
        type=node_type,
        label=label,
        risk=risk,
        metadata=payload,
    )
    nodes_by_id[node_id] = node
    return node


def _add_edge(
    edges_by_key: dict[tuple[str, str, EdgeRelation], GraphEdge],
    *,
    source: str,
    target: str,
    relation: EdgeRelation,
) -> None:
    """Add a deduplicated directed edge with a deterministic edge ID."""
    key = (source, target, relation)
    if key in edges_by_key:
        return
    edge_id = f"e_{len(edges_by_key) + 1}"
    edges_by_key[key] = GraphEdge(
        id=edge_id,
        source=source,
        target=target,
        relation=relation,
    )


def _should_include_subdomain(entry: SubdomainEntry, bundle: DeepReconBundle) -> bool:
    """Keep live subdomains and subdomains with CNAMEs or collected tech/TLS data."""
    return bool(
        entry.is_live
        or entry.cnames
        or entry.hostname in bundle.tls
        or entry.hostname in bundle.tech
    )


def build_graph(bundle: DeepReconBundle) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Build normalized, deduplicated nodes and edges from a DeepReconBundle."""
    nodes_by_id: dict[str, GraphNode] = {}
    edges_by_key: dict[tuple[str, str, EdgeRelation], GraphEdge] = {}

    domain = bundle.domain
    domain_id = f"domain:{domain}"

    root_tech = bundle.tech.get(domain)
    domain_metadata: dict[str, Any] = {
        "a": list(bundle.dns.a_records),
        "aaaa": list(bundle.dns.aaaa_records),
        "mx": list(bundle.dns.mx_records),
        "txt": list(bundle.dns.txt_records),
        "ns": list(bundle.dns.ns_records),
        "soa": list(bundle.dns.soa_records),
        "has_spf": bundle.dns.has_spf,
        "has_dmarc": bundle.dns.has_dmarc,
        "created_date": bundle.rdap.created_date,
        "expires_date": bundle.rdap.expires_date,
        "dnssec": bundle.rdap.dnssec,
        "status": list(bundle.rdap.status),
        "registrar": bundle.rdap.registrar,
        "flags": [],
    }
    if root_tech and root_tech.available:
        domain_metadata.update(
            {
                "http_status": root_tech.http_status,
                "server_header": root_tech.server_header,
                "x_powered_by": root_tech.x_powered_by,
                "security_headers": dict(root_tech.security_headers),
            }
        )

    _upsert_node(
        nodes_by_id,
        node_id=domain_id,
        node_type="domain",
        label=domain,
        risk="low",
        metadata=domain_metadata,
    )

    # Registrar node
    if bundle.rdap.registrar:
        registrar_name = bundle.rdap.registrar
        registrar_id = f"registrar:{_slugify(registrar_name)}"
        _upsert_node(
            nodes_by_id,
            node_id=registrar_id,
            node_type="registrar",
            label=registrar_name,
            risk="info",
            metadata={"name": registrar_name, "source": bundle.rdap.source},
        )
        _add_edge(
            edges_by_key,
            source=domain_id,
            target=registrar_id,
            relation="REGISTERED_WITH",
        )

    # Subdomain nodes
    included_subdomains: list[SubdomainEntry] = []
    for entry in bundle.subdomains.subdomains:
        if not _should_include_subdomain(entry, bundle):
            continue
        included_subdomains.append(entry)
        sub_id = f"subdomain:{entry.hostname}"
        sub_tech = bundle.tech.get(entry.hostname)
        sub_meta: dict[str, Any] = {
            "source": entry.source,
            "cname": entry.cnames[0] if entry.cnames else None,
            "cnames": list(entry.cnames),
            "is_live": entry.is_live,
            "ips": list(entry.public_ips),
            "flags": [],
        }
        if sub_tech and sub_tech.available:
            sub_meta.update(
                {
                    "http_status": sub_tech.http_status,
                    "page_title": sub_tech.page_title,
                    "server_header": sub_tech.server_header,
                    "x_powered_by": sub_tech.x_powered_by,
                }
            )

        _upsert_node(
            nodes_by_id,
            node_id=sub_id,
            node_type="subdomain",
            label=entry.hostname,
            risk="info",
            metadata=sub_meta,
        )
        _add_edge(
            edges_by_key,
            source=domain_id,
            target=sub_id,
            relation="HAS_SUBDOMAIN",
        )

    # Internal CNAME_TO edges when target subdomain is also present in the graph
    for entry in included_subdomains:
        sub_id = f"subdomain:{entry.hostname}"
        for cname_target in entry.cnames:
            target_sub_id = f"subdomain:{cname_target}"
            if target_sub_id in nodes_by_id and target_sub_id != sub_id:
                _add_edge(
                    edges_by_key,
                    source=sub_id,
                    target=target_sub_id,
                    relation="CNAME_TO",
                )

    # IP nodes + RESOLVES_TO edges
    def _ensure_ip_and_hosting(ip_str: str, owner_node_id: str) -> None:
        ip_id = f"ip:{ip_str}"
        asn_info = bundle.ip_asn.get(ip_str)
        version = asn_info.version if asn_info else (6 if ":" in ip_str else 4)
        _upsert_node(
            nodes_by_id,
            node_id=ip_id,
            node_type="ip",
            label=ip_str,
            risk="info",
            metadata={
                "version": version,
                "country": asn_info.country if asn_info else None,
                "prefix": asn_info.bgp_prefix if asn_info else None,
                "is_cdn": asn_info.is_cdn if asn_info else False,
            },
        )
        _add_edge(
            edges_by_key,
            source=owner_node_id,
            target=ip_id,
            relation="RESOLVES_TO",
        )

        if asn_info and (asn_info.asn or asn_info.org):
            if asn_info.asn:
                asn_id = f"asn:{asn_info.asn.upper()}"
            else:
                asn_id = f"asn:org-{_slugify(asn_info.org or 'unknown')}"

            if asn_info.org and asn_info.asn:
                asn_label = f"{asn_info.org} ({asn_info.asn})"
            else:
                asn_label = asn_info.org or asn_info.asn or asn_id

            _upsert_node(
                nodes_by_id,
                node_id=asn_id,
                node_type="hosting",
                label=asn_label,
                risk="info",
                metadata={
                    "asn": asn_info.asn,
                    "org": asn_info.org,
                    "country": asn_info.country,
                    "is_cdn": asn_info.is_cdn,
                },
            )
            _add_edge(
                edges_by_key,
                source=ip_id,
                target=asn_id,
                relation="HOSTED_BY",
            )

    for ip_str in bundle.dns.public_ips:
        _ensure_ip_and_hosting(ip_str, domain_id)

    for entry in included_subdomains:
        sub_id = f"subdomain:{entry.hostname}"
        for ip_str in entry.public_ips:
            _ensure_ip_and_hosting(ip_str, sub_id)

    # SSL/TLS Certificate nodes + SECURED_BY edges
    for host, tls_res in bundle.tls.items():
        host_id = domain_id if host == domain else f"subdomain:{host}"
        if host_id not in nodes_by_id:
            continue
        if not tls_res.available or not tls_res.sha256_fingerprint:
            continue

        cert_id = f"cert:{tls_res.sha256_fingerprint[:16]}"
        issuer_display = tls_res.issuer_cn or tls_res.issuer_org or "Unknown Issuer"
        subject_display = tls_res.subject_cn or host
        cert_label = f"{issuer_display} ({subject_display})"

        _upsert_node(
            nodes_by_id,
            node_id=cert_id,
            node_type="ssl_cert",
            label=cert_label,
            risk="info",
            metadata={
                "subject_cn": tls_res.subject_cn,
                "issuer_cn": tls_res.issuer_cn,
                "issuer_org": tls_res.issuer_org,
                "valid_from": tls_res.valid_from.isoformat() if tls_res.valid_from else None,
                "valid_to": tls_res.valid_to.isoformat() if tls_res.valid_to else None,
                "days_until_expiry": tls_res.days_until_expiry,
                "is_expired": tls_res.is_expired,
                "is_self_signed": tls_res.is_self_signed,
                "is_trusted": tls_res.is_trusted,
                "protocol_version": tls_res.protocol_version,
                "cipher_suite": tls_res.cipher_suite,
                "san_domains": list(tls_res.san_domains),
                "sha256_fingerprint": tls_res.sha256_fingerprint,
            },
        )
        _add_edge(
            edges_by_key,
            source=host_id,
            target=cert_id,
            relation="SECURED_BY",
        )

    # Technology nodes + USES_TECH edges
    for host, tech_res in bundle.tech.items():
        host_id = domain_id if host == domain else f"subdomain:{host}"
        if host_id not in nodes_by_id or not tech_res.available:
            continue

        for match in tech_res.technologies:
            tech_id = f"tech:{_slugify(match.name)}"
            versions = [match.version] if match.version else []
            _upsert_node(
                nodes_by_id,
                node_id=tech_id,
                node_type="technology",
                label=match.name,
                risk="info",
                metadata={
                    "category": match.category,
                    "versions_seen": versions,
                    "confidence": match.confidence,
                    "evidence": match.evidence,
                },
            )
            _add_edge(
                edges_by_key,
                source=host_id,
                target=tech_id,
                relation="USES_TECH",
            )

    # Integrity check: zero orphan edges
    for edge in edges_by_key.values():
        if edge.source not in nodes_by_id or edge.target not in nodes_by_id:
            raise ValueError(
                f"Orphan edge detected: {edge.source} -[{edge.relation}]-> {edge.target}"
            )

    return list(nodes_by_id.values()), list(edges_by_key.values())
