"""Pydantic v2 models for raw passive collector outputs."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DNSResult(BaseModel):
    """Normalized DNS record intelligence for a target domain."""

    domain: str
    a_records: list[str] = Field(default_factory=list)
    aaaa_records: list[str] = Field(default_factory=list)
    public_ips: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    txt_records: list[str] = Field(default_factory=list)
    ns_records: list[str] = Field(default_factory=list)
    cname_records: list[str] = Field(default_factory=list)
    soa_records: list[str] = Field(default_factory=list)
    dmarc_records: list[str] = Field(default_factory=list)
    has_spf: bool = False
    has_dmarc: bool = False
    warnings: list[str] = Field(default_factory=list)


class RDAPResult(BaseModel):
    """Domain registration metadata from RDAP or WHOIS fallback."""

    domain: str
    source: Literal["rdap", "whois_fallback", "unavailable"] = "unavailable"
    registrar: str | None = None
    created_date: str | None = None
    updated_date: str | None = None
    expires_date: str | None = None
    nameservers: list[str] = Field(default_factory=list)
    status: list[str] = Field(default_factory=list)
    dnssec: bool | None = None
    warnings: list[str] = Field(default_factory=list)


class TLSResult(BaseModel):
    """TLS handshake and X.509 certificate metadata."""

    hostname: str
    port: int = 443
    resolved_ip: str | None = None
    available: bool = False
    is_trusted: bool = False
    verification_error: str | None = None
    subject_cn: str | None = None
    issuer_cn: str | None = None
    issuer_org: str | None = None
    serial_number: str | None = None
    sha256_fingerprint: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    days_until_expiry: int | None = None
    is_expired: bool = False
    is_self_signed: bool = False
    protocol_version: str | None = None
    cipher_suite: str | None = None
    san_domains: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class CoreReconBundle(BaseModel):
    """Combined output from the core DNS, RDAP, and TLS collectors."""

    domain: str
    collected_at: datetime
    elapsed_ms: int = Field(ge=0)
    dns: DNSResult
    rdap: RDAPResult
    tls: TLSResult
    warnings: list[str] = Field(default_factory=list)


class SubdomainEntry(BaseModel):
    """Single discovered subdomain with passive source and live DNS resolution."""

    hostname: str
    source: Literal["crt.sh", "hackertarget"] = "crt.sh"
    cnames: list[str] = Field(default_factory=list)
    a_records: list[str] = Field(default_factory=list)
    aaaa_records: list[str] = Field(default_factory=list)
    public_ips: list[str] = Field(default_factory=list)
    is_live: bool = False
    matches_wildcard: bool = False


class SubdomainResult(BaseModel):
    """Aggregated passive subdomain discovery and DNS resolution results."""

    domain: str
    source: Literal["crt.sh", "hackertarget", "unavailable"] = "unavailable"
    total_discovered: int = Field(default=0, ge=0)
    resolved_checked: int = Field(default=0, ge=0)
    wildcard_detected: bool = False
    wildcard_ips: list[str] = Field(default_factory=list)
    subdomains: list[SubdomainEntry] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class IPASNInfo(BaseModel):
    """ASN, BGP prefix, country, and CDN attribution for a public IP."""

    ip: str
    version: Literal[4, 6]
    asn: str | None = None
    org: str | None = None
    bgp_prefix: str | None = None
    country: str | None = None
    registry: str | None = None
    source: Literal["team_cymru", "rdap", "unavailable"] = "unavailable"
    is_cdn: bool = False


class TechMatch(BaseModel):
    """Single detected web technology fingerprint."""

    name: str
    category: str
    version: str | None = None
    confidence: Literal["high", "medium", "low"] = "high"
    evidence: str


class TechFingerprintResult(BaseModel):
    """HTTP metadata and technology fingerprint summary for a host."""

    hostname: str
    available: bool = False
    final_url: str | None = None
    http_status: int | None = None
    page_title: str | None = None
    technologies: list[TechMatch] = Field(default_factory=list)
    server_header: str | None = None
    x_powered_by: str | None = None
    security_headers: dict[str, bool] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class DeepReconBundle(BaseModel):
    """Full 3-wave passive recon bundle combining all 6 collectors."""

    domain: str
    collected_at: datetime
    elapsed_ms: int = Field(ge=0)
    dns: DNSResult
    rdap: RDAPResult
    subdomains: SubdomainResult
    ip_asn: dict[str, IPASNInfo] = Field(default_factory=dict)
    tls: dict[str, TLSResult] = Field(default_factory=dict)
    tech: dict[str, TechFingerprintResult] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
